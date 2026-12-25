"""Observe CiMP bench telemetry (hunt shots, burnstate, plans, HBM/media receipts, boot logs) read-only."""
import argparse
import collections
import datetime as dt
import functools
import hashlib
import http.client
import importlib.util
import json
import os
import re
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
UUID_RE = re.compile(r"\b" + ID + r"\b")
BOOT = re.compile(r"bench up \S+s boot_id (" + ID + r")\s*$")
ATTEMPT = re.compile(r"boot-(\d+)\.(out|log)$")
CLOCK = r"((?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)"
CYCLE = re.compile(r"cycle \(\w+\): clean shutdown " + CLOCK + "$")
ON = re.compile(r"power on(?: \(Wake-on-LAN\))? " + CLOCK + r"(?:\s+via\s+\S.*)?$")
SAMPLE = re.compile(r"cycle clock: (request|power_on|ssh_ready) (\d{1,15}|\?)(?: cause=([a-z_]+))?")
LEGACY_PREFLIGHT = re.compile(
    r"(?:NOCYCLE=auto: bench needs fresh power cycle \(CYCLE:([\w.:=!-]+)\)"
    r"|boot reuse: bench GPU not clean \(([\w.:=!-]+)\); running power cycle)"
)
CAUSES = {
    "force_option": "Explicit --force-cycle option", "caller_setting": "Caller requested a cycle",
    "plan_setting": "Plan requested a cycle", "followup_policy": "Launcher policy for subsequent boots",
    "launcher_default": "Launcher cycle mode", "cycle_command": "Cycle command",
    "preflight": "Preflight requested a cycle", "preflight_link": "Preflight reported link down",
    "preflight_decode": "Preflight reported NODECODE", "preflight_firmware": "Preflight reported firmware state",
    "unknown": "Reason unrecorded",
}
LABELS = {
    "request": "Shutdown requested", "off": "Power off confirmed by BMC",
    "on": "Power-on command reported", "identity": "Boot ID observed",
    "reuse": "Launcher reported boot reuse", "drop": "PCIe link loss reported",
    "stop": "Stop reported", "hold": "Hold reported",
    "ready": "First SSH uptime probe answered", "cause": "Cycle reason",
}
COUNT_KEYS = ("attempts", "requests", "starts", "off", "changed", "same_after_request",
              "missing_id", "reuse", "drops", "stops", "holds", "repeat_requests", "read_errors", "ssh_observed")

# Redaction patterns (keep sensitive credentials, serials, IPs, MACs, private paths out of API/UI)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_SSH_PUB_RE = re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}(?:\s+\S+)?")
_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@]+)@")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(SSHPASS|CIMP_SSH_PASSWORD|password|passwd|api[_-]?key|secret|token|authorization|ipmi_pass|ipmi_user|write_token)\b"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"
)
_IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}\b")
_LABELED_SERIAL_RE = re.compile(
    r"(?i)\b(serial(?:_number)?|board_serial|s/n|sn)\b(\s*[:=]\s*)(?:\"[^\"]+\"|'[^']+'|[A-Za-z0-9_-]{6,})"
)
_BARE_SERIAL_RE = re.compile(r"(?<![A-Fa-f0-9xX])\b\d{10,15}\b(?![A-Fa-f0-9])")
_PICO_USB_RE = re.compile(r"usb-Raspberry_Pi_Pico_[0-9A-Za-z_-]+")
_USER_HOST_RE = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+\b|\b[A-Za-z0-9._-]+@[A-Za-z0-9-]+\b")
_PRIV_PATH_RE = re.compile(r"(?:/root|/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)(?:/[^\s\"'`|;:,)}]+)?")
_KEEP_IPV4 = frozenset(("127.0.0.1", "0.0.0.0", "255.255.255.255"))

# Shot / bench log regexes
_CARD_BDF_RE = re.compile(r"^card\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])\b")
_DRIVER_VERDICT_RE = re.compile(r"^([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])\s+driver=(\S+)\s+verdict:\s*(.+)$")
_SM_LINE_RE = re.compile(r"\bSM\s+now=(\d+)\s+ceiling=(\d+)\b")
_ID_OK_RE = re.compile(r"^(?:IDENTITY|DIE ID)\s+OK:\s+card\s+([A-Za-z0-9._-]+)")
_TEMP_LINE_RE = re.compile(r"\b(?:START|gate|end)\s+temp_raw=(\d+)(?:.*?\b(\d{2}:\d{2}:\d{2}))?")
_ADAPT_START_RE = re.compile(r"^ADAPTIVE START\s+(.*)$")
_TRACE_RE = re.compile(r"^trace\s+step\s+(\d+)\s+v=(\d+).*?'base_mv':\s*(\d+).*?'trough_mv':\s*(\d+)")
_SHOT_RE = re.compile(r"^SHOT\s+(.+?)(?:\s*\|\s*(.*))?$")
_ADAPT_RE = re.compile(r"^ADAPT\s+(.+)$")
_TIMING_RE = re.compile(r"^TIMING\s+(?!SUMMARY\b)(.+)$")
_HELD_RE = re.compile(r"^>>>\s+(GOLDILOCKS|PARTIAL|STALL DSOV0)\s+HELD\b(.*)$")
_RUN_HDR_RE = re.compile(r"^########\s+RUN\s+(\S+):\s+(.*?)(?:,\s*card\s+([A-Za-z0-9._-]+))?\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?)")
_RUN_STOP_RE = re.compile(r"^########\s+RUN\s+stopped:\s+(.*?)\s+(\d{2}:\d{2}:\d{2})\s*$")
_HOLD_SEEN_RE = re.compile(r"^HOLD SEEN\s+(\d{2}:\d{2}:\d{2}):\s*(.*)$")
_KV_RE = re.compile(r"\b([A-Za-z0-9_]+)=([^\s]+)")
_BURN_JSONL_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-burn-[0-9]+\.jsonl$")
_SNAP_RE = re.compile(r"^(?:([A-Za-z0-9._-]+)-)?(cold-ext|cold|postburn)-(\d{8}T\d{6})\.json$")
_PLAN_RE = re.compile(r"^(?:([A-Za-z0-9._-]+)-)?plan\.json$")
_MEDIA_FILE_CARD_RE = re.compile(r"^media-test-([A-Za-z0-9._-]+)-\d{8}T")
_GPU_UUID_RE = re.compile(r"\bGPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", re.I)
_MEMTEST_PASS_RE = re.compile(r"(?:Standard\s+5-minute\s+test\s+PASSed\b|\bpassed\s+with\s+0\s+errors?\b)", re.I)
_MEMTEST_FAIL_RE = re.compile(r"\bFAIL(?:ed|ED)?\b|ERROR|Errors address range|SINGLE_BIT", re.I)
_MEMTEST_ITER_RE = re.compile(r"(?:\b(?:iteration|iter)\s*[:=#]?\s*(\d+)\b|\b(\d+)\s+iteration\.?\b)", re.I)
_MEMTEST_BUS_RE = re.compile(r"\bBus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b")
_MEMTEST_ALLOC_GIB_RE = re.compile(r"allocating\s+([\d.]+)\s*(?:GB|GiB)", re.I)
_MEMTEST_DEVID_GIB_RE = re.compile(r"\bDevId=0x[0-9a-fA-F]+\s+([\d.]+)\s*(?:GB|GiB)\b", re.I)
_COLD_VERIFY_JOURNAL_EVENTS = frozenset((
    "verify", "cold_verify", "cold_verified", "clear_verify", "clear_verify_required", "verify_passed",
    "verify_attempt", "record_verify_attempt",
))
_COLD_VERIFY_FAIL_JOURNAL_EVENTS = frozenset((
    "verify_failed", "verify_fail", "cold_verify_failed", "cold_verify_fail", "abandon_verify",
))
_ALL_COLD_VERIFY_JOURNAL_EVENTS = _COLD_VERIFY_JOURNAL_EVENTS | _COLD_VERIFY_FAIL_JOURNAL_EVENTS

_MAX_JSON_BYTES = 2 * 1024 * 1024
_MAX_LOG_BYTES = 4 * 1024 * 1024
_MAX_DISPLAY_RECEIPTS = 80
_MAX_IDENTITY_SCAN_FILES = 2000

_STAGE_DEFS = (
    (1, "setup", "Setup", "Bench & Pico"),
    (2, "inspect", "Inspect & HBM", "Cold Snap / HBM"),
    (3, "plan", "Fuse Plan", "Target & Lock"),
    (4, "hunt", "Glitch Hunt", "VFI Shots"),
    (5, "review", "Hold & Review", "Hold Gate / AI"),
    (6, "burn", "Fuse Burn", "OTP Program"),
    (7, "verify", "Cold Verify & Media", "Cold / ECC / Media"),
)

_PCI_DID_NAMES = {
    "0x20b5": "NVIDIA A100 80GB PCIe",
    "0x20b2": "NVIDIA A100 80GB SXM4",
    "0x20b0": "NVIDIA A100 40GB SXM4",
    "0x20f1": "NVIDIA A100 40GB PCIe",
    "0x20c2": "NVIDIA CMP 170HX",
    "0x20f5": "NVIDIA A100 PCIe (devidb)",
}


def redact_text(text) -> str:
    """Scrub credentials, serials, IPs, MACs, raw UUIDs, and private paths from user-facing text."""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return ""
    out = _PEM_KEY_RE.sub("[REDACTED_KEY]", out)
    out = _SSH_PUB_RE.sub("[REDACTED_SSH_KEY]", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]@", out)
    out = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    out = _MAC_RE.sub("[REDACTED_MAC]", out)
    out = _PICO_USB_RE.sub("usb-Pico-[REDACTED]", out)

    def _ip_repl(m):
        ip = m.group(0)
        return ip if ip in _KEEP_IPV4 else "[REDACTED_IP]"

    out = _IPV4_RE.sub(_ip_repl, out)
    out = _IPV6_RE.sub("[REDACTED_IP6]", out)
    out = _LABELED_SERIAL_RE.sub(r"\1\2[REDACTED_SN]", out)
    out = _BARE_SERIAL_RE.sub("[REDACTED_SN]", out)
    out = _USER_HOST_RE.sub("[REDACTED_HOST]", out)
    out = UUID_RE.sub(lambda m: m.group(0)[:8], out)
    out = _PRIV_PATH_RE.sub(lambda m: Path(m.group(0)).name or "[REDACTED_PATH]", out)
    out = out.replace("\u2014", " - ").replace("\u2013", "-")
    return out


def short_id(val, n: int = 8) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    if s.startswith(("__corrupt__", "__conflict__", "__unsupported_format__")):
        return s
    return s[:n]


def safe_die_short(val) -> str:
    """Normalize die_id_sha256 (8..64 hex chars) to canonical 16-hex lowercase prefix."""
    s = str(val or "").strip().lower()
    if not s:
        return ""
    if re.fullmatch(r"[0-9a-f]{8,64}", s):
        return s[:16]
    return ""


def _norm_card_label(val) -> str:
    return str(val or "").strip().lower()


def _dies_match(a: str, b: str) -> bool:
    da = safe_die_short(a)
    db = safe_die_short(b)
    if not da or not db:
        return False
    if len(da) >= 16 and len(db) >= 16:
        return da == db
    return da.startswith(db) or db.startswith(da)


def _norm_gpu_uuid(val) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    m = _GPU_UUID_RE.search(s)
    if m:
        return m.group(0).lower()
    return ""


def _norm_bdf(val) -> str:
    s = str(val or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{4,8}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", s):
        dom, rest = s.split(":", 1)
        return ("%04x" % int(dom, 16)) + ":" + rest
    if re.fullmatch(r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", s):
        return "0000:" + s
    return ""


def _bdf_bus_dev(val) -> str:
    s = str(val or "").strip().lower()
    m = re.fullmatch(r"(?:[0-9a-f]{4,8}:)?([0-9a-f]{2}:[0-9a-f]{2})\.[0-7]", s)
    if m:
        return m.group(1)
    if re.fullmatch(r"[0-9a-f]{2}:[0-9a-f]{2}", s):
        return s
    return ""


def _bdfs_conflict(a: str, b: str) -> bool:
    na = _norm_bdf(a)
    nb = _norm_bdf(b)
    if not na or not nb:
        return False
    return na != nb


def _merge_active_id(active_id: dict, *, card: str = "", die: str = "", bdf: str = "", gpu_uuid: str = "") -> None:
    """Merge secondary identity hints into active_id only when they do not conflict."""
    c_raw = str(card or "").strip()
    c_norm = _norm_card_label(c_raw)
    d_norm = safe_die_short(die)
    u_norm = _norm_gpu_uuid(gpu_uuid)
    b_norm = _norm_bdf(bdf)

    a_card = _norm_card_label(active_id.get("card"))
    a_die = safe_die_short(active_id.get("die"))
    a_uuid = _norm_gpu_uuid(active_id.get("gpu_uuid"))
    a_bdf = _norm_bdf(active_id.get("bdf"))

    if a_card and c_norm and a_card != c_norm:
        return
    if a_die and d_norm and not _dies_match(a_die, d_norm):
        return
    if a_uuid and u_norm and a_uuid != u_norm:
        return
    silicon_corroborated = bool(
        (a_die and d_norm and _dies_match(a_die, d_norm))
        or (a_uuid and u_norm and a_uuid == u_norm)
    )
    if a_bdf and b_norm and _bdfs_conflict(a_bdf, b_norm) and not silicon_corroborated:
        return

    if c_raw and not active_id.get("card"):
        active_id["card"] = c_raw
    if d_norm and not active_id.get("die"):
        active_id["die"] = d_norm
    if u_norm and not active_id.get("gpu_uuid"):
        active_id["gpu_uuid"] = u_norm
    if b_norm and not active_id.get("bdf"):
        active_id["bdf"] = b_norm


def _match_receipt_identity(active_id: dict | None, rec_id: dict) -> tuple[bool, str]:
    """Match a media or HBM receipt strictly against the active card identity.

    Rules:
    - If no active card identity (card/die/gpu_uuid) is known, accept unless BDF conflicts.
    - If BOTH active card and receipt have die_id_sha256, canonical 16-hex prefixes MUST match.
    - If die is absent on either side, check gpu_uuid and case-insensitive card_label; a
      receipt naming a different card or different gpu_uuid (or carrying no identity when an
      active card is known) is NEVER eligible for the active card.
    """
    aid = active_id if isinstance(active_id, dict) else {}
    a_card = _norm_card_label(aid.get("card"))
    a_die = safe_die_short(aid.get("die"))
    a_uuid = _norm_gpu_uuid(aid.get("gpu_uuid"))
    a_bdf = _norm_bdf(aid.get("bdf"))

    r_card = _norm_card_label(rec_id.get("card"))
    r_die = safe_die_short(rec_id.get("die"))
    r_uuid = _norm_gpu_uuid(rec_id.get("gpu_uuid"))
    r_bdf = _norm_bdf(rec_id.get("bdf"))

    if not (a_card or a_die or a_uuid):
        if a_bdf and r_bdf and _bdfs_conflict(a_bdf, r_bdf):
            return False, "bdf_mismatch"
        return True, "no_active_card"

    if a_die and r_die:
        if not _dies_match(a_die, r_die):
            return False, "die_mismatch"
        if a_uuid and r_uuid and a_uuid != r_uuid:
            return False, "uuid_mismatch"
        if a_card and r_card and a_card != r_card:
            return False, "card_mismatch"
        return True, "die_match"

    if a_uuid and r_uuid:
        if a_uuid != r_uuid:
            return False, "uuid_mismatch"
        if a_card and r_card and a_card != r_card:
            return False, "card_mismatch"
        return True, "uuid_match"

    if a_card and r_card:
        if a_card != r_card:
            return False, "card_mismatch"
        if a_bdf and r_bdf and _bdfs_conflict(a_bdf, r_bdf):
            return False, "bdf_mismatch"
        return True, "card_match"

    return False, "unidentified_receipt"


@functools.lru_cache(maxsize=1)
def _load_badblk_plan():
    """Load tools/mem/badblk_plan.py read-only for authoritative memtest_vulkan parsing."""
    existing = sys.modules.get("badblk_plan")
    if existing is not None and hasattr(existing, "parse_log_lines") and hasattr(existing, "analyze"):
        return existing
    bp_path = Path(__file__).resolve().parents[1] / "mem" / "badblk_plan.py"
    if not bp_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("badblk_plan", str(bp_path))
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


@functools.lru_cache(maxsize=1)
def _load_mem_runner():
    """Load tools/mem/mem_runner.py read-only for authoritative memtest_vulkan GPU attribution."""
    existing = sys.modules.get("mem_runner")
    if existing is not None and hasattr(existing, "parse_memtest_tested_gpu"):
        return existing
    mr_path = Path(__file__).resolve().parents[1] / "mem" / "mem_runner.py"
    if not mr_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("mem_runner", str(mr_path))
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("mem_runner", mod)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        sys.modules.pop("mem_runner", None)
        return None


def _parse_memtest_tested_gpu(txt: str) -> dict:
    """Identify the actually tested GPU in a raw memtest_vulkan log via mem_runner.parse_memtest_tested_gpu."""
    mr = _load_mem_runner()
    if mr is not None:
        return mr.parse_memtest_tested_gpu(txt)

    # Stdlib fallback if mem_runner is unavailable
    std_re = re.compile(
        r"Standard\s+5-minute\s+test\s+of\s+(\d+):\s*Bus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b"
        r"(?:.*?DevId=0x([0-9a-fA-F]{4}))?(?:.*?\b(\d+)\s*GB\b)?",
        re.I,
    )
    dev_re = re.compile(
        r"^\s*(\d+):\s*Bus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b"
        r"(?:.*?DevId=0x([0-9a-fA-F]{4}))?(?:.*?\b(\d+)\s*GB\b)?",
        re.I,
    )
    listed = []
    headers = []
    pass_lines = []
    for lineno, raw in enumerate((txt or "").splitlines(), 1):
        s = raw.strip()
        if not s:
            continue
        if _MEMTEST_PASS_RE.search(s):
            pass_lines.append(lineno)
        ms = std_re.search(s)
        if ms:
            headers.append({
                "line": lineno,
                "index": int(ms.group(1)),
                "bus_dev": f"{ms.group(2).lower()}:{ms.group(3).lower()}",
                "reported_gb": int(ms.group(5)) if ms.group(5) else None,
            })
            continue
        md = dev_re.match(s)
        if md:
            listed.append({
                "line": lineno,
                "index": int(md.group(1)),
                "bus_dev": f"{md.group(2).lower()}:{md.group(3).lower()}",
                "reported_gb": int(md.group(5)) if md.group(5) else None,
            })
    if headers:
        distinct_tested = sorted({h["bus_dev"] for h in headers})
        distinct_idx_bus = sorted({(h["index"], h["bus_dev"]) for h in headers})
        mixed = (len(distinct_tested) > 1) or (len(distinct_idx_bus) > 1)
        last = headers[-1]
        p_before = bool(pass_lines and (any(pl < last["line"] for pl in pass_lines) or not any(pl > last["line"] for pl in pass_lines)))
        bd_out = last["bus_dev"] if not mixed else None
        dup_bd = bool(bd_out and len({d["index"] for d in listed if d["bus_dev"] == bd_out}) > 1)
        return {
            "bus_dev": bd_out,
            "index": last["index"] if not mixed else None,
            "reported_gb": last["reported_gb"] if not mixed else None,
            "listed_devices": listed,
            "tested_buses": distinct_tested,
            "mixed_gpus": mixed,
            "pass_before_header": p_before,
            "duplicate_bus_dev_listed": dup_bd,
            "explicit_full_bdfs": [],
            "explicit_uuids": [],
            "other_index_full_bdfs": [],
            "other_index_uuids": [],
            "ambiguous": False,
            "source": "standard_header",
        }
    distinct_bds = sorted({d["bus_dev"] for d in listed})
    if len(distinct_bds) > 1:
        return {
            "bus_dev": None, "index": None, "reported_gb": None, "listed_devices": listed,
            "tested_buses": [], "mixed_gpus": False, "pass_before_header": False,
            "duplicate_bus_dev_listed": False, "explicit_full_bdfs": [], "explicit_uuids": [],
            "other_index_full_bdfs": [], "other_index_uuids": [], "ambiguous": True,
            "source": "ambiguous_multi_device",
        }
    if len(distinct_bds) == 1:
        d0 = listed[0]
        dup_bd = len({d["index"] for d in listed if d["bus_dev"] == d0["bus_dev"]}) > 1
        p_before = bool(pass_lines and (any(pl < d0["line"] for pl in pass_lines) or not any(pl > d0["line"] for pl in pass_lines)))
        return {
            "bus_dev": d0["bus_dev"], "index": None if dup_bd else d0["index"],
            "reported_gb": d0["reported_gb"], "listed_devices": listed,
            "tested_buses": [d0["bus_dev"]], "mixed_gpus": False, "pass_before_header": p_before,
            "duplicate_bus_dev_listed": dup_bd, "explicit_full_bdfs": [], "explicit_uuids": [],
            "other_index_full_bdfs": [], "other_index_uuids": [], "ambiguous": dup_bd,
            "source": "single_device_list",
        }
    return {
        "bus_dev": None, "index": None, "reported_gb": None, "listed_devices": [],
        "tested_buses": [], "mixed_gpus": False, "pass_before_header": False,
        "duplicate_bus_dev_listed": False, "explicit_full_bdfs": [], "explicit_uuids": [],
        "other_index_full_bdfs": [], "other_index_uuids": [], "ambiguous": False, "source": "none",
    }


def _parse_raw_memtest_log(txt: str, tested_gpu: dict | None = None) -> dict:
    """Parse raw memtest_vulkan output using badblk_plan (with strict R_PASS_LINE fallback)."""
    alloc_m = _MEMTEST_ALLOC_GIB_RE.search(txt)
    if alloc_m:
        log_vram = round(float(alloc_m.group(1)), 1)
    elif isinstance(tested_gpu, dict) and tested_gpu.get("reported_gb") and not tested_gpu.get("mixed_gpus") and not tested_gpu.get("ambiguous"):
        log_vram = round(float(tested_gpu["reported_gb"]), 1)
    elif isinstance(tested_gpu, dict) and (tested_gpu.get("mixed_gpus") or tested_gpu.get("ambiguous")):
        log_vram = None
    else:
        gib_m = _MEMTEST_DEVID_GIB_RE.search(txt)
        log_vram = round(float(gib_m.group(1)), 1) if gib_m else None
    lines = txt.splitlines()

    bp = _load_badblk_plan()
    if bp is not None:
        parsed = bp.parse_log_lines(lines)
        rep = bp.analyze(parsed, vram_gib=log_vram if (log_vram and log_vram > 0) else 64.0)
        g64 = (rep.get("granularities") or {}).get("64k") if isinstance(rep.get("granularities"), dict) else None
        cand_64k = _safe_int(g64.get("unique_pages")) if isinstance(g64, dict) else None
        return {
            "verdict": str(rep.get("verdict") or "INSUFFICIENT_EVIDENCE"),
            "pass_evidence": bool(rep.get("pass_evidence", False)),
            "vram_gib": log_vram,
            "iterations_seen": _safe_int(rep.get("iterations_seen"), 0) or 0,
            "max_iteration": _safe_int(rep.get("max_iteration")),
            "event_count": _safe_int(rep.get("event_count"), 0) or 0,
            "unique_addresses": _safe_int(rep.get("unique_addresses"), 0) or 0,
            "candidate_pages_64k": cand_64k,
        }

    # Stdlib fallback matching badblk_plan.R_PASS_LINE / R_FAIL_LINE / R_ITER exactly
    iters = []
    saw_pass = False
    saw_fail = False
    for raw in lines:
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        if _MEMTEST_PASS_RE.search(ln):
            saw_pass = True
        if _MEMTEST_FAIL_RE.search(ln) and not _MEMTEST_PASS_RE.search(ln):
            saw_fail = True
        im = _MEMTEST_ITER_RE.search(ln)
        if im:
            val = im.group(1) or im.group(2)
            if val:
                iters.append(int(val))
    if saw_fail:
        verdict = "NO_ADDRESSES_PARSED"
    elif saw_pass:
        verdict = "CLEAN"
    else:
        verdict = "INSUFFICIENT_EVIDENCE"
    return {
        "verdict": verdict,
        "pass_evidence": saw_pass,
        "vram_gib": log_vram,
        "iterations_seen": len(iters),
        "max_iteration": max(iters) if iters else None,
        "event_count": 0,
        "unique_addresses": 0,
        "candidate_pages_64k": 0,
    }


def _safe_int(val, default=None):
    if val is None or isinstance(val, bool):
        return default
    try:
        if isinstance(val, str):
            s = val.strip()
            if not s or s == "-":
                return default
            return int(s, 0)
        return int(val)
    except (ValueError, TypeError):
        return default


def _safe_float(val, default=None):
    if val is None or isinstance(val, bool):
        return default
    try:
        return float(val)
    except (ValueError, TypeError):
        return default


def _parse_iso_ms(ts_str: str | None) -> int | None:
    if not ts_str:
        return None
    s = str(ts_str).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.datetime.now().astimezone().tzinfo)
        return int(d.timestamp() * 1000)
    except ValueError:
        pass
    m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z?)", s)
    if m:
        tz = dt.timezone.utc if m[7] == "Z" else dt.datetime.now().astimezone().tzinfo
        d = dt.datetime(int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6]), tzinfo=tz)
        return int(d.timestamp() * 1000)
    return None


def _mtime_iso(path: Path) -> tuple[str, int]:
    try:
        st = path.stat()
        ms = st.st_mtime_ns // 1_000_000
        iso = dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        return iso, ms
    except OSError:
        return "", 0


def _read_json_safe(path: Path):
    try:
        if path.is_symlink() or not path.is_file():
            return None
        st = path.stat()
        if st.st_size > _MAX_JSON_BYTES:
            return None
        return _parse_json_cached(str(path), st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return None


@functools.lru_cache(maxsize=256)
def _parse_json_cached(path_str: str, inode: int, size: int, mtime: int):
    try:
        return json.loads(Path(path_str).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _read_jsonl_safe(path: Path, max_lines: int = 400):
    try:
        if path.is_symlink() or not path.is_file():
            return []
        st = path.stat()
        return list(_parse_jsonl_cached(str(path), st.st_ino, st.st_size, st.st_mtime_ns, max_lines))
    except OSError:
        return []


@functools.lru_cache(maxsize=128)
def _parse_jsonl_cached(path_str: str, inode: int, size: int, mtime: int, max_lines: int):
    out = []
    try:
        p = Path(path_str)
        with p.open("rb") as f:
            if size > _MAX_LOG_BYTES:
                f.seek(size - _MAX_LOG_BYTES)
                f.readline()
            raw = f.read().decode("utf-8", errors="replace")
        for line in raw.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    out.append(obj)
            except ValueError:
                continue
    except OSError:
        return ()
    if len(out) > max_lines:
        out = out[-max_lines:]
    return tuple(out)


def seconds(value):
    h, m, s = map(int, value.split(":"))
    return h * 3600 + m * 60 + s


def power_interval(request, power_on):
    if "sample_line" in request or "sample_line" in power_on:
        start, end = request.get("tick"), power_on.get("tick")
        if start is not None and end is not None and start <= end:
            return end - start, "monotonic"
    else:
        # Without dates, a forward span of half a day or more is ambiguous.
        elapsed = (seconds(power_on["time"]) - seconds(request["time"])) % 86400
        if elapsed < 43200:
            return elapsed, "wall"
    return None, None


@functools.lru_cache(maxsize=512)
def parse_file(path, inode, size, mtime):
    events = []
    identity = ""
    with path.open(encoding="utf-8", errors="replace") as f:
        for number, raw in enumerate(f, 1):
            if not raw.endswith("\n"):
                continue
            line = raw.rstrip()
            clock = ""
            details = {}
            if match := SAMPLE.fullmatch(line):
                expected = {"request": "request", "power_on": "on", "ssh_ready": "ready"}[match[1]]
                if events and events[-1]["line"] == number - 1 and events[-1]["kind"] == expected:
                    event = events[-1]
                    event["sample_line"] = number
                    if match[2] != "?":
                        event["tick"] = int(match[2])
                    if expected == "request" and match[3] in CAUSES:
                        event["cause"] = match[3]
                continue
            elif match := LEGACY_PREFLIGHT.fullmatch(line):
                kind = "cause"
                code = (match[1] or match[2]).partition("=")[0]
                details["cause"] = {"LINKDOWN": "preflight_link", "NODECODE": "preflight_decode",
                                    "GFW": "preflight_firmware"}.get(code, "preflight")
            elif match := CYCLE.fullmatch(line):
                kind, clock = "request", match[1]
            elif line.startswith("power off confirmed by BMC"):
                kind = "off"
            elif match := ON.fullmatch(line):
                kind, clock = "on", match[1]
            elif match := BOOT.fullmatch(line):
                kind, identity = "identity", match[1].lower()
            elif re.fullmatch(r"bench up \d+s", line):
                kind = "ready"
            elif line.startswith(("boot reuse:", "NOCYCLE=auto:")) and re.search(r"skipping (?:IPMI )?power cycle", line):
                kind = "reuse"
            elif line.startswith(("boot reuse:", "NOCYCLE=auto:")) and ("refusing" in line or "stop" in line.lower()):
                kind = "stop"
            elif line.startswith("SHOT ") and re.search(r"\bkind=lost\b", line):
                kind = "drop"
            elif line.startswith((">>> GOLDILOCKS HELD", ">>> PARTIAL HELD", ">>> STALL DSOV0 HELD")):
                kind = "hold"
            elif line.startswith(("STOP:", "STOPPED:", "POSSIBLE_DSOV0_HOLD", "NOT A FRESH BOOT:", "POWER STILL ON:",
                                  "bench never came up: stop", "bench did not go down after a clean shutdown")):
                kind = "stop"
            else:
                continue
            events.append({"kind": kind, "label": LABELS[kind], "line": number, "time": clock, **details})
    return events, identity


def observed_cycles(events):
    cycles = []
    pending = request = power_on = cycle = None
    for e in events:
        kind = e["kind"]
        if kind == "cause":
            pending = e
        elif kind == "request":
            cause, line = e.get("cause", "unknown"), e.get("sample_line")
            if pending and cause in ("unknown", "preflight"):
                cause, line = pending["cause"], pending["line"]
            cycle = {"request_line": e["line"], "cause": cause, "cause_line": line,
                     "ready_line": None, "ready_sample_line": None, "power_on_line": None,
                     "request_to_ssh_s": None, "power_on_to_ssh_s": None,
                     "request_to_on_s": None, "power_clock": None}
            cycles.append(cycle)
            request, pending, power_on = e, None, None
        elif kind in ("stop", "hold", "reuse"):
            pending = cycle = None
        elif cycle is not None and kind == "on" and power_on is None:
            power_on = e
            cycle["power_on_line"] = e["line"]
            cycle["request_to_on_s"], cycle["power_clock"] = power_interval(request, e)
        elif cycle is not None and kind in ("ready", "identity"):
            cycle["ready_line"] = e["line"]
            cycle["ready_sample_line"] = e.get("sample_line")
            first, last = request.get("tick"), e.get("tick")
            on = power_on.get("tick") if power_on else None
            ticks = [t for t in (first, on, last) if t is not None]
            if last is not None and ticks == sorted(ticks):
                if first is not None:
                    cycle["request_to_ssh_s"] = last - first
                if on is not None:
                    cycle["power_on_to_ssh_s"] = last - on
            cycle = None
    return cycles


def _normalize_outcome(raw_kind: str) -> str:
    k = str(raw_kind or "").strip().lower()
    if k in ("goldilocks", "hold", "held", "partial_hold", "partial_held", "stall_dsov0_hold", "dsov0_hold"):
        return "HOLD"
    if "poison" in k or "badf" in k:
        return "POISON"
    if k in ("lost", "reboot", "linkdown", "drop", "over", "deep", "nodecode", "power_cycle", "reset", "hard_reset"):
        return "REBOOT"
    return "NO_EFFECT"


@functools.lru_cache(maxsize=256)
def _parse_boot_telemetry(path_str: str, inode: int, size: int, mtime: int, run_name: str):
    """Extract shots, traces, adaptive updates, temperature, and card identity from a boot-*.log/.out."""
    meta = {
        "card": "", "bdf": "", "driver": "", "sm_active": None, "sm_ceiling": None,
        "mode": "", "fast_shot": None, "temp_raw": None, "held": False, "hold_note": "",
        "start_clock": "", "die_id_short": "",
    }
    shots = []
    pending_trace = None
    last_temp = None
    last_clock = ""

    p = Path(path_str)
    try:
        with p.open("rb") as fb:
            if size > _MAX_LOG_BYTES:
                fb.seek(size - _MAX_LOG_BYTES)
                fb.readline()
            text = fb.read().decode("utf-8", errors="replace")
    except OSError:
        return meta, ()

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if m := _CARD_BDF_RE.match(line):
            meta["bdf"] = m.group(1)
        elif m := _DRIVER_VERDICT_RE.match(line):
            meta["bdf"] = meta["bdf"] or m.group(1)
            meta["driver"] = m.group(2)
        elif m := _SM_LINE_RE.search(line):
            meta["sm_active"] = int(m.group(1))
            meta["sm_ceiling"] = int(m.group(2))
        elif m := _ID_OK_RE.match(line):
            meta["card"] = m.group(1)
        elif m := _TEMP_LINE_RE.search(line):
            last_temp = int(m.group(1))
            meta["temp_raw"] = last_temp
            if m.group(2):
                last_clock = m.group(2)
                if not meta["start_clock"]:
                    meta["start_clock"] = last_clock
        elif m := _ADAPT_START_RE.match(line):
            kv = dict(_KV_RE.findall(m.group(1)))
            if kv.get("mode"):
                meta["mode"] = kv["mode"]
            if "fast_shot" in kv:
                meta["fast_shot"] = kv["fast_shot"] == "1"
            tag_m = re.search(r"\btag=card\s+([A-Za-z0-9._-]+)", m.group(1))
            if tag_m and not meta["card"]:
                meta["card"] = tag_m.group(1)
        elif "VERIFIED_DIE_SHA256=" in line:
            dm = re.search(r"VERIFIED_DIE_SHA256=([0-9a-fA-F]{8,32})", line)
            if dm:
                meta["die_id_short"] = safe_die_short(dm.group(1))
        elif m := _TRACE_RE.match(line):
            pending_trace = {
                "step": int(m.group(1)), "v_mv": int(m.group(2)),
                "base_mv": int(m.group(3)), "trough_mv": int(m.group(4)),
            }
        elif m := _SHOT_RE.match(line):
            kv = dict(_KV_RE.findall(m.group(1)))
            tail = (m.group(2) or "").strip()
            raw_kind = kv.get("kind") or (tail.split()[0] if tail else "under")
            v_mv = _safe_int(kv.get("v"))
            pw_us = _safe_int(kv.get("pw"))
            delay_us = _safe_int(kv.get("delay"))
            fast_flag = kv.get("fast") == "1"
            shot_n = _safe_int(kv.get("n"), len(shots))
            tr_mv = None
            bs_mv = None
            if pending_trace and (v_mv is None or pending_trace["v_mv"] == v_mv):
                tr_mv = pending_trace["trough_mv"]
                bs_mv = pending_trace["base_mv"]
            pending_trace = None
            regs = {}
            for rk in ("DSOV", "GFW", "CRC", "PLM", "FUSECTRL"):
                if kv.get(rk) and kv[rk] != "-":
                    regs[rk] = kv[rk]
            shots.append({
                "n": shot_n,
                "run": run_name,
                "time": last_clock,
                "phase": "",
                "regime": "",
                "v_mv": v_mv,
                "pw_us": pw_us,
                "delay_us": delay_us,
                "trough_mv": tr_mv,
                "base_mv": bs_mv,
                "temp_raw": last_temp,
                "temp_c": None,
                "fast_shot": bool(meta["fast_shot"]) if meta["fast_shot"] is not None else fast_flag,
                "outcome": _normalize_outcome(raw_kind),
                "raw_outcome": str(raw_kind),
                "notes": redact_text(tail) if tail and tail.lower() != str(raw_kind).lower() else "",
                "regs": regs,
                "t_total_ms": None,
                "shots_per_sec": None,
                "sort_ms": mtime // 1_000_000,
            })
        elif m := _ADAPT_RE.match(line):
            kv = dict(_KV_RE.findall(m.group(1)))
            if shots:
                s = shots[-1]
                if kv.get("regime"):
                    s["regime"] = kv["regime"]
                if kv.get("phase"):
                    s["phase"] = kv["phase"]
                if kv.get("trough") and s["trough_mv"] is None:
                    s["trough_mv"] = _safe_int(kv.get("trough"))
                if kv.get("base") and s["base_mv"] is None:
                    s["base_mv"] = _safe_int(kv.get("base"))
                if kv.get("boot_temp"):
                    bt = _safe_int(kv.get("boot_temp"))
                    if bt is not None:
                        s["temp_raw"] = bt
                        meta["temp_raw"] = bt
                if kv.get("reason"):
                    note = redact_text(kv["reason"])
                    s["notes"] = (s["notes"] + "; " + note).strip("; ") if s["notes"] else note
                if kv.get("outcome"):
                    s["raw_outcome"] = kv["outcome"]
                    s["outcome"] = _normalize_outcome(kv["outcome"])
        elif m := _TIMING_RE.match(line):
            kv = dict(_KV_RE.findall(m.group(1)))
            if kv.get("fast_shot") is not None:
                fs_val = kv["fast_shot"] == "1"
                meta["fast_shot"] = fs_val
                if shots:
                    shots[-1]["fast_shot"] = fs_val
            if shots:
                if kv.get("t_total_ms"):
                    shots[-1]["t_total_ms"] = _safe_float(kv["t_total_ms"])
                if kv.get("shots_per_sec"):
                    shots[-1]["shots_per_sec"] = _safe_float(kv["shots_per_sec"])
        elif m := _HELD_RE.match(line):
            meta["held"] = True
            meta["hold_note"] = redact_text(f"{m.group(1)} HELD {m.group(2).strip()}").strip()
            if shots and shots[-1]["outcome"] != "HOLD":
                shots[-1]["outcome"] = "HOLD"
    return meta, tuple(shots)


def _discover_run_dirs(root: Path, run_prefix: str = "") -> list[Path]:
    """Return candidate run directories sorted newest-first."""
    runs = []
    run_markers = ("adaptive-state.json", "adaptive-win.json", "shots.jsonl", "run.log", "hunt-plan-adaptive.json")
    if any((root / m).is_file() for m in run_markers) or any(root.glob("boot-*.log")) or any(root.glob("boot-*.out")):
        if not run_prefix or root.name.startswith(run_prefix):
            runs.append(root)
    try:
        for child in root.iterdir():
            if child.is_symlink() or not child.is_dir():
                continue
            if run_prefix and not child.name.startswith(run_prefix):
                continue
            if child.name in ("plans", "reports", "a100-backups", "bin", "__pycache__"):
                continue
            try:
                has_data = (
                    any((child / m).is_file() for m in run_markers)
                    or any(child.glob("boot-*.*"))
                    or any(child.glob("hunt-plan*.json"))
                    or any(child.glob("*shots*.jsonl"))
                )
            except OSError:
                has_data = False
            if has_data:
                runs.append(child)
    except OSError:
        pass

    def _run_mtime(p: Path) -> int:
        best = 0
        try:
            best = p.stat().st_mtime_ns
            for fn in ("adaptive-win.json", "adaptive-state.json", "shots.jsonl", "run.log"):
                fp = p / fn
                if fp.is_file() and not fp.is_symlink():
                    best = max(best, fp.stat().st_mtime_ns)
            for fp in p.glob("boot-*.*"):
                if fp.is_file() and not fp.is_symlink():
                    best = max(best, fp.stat().st_mtime_ns)
        except OSError:
            pass
        return best

    runs.sort(key=lambda p: (_run_mtime(p), p.name), reverse=True)
    return runs


def _parse_shots_jsonl(path: Path, run_name: str, default_fast: bool | None = None) -> list[dict]:
    rows = _read_jsonl_safe(path, max_lines=300)
    out = []
    _, file_ms = _mtime_iso(path)
    for idx, rec in enumerate(rows):
        if rec.get("event") == "timing_summary" or rec.get("kind") == "summary":
            continue
        raw_out = rec.get("outcome") or rec.get("kind") or rec.get("result") or "under"
        v_mv = _safe_int(rec.get("v_mv") if "v_mv" in rec else (rec.get("v_dip_mv") if "v_dip_mv" in rec else rec.get("v")))
        pw_us = _safe_int(rec.get("pw_us") if "pw_us" in rec else rec.get("pw"))
        delay_us = _safe_int(rec.get("delay_us") if "delay_us" in rec else rec.get("delay"))
        trough_mv = _safe_int(rec.get("trough_mv"))
        base_mv = _safe_int(rec.get("base_mv"))
        temp_raw = _safe_int(rec.get("temp_raw") if "temp_raw" in rec else rec.get("boot_temp_raw"))
        temp_c = _safe_float(rec.get("temp_c"))
        fast_val = rec.get("fast_shot")
        if fast_val is None:
            fast_val = bool(rec.get("fast")) if "fast" in rec else bool(default_fast)
        ts = str(rec.get("ts") or rec.get("time") or "")
        sort_ms = _parse_iso_ms(ts) or (file_ms + idx)
        time_disp = ts[11:19] if len(ts) >= 19 and "T" in ts else ts
        regs = {}
        if isinstance(rec.get("regs"), dict):
            for rk in ("DSOV", "GFW", "CRC", "PLM", "FUSECTRL"):
                if rec["regs"].get(rk) is not None:
                    regs[rk] = str(rec["regs"][rk])
        notes_val = rec.get("notes") or rec.get("reason") or ""
        out.append({
            "n": _safe_int(rec.get("shot_n") if "shot_n" in rec else rec.get("n"), idx),
            "run": run_name,
            "time": redact_text(time_disp),
            "phase": redact_text(rec.get("phase") or ""),
            "regime": redact_text(rec.get("regime") or ""),
            "v_mv": v_mv,
            "pw_us": pw_us,
            "delay_us": delay_us,
            "trough_mv": trough_mv,
            "base_mv": base_mv,
            "temp_raw": temp_raw,
            "temp_c": temp_c,
            "fast_shot": bool(fast_val),
            "outcome": _normalize_outcome(raw_out),
            "raw_outcome": redact_text(str(raw_out)),
            "notes": redact_text(notes_val),
            "regs": regs,
            "t_total_ms": _safe_float(rec.get("t_total_ms")),
            "shots_per_sec": _safe_float(rec.get("shots_per_sec")),
            "sort_ms": sort_ms,
        })
    return out


def _scan_hunt(root: Path, run_prefix: str, profile_dir: Path | None) -> tuple[dict, list[dict], dict]:
    """Scan hunt telemetry across adaptive-state, adaptive-win, shots.jsonl, run.log, and boot logs."""
    runs = _discover_run_dirs(root, run_prefix)
    timeline = []
    meta_out = {
        "card": "", "die_id_short": "", "bdf": "", "driver": "",
        "sm_active": None, "sm_ceiling": None, "run_status": "IDLE",
        "active_run": None, "latest_run_ms": 0,
    }
    empty_hunt = {
        "active_run": "",
        "run_count": len(runs),
        "mode": "",
        "fast_shot": False,
        "mode_badge": "standard",
        "planner_phase": "",
        "v_range_mv": [],
        "d_card_mv": None,
        "warm_start": None,
        "win": None,
        "kpis": {
            "total_shots": 0, "holds": 0, "poisons": 0, "reboots": 0, "no_effect": 0,
            "best_trough_mv": None, "latest_temp_raw": None, "latest_temp_c": None,
            "shots_per_sec": None,
        },
        "shots": [],
    }
    if not runs:
        return empty_hunt, timeline, meta_out

    active = runs[0]
    run_name = active.name if active != root else root.name
    run_started_iso = ""
    run_started_ms = None
    run_start_hms = ""
    run_end_hms = ""
    run_stopped_reason = ""
    run_updated_iso, run_updated_ms = _mtime_iso(active)
    meta_out["latest_run_ms"] = run_updated_ms

    # 1. hunt-plan*.json
    hunt_mode = ""
    fast_shot_flag = None
    v_range = []
    warm_start = None
    for hp in sorted(active.glob("hunt-plan*.json")):
        hdata = _read_json_safe(hp)
        if not isinstance(hdata, dict):
            continue
        ad = hdata.get("adaptive") if isinstance(hdata.get("adaptive"), dict) else {}
        env = hdata.get("env") if isinstance(hdata.get("env"), dict) else {}
        hunt_mode = str(ad.get("mode") or hdata.get("phase") or hunt_mode)
        if "fast_shot" in hdata:
            fast_shot_flag = bool(hdata["fast_shot"])
        elif "fast_shot" in ad:
            fast_shot_flag = bool(ad["fast_shot"])
        elif "FAST_SHOT" in env:
            fast_shot_flag = str(env["FAST_SHOT"]) in ("1", "true", "True")
        if ad.get("min_v") is not None and ad.get("max_v") is not None:
            v_range = [_safe_int(ad.get("min_v")), _safe_int(ad.get("max_v"))]
        if ad.get("die_id_sha256") and not meta_out["die_id_short"]:
            meta_out["die_id_short"] = safe_die_short(ad.get("die_id_sha256"))
        ws = ad.get("warm_start")
        if isinstance(ws, dict):
            warm_start = {
                "v_mv": _safe_int(ws.get("v_dip_mv") if "v_dip_mv" in ws else ws.get("v_mv")),
                "pw_us": _safe_int(ws.get("pw_us") if "pw_us" in ws else ws.get("pw")),
                "delay_us": _safe_int(ws.get("delay_us") if "delay_us" in ws else ws.get("delay")),
                "regime": redact_text(ws.get("regime") or ""),
                "trough_mv": _safe_int(ws.get("trough_mv")),
                "base_mv": _safe_int(ws.get("base_mv")),
            }

    # 2. run.log
    rlog = active / "run.log"
    if rlog.is_file() and not rlog.is_symlink():
        r_iso, r_ms = _mtime_iso(rlog)
        run_updated_ms = max(run_updated_ms, r_ms)
        if r_ms == run_updated_ms:
            run_updated_iso = r_iso
        try:
            for raw in rlog.read_text(encoding="utf-8", errors="replace").splitlines()[:200]:
                ln = raw.strip()
                if m := _RUN_HDR_RE.match(ln):
                    if not hunt_mode:
                        hunt_mode = m.group(1)
                    if m.group(3) and not meta_out["card"]:
                        meta_out["card"] = m.group(3)
                    run_started_iso = m.group(4)
                    run_started_ms = _parse_iso_ms(run_started_iso)
                    if len(run_started_iso) >= 19:
                        run_start_hms = run_started_iso[11:19]
                    timeline.append({
                        "ts": run_started_iso, "sort_ms": run_started_ms or r_ms,
                        "category": "shots", "badge": "HUNT", "tone": "info",
                        "title": redact_text(f"Hunt started ({m.group(1)}): {m.group(2)}"),
                        "detail": f"Run {run_name}", "source": f"{run_name}/run.log",
                    })
                elif m := _HOLD_SEEN_RE.match(ln):
                    meta_out["run_status"] = "HOLD"
                    run_end_hms = m.group(1)
                    hold_sort_ms = r_ms
                    if run_started_iso and len(run_started_iso) >= 10:
                        tz_suf = "Z" if run_started_iso.endswith("Z") else ""
                        hold_sort_ms = _parse_iso_ms(f"{run_started_iso[:10]}T{m.group(1)}{tz_suf}") or r_ms
                    timeline.append({
                        "ts": m.group(1), "sort_ms": hold_sort_ms,
                        "category": "shots", "badge": "HOLD", "tone": "ok",
                        "title": redact_text(m.group(2) or "Goldilocks hold observed"),
                        "detail": f"Run {run_name}", "source": f"{run_name}/run.log",
                    })
                elif m := _RUN_STOP_RE.match(ln):
                    run_stopped_reason = redact_text(m.group(1))
                    run_end_hms = m.group(2)
                    if "HOLD" in run_stopped_reason.upper() or "HELD" in run_stopped_reason.upper():
                        meta_out["run_status"] = "HOLD"
                    elif meta_out["run_status"] != "HOLD":
                        meta_out["run_status"] = "STOPPED"
        except OSError:
            pass

    # 3. adaptive-state.json
    planner_phase = ""
    d_card_mv = None
    state_shots = []
    astate_p = active / "adaptive-state.json"
    astate = _read_json_safe(astate_p) if astate_p.is_file() else None
    if isinstance(astate, dict):
        as_iso, as_ms = _mtime_iso(astate_p)
        run_updated_ms = max(run_updated_ms, as_ms)
        if as_ms == run_updated_ms:
            run_updated_iso = as_iso
        hunt_mode = str(astate.get("mode") or hunt_mode)
        planner_phase = redact_text(astate.get("phase") or astate.get("planner_class") or "")
        if astate.get("min_v") is not None and astate.get("max_v") is not None:
            v_range = [_safe_int(astate.get("min_v")), _safe_int(astate.get("max_v"))]
        d_card_mv = _safe_float(astate.get("d_card_mv"))
        if "fast_shot" in astate:
            fast_shot_flag = bool(astate["fast_shot"])
        if astate.get("die_id_sha256") and not meta_out["die_id_short"]:
            meta_out["die_id_short"] = safe_die_short(astate.get("die_id_sha256"))
        if astate.get("card") and not meta_out["card"]:
            meta_out["card"] = redact_text(astate.get("card"))
        if isinstance(astate.get("warm_start"), dict) and warm_start is None:
            ws = astate["warm_start"]
            warm_start = {
                "v_mv": _safe_int(ws.get("v_dip_mv") if "v_dip_mv" in ws else ws.get("v_mv")),
                "pw_us": _safe_int(ws.get("pw_us") if "pw_us" in ws else ws.get("pw")),
                "delay_us": _safe_int(ws.get("delay_us") if "delay_us" in ws else ws.get("delay")),
                "regime": redact_text(ws.get("regime") or ""),
                "trough_mv": _safe_int(ws.get("trough_mv")),
                "base_mv": _safe_int(ws.get("base_mv")),
            }
        raw_hist = astate.get("shots") if isinstance(astate.get("shots"), list) else astate.get("history")
        if isinstance(raw_hist, list):
            for idx, rec in enumerate(raw_hist[-250:]):
                if not isinstance(rec, dict):
                    continue
                raw_out = rec.get("outcome") or rec.get("kind") or "under"
                ts = str(rec.get("ts") or rec.get("time") or "")
                state_shots.append({
                    "n": _safe_int(rec.get("shot_n") if "shot_n" in rec else rec.get("n"), idx + 1),
                    "run": run_name,
                    "time": redact_text(ts[11:19] if len(ts) >= 19 and "T" in ts else ts),
                    "phase": redact_text(rec.get("phase") or planner_phase),
                    "regime": redact_text(rec.get("regime") or ""),
                    "v_mv": _safe_int(rec.get("v_mv") if "v_mv" in rec else rec.get("v_dip_mv")),
                    "pw_us": _safe_int(rec.get("pw_us") if "pw_us" in rec else rec.get("pw")),
                    "delay_us": _safe_int(rec.get("delay_us") if "delay_us" in rec else rec.get("delay")),
                    "trough_mv": _safe_int(rec.get("trough_mv")),
                    "base_mv": _safe_int(rec.get("base_mv")),
                    "temp_raw": _safe_int(rec.get("temp_raw")),
                    "temp_c": _safe_float(rec.get("temp_c")),
                    "fast_shot": bool(rec.get("fast_shot", fast_shot_flag)),
                    "outcome": _normalize_outcome(raw_out),
                    "raw_outcome": redact_text(str(raw_out)),
                    "notes": redact_text(rec.get("notes") or rec.get("reason") or ""),
                    "regs": {},
                    "t_total_ms": _safe_float(rec.get("t_total_ms")),
                    "shots_per_sec": _safe_float(rec.get("shots_per_sec")),
                    "sort_ms": _parse_iso_ms(ts) or (as_ms + idx),
                })

    # 4. adaptive-win.json (and warm-start-die-*.json fallback)
    win_obj = None
    awin_p = active / "adaptive-win.json"
    awin = _read_json_safe(awin_p) if awin_p.is_file() else None
    if isinstance(awin, dict):
        aw_iso, aw_ms = _mtime_iso(awin_p)
        run_updated_ms = max(run_updated_ms, aw_ms)
        if aw_ms == run_updated_ms:
            run_updated_iso = aw_iso
        shot_d = awin.get("shot") if isinstance(awin.get("shot"), dict) else {}
        regs_d = awin.get("regs") if isinstance(awin.get("regs"), dict) else {}
        clean_regs = {k: str(regs_d[k]) for k in ("DSOV", "GFW", "CRC", "PLM", "FUSECTRL") if k in regs_d}
        tag_s = str(awin.get("tag") or "")
        if tag_s.startswith("card ") and not meta_out["card"]:
            meta_out["card"] = redact_text(tag_s[5:].strip())
        if awin.get("die_id_sha256") and not meta_out["die_id_short"]:
            meta_out["die_id_short"] = safe_die_short(awin.get("die_id_sha256"))
        win_obj = {
            "v_mv": _safe_int(shot_d.get("v_dip_mv") if "v_dip_mv" in shot_d else awin.get("v_mv")),
            "pw_us": _safe_int(shot_d.get("pw_us") if "pw_us" in shot_d else awin.get("pw")),
            "delay_us": _safe_int(shot_d.get("delay_us") if "delay_us" in shot_d else awin.get("delay")),
            "trough_mv": _safe_int(awin.get("trough_mv")),
            "base_mv": _safe_int(awin.get("base_mv")),
            "temp_raw": _safe_int(awin.get("boot_temp_raw")),
            "regime": redact_text(shot_d.get("regime") or ""),
            "phase": redact_text(shot_d.get("phase") or ""),
            "timestamp": redact_text(awin.get("timestamp") or aw_iso),
            "shots_this_boot": _safe_int(awin.get("shots_this_boot")),
            "total_shots": _safe_int(awin.get("total_shots")),
            "die_verified": bool(awin.get("die_verified", False)),
            "regs": clean_regs,
        }
        meta_out["run_status"] = "HOLD"

    if warm_start is None:
        ws_dirs = [active]
        if profile_dir and profile_dir.is_dir():
            ws_dirs.append(profile_dir)
        for wd in ws_dirs:
            cands = sorted(wd.glob("warm-start-die-*.json"), key=lambda p: p.stat().st_mtime_ns if p.is_file() else 0, reverse=True)
            for wp in cands:
                wdata = _read_json_safe(wp)
                if not isinstance(wdata, dict):
                    continue
                if meta_out["die_id_short"] and safe_die_short(wdata.get("die_id_sha256")) and safe_die_short(wdata.get("die_id_sha256")) != meta_out["die_id_short"]:
                    continue
                sd = wdata.get("shot") if isinstance(wdata.get("shot"), dict) else wdata
                warm_start = {
                    "v_mv": _safe_int(sd.get("v_dip_mv") if "v_dip_mv" in sd else sd.get("v_mv")),
                    "pw_us": _safe_int(sd.get("pw_us") if "pw_us" in sd else sd.get("pw")),
                    "delay_us": _safe_int(sd.get("delay_us") if "delay_us" in sd else sd.get("delay")),
                    "regime": redact_text(sd.get("regime") or ""),
                    "trough_mv": _safe_int(wdata.get("trough_mv")),
                    "base_mv": _safe_int(wdata.get("base_mv")),
                }
                break
            if warm_start:
                break

    # 5. shots.jsonl + boot-*.log/.out shot lines
    jsonl_shots = []
    for jp in sorted(active.glob("*shots*.jsonl")) + sorted(active.glob("adaptive-timing*.jsonl")):
        if jp.is_file() and not jp.is_symlink():
            _, j_ms = _mtime_iso(jp)
            run_updated_ms = max(run_updated_ms, j_ms)
            jsonl_shots.extend(_parse_shots_jsonl(jp, run_name, fast_shot_flag))

    boot_sources = {}
    for bp in active.glob("boot-*.*"):
        m = ATTEMPT.fullmatch(bp.name)
        if not m or bp.is_symlink() or not bp.is_file():
            continue
        num, ext = int(m.group(1)), m.group(2)
        if num not in boot_sources or ext == "log":
            boot_sources[num] = bp

    boot_shots = []
    latest_temp_raw = None
    for num in sorted(boot_sources):
        bp = boot_sources[num]
        try:
            st = bp.stat()
            b_ms = st.st_mtime_ns // 1_000_000
            run_updated_ms = max(run_updated_ms, b_ms)
            bmeta, bshots = _parse_boot_telemetry(str(bp), st.st_ino, st.st_size, st.st_mtime_ns, run_name)
        except OSError:
            continue
        if bmeta["card"] and not meta_out["card"]:
            meta_out["card"] = bmeta["card"]
        if bmeta["bdf"] and not meta_out["bdf"]:
            meta_out["bdf"] = bmeta["bdf"]
        if bmeta["driver"]:
            meta_out["driver"] = bmeta["driver"]
        if bmeta["sm_active"] is not None:
            meta_out["sm_active"] = bmeta["sm_active"]
        if bmeta["sm_ceiling"] is not None:
            meta_out["sm_ceiling"] = bmeta["sm_ceiling"]
        if bmeta["die_id_short"] and not meta_out["die_id_short"]:
            meta_out["die_id_short"] = bmeta["die_id_short"]
        if bmeta["mode"] and not hunt_mode:
            hunt_mode = bmeta["mode"]
        if bmeta["fast_shot"] is not None and fast_shot_flag is None:
            fast_shot_flag = bmeta["fast_shot"]
        if bmeta["temp_raw"] is not None:
            latest_temp_raw = bmeta["temp_raw"]
        if bmeta["held"]:
            meta_out["run_status"] = "HOLD"
        boot_shots.extend(bshots)

    shots = jsonl_shots if jsonl_shots else (boot_shots if boot_shots else state_shots)
    if jsonl_shots and boot_shots:
        by_n = {s["n"]: s for s in boot_shots}
        for s in shots:
            bs = by_n.get(s["n"])
            if bs:
                if s["trough_mv"] is None:
                    s["trough_mv"] = bs["trough_mv"]
                if s["base_mv"] is None:
                    s["base_mv"] = bs["base_mv"]
                if s["pw_us"] is None:
                    s["pw_us"] = bs["pw_us"]
                if s["delay_us"] is None:
                    s["delay_us"] = bs["delay_us"]
                if s["temp_raw"] is None:
                    s["temp_raw"] = bs["temp_raw"]
                if not s["phase"]:
                    s["phase"] = bs["phase"]
                if not s["regime"]:
                    s["regime"] = bs["regime"]

    if not shots and win_obj:
        shots.append({
            "n": win_obj.get("shots_this_boot") or win_obj.get("total_shots") or 1,
            "run": run_name,
            "time": str(win_obj.get("timestamp") or "")[11:19],
            "phase": win_obj.get("phase") or "",
            "regime": win_obj.get("regime") or "",
            "v_mv": win_obj.get("v_mv"),
            "pw_us": win_obj.get("pw_us"),
            "delay_us": win_obj.get("delay_us"),
            "trough_mv": win_obj.get("trough_mv"),
            "base_mv": win_obj.get("base_mv"),
            "temp_raw": win_obj.get("temp_raw"),
            "temp_c": None,
            "fast_shot": bool(fast_shot_flag),
            "outcome": "HOLD",
            "raw_outcome": "goldilocks",
            "notes": "adaptive-win hold",
            "regs": win_obj.get("regs") or {},
            "t_total_ms": None,
            "shots_per_sec": None,
            "sort_ms": run_updated_ms,
        })

    holds = sum(1 for s in shots if s["outcome"] == "HOLD")
    poisons = sum(1 for s in shots if s["outcome"] == "POISON")
    reboots = sum(1 for s in shots if s["outcome"] == "REBOOT")
    no_effect = sum(1 for s in shots if s["outcome"] == "NO_EFFECT")
    troughs = [s["trough_mv"] for s in shots if s["trough_mv"] is not None]
    best_trough = min(troughs) if troughs else (win_obj["trough_mv"] if win_obj and win_obj.get("trough_mv") is not None else None)
    latest_temp_c = None
    for s in reversed(shots):
        if latest_temp_raw is None and s["temp_raw"] is not None:
            latest_temp_raw = s["temp_raw"]
        if latest_temp_c is None and s["temp_c"] is not None:
            latest_temp_c = s["temp_c"]
    if latest_temp_raw is None and win_obj and win_obj.get("temp_raw") is not None:
        latest_temp_raw = win_obj["temp_raw"]
    sps_vals = [s["shots_per_sec"] for s in shots if s.get("shots_per_sec") is not None]
    avg_sps = round(sum(sps_vals) / len(sps_vals), 2) if sps_vals else None

    if fast_shot_flag is None:
        fast_shot_flag = any(s.get("fast_shot") for s in shots)
    if meta_out["run_status"] == "IDLE" and shots:
        now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        meta_out["run_status"] = "RUNNING" if (now_ms - run_updated_ms) < 300_000 else "STOPPED"

    notable = [s for s in shots if s["outcome"] in ("HOLD", "POISON", "REBOOT")]
    recent_tail = shots[-15:]
    seen_ids = set()
    for s in notable + recent_tail:
        key = (s["run"], s["n"], s["raw_outcome"])
        if key in seen_ids:
            continue
        seen_ids.add(key)
        tone = {"HOLD": "ok", "POISON": "danger", "REBOOT": "warn"}.get(s["outcome"], "muted")
        bits = []
        if s["v_mv"] is not None:
            bits.append(f"v={s['v_mv']} mV")
        if s["pw_us"] is not None:
            bits.append(f"pw={s['pw_us']} us")
        if s["delay_us"] is not None:
            bits.append(f"d={s['delay_us']} us")
        if s["trough_mv"] is not None:
            bits.append(f"trough={s['trough_mv']} mV")
        if s["phase"]:
            bits.append(s["phase"])
        if s["notes"]:
            bits.append(s["notes"])
        timeline.append({
            "ts": s["time"] or run_updated_iso,
            "sort_ms": s.get("sort_ms") or run_updated_ms,
            "category": "shots",
            "badge": s["outcome"],
            "tone": tone,
            "title": f"Shot #{s['n']} {s['raw_outcome']}",
            "detail": ", ".join(bits) if bits else run_name,
            "source": run_name,
        })

    elapsed_s = None
    if run_start_hms and run_end_hms:
        diff_s = (seconds(run_end_hms) - seconds(run_start_hms)) % 86400
        if diff_s < 43200:
            elapsed_s = diff_s
    if elapsed_s is None and run_started_ms and run_updated_ms and run_updated_ms >= run_started_ms:
        elapsed_s = int((run_updated_ms - run_started_ms) // 1000)

    meta_out["active_run"] = {
        "name": redact_text(run_name),
        "mode": redact_text(hunt_mode or "standard"),
        "fast_shot": bool(fast_shot_flag),
        "started_at": run_started_iso or None,
        "updated_at": run_updated_iso or None,
        "elapsed_s": elapsed_s,
        "status": meta_out["run_status"],
        "stopped_reason": run_stopped_reason,
        "source_runs": len(runs),
    }

    hunt_out = {
        "active_run": redact_text(run_name),
        "run_count": len(runs),
        "mode": redact_text(hunt_mode or "standard"),
        "fast_shot": bool(fast_shot_flag),
        "mode_badge": "fast-shot" if fast_shot_flag else "standard",
        "planner_phase": planner_phase,
        "v_range_mv": [v for v in v_range if v is not None],
        "d_card_mv": d_card_mv,
        "warm_start": warm_start,
        "win": win_obj,
        "kpis": {
            "total_shots": len(shots),
            "holds": holds,
            "poisons": poisons,
            "reboots": reboots,
            "no_effect": no_effect,
            "best_trough_mv": best_trough,
            "latest_temp_raw": latest_temp_raw,
            "latest_temp_c": latest_temp_c,
            "shots_per_sec": avg_sps,
        },
        "shots": shots[-250:],
    }
    return hunt_out, timeline, meta_out


def _first_card_die_from_entry(val) -> tuple[str, str]:
    items = [val] if isinstance(val, dict) else (val if isinstance(val, list) else [])
    for it in items:
        if not isinstance(it, dict):
            continue
        c = str(it.get("card") or "").strip()
        d = safe_die_short(it.get("die_id_sha256"))
        if c or d:
            return c, d
    return "", ""


def _scan_burnstate(root: Path, profile_dir: Path | None) -> tuple[dict, list[dict]]:
    """Read burnstate.json / bench-burnstate.json, sidecars, and burnstate-journal.jsonl strictly read-only."""
    timeline = []
    summary = {
        "present": False, "card": "", "die_id_short": "", "armed": False, "armed_boot_short": "",
        "cycled_boot_short": "", "verify_owed": False, "media_owed": False, "suspect": False,
        "replan_required": False, "partial_pending": False, "corrupt": False, "conflict": False,
        "reason": "", "last_verify_rc": None, "last_verified_at": "", "last_media_ack_at": "",
        "updated_at": "", "updated_ms": 0, "fresh_cold_count": 0, "journal_events_count": 0,
        "_gpu_uuid": "", "_last_verify_card": "", "_last_verify_die": "", "_last_verify_dsov": None,
        "_has_last_verified_at": False, "_has_last_verify_ts": False,
        "_burnstate_verify_records": [], "_journal_verify_records": [],
    }

    def _fill_summary_id(card_raw, die_raw) -> None:
        c_disp = redact_text(card_raw or "")
        c_norm = _norm_card_label(c_disp)
        d_norm = safe_die_short(die_raw)
        cur_c_norm = _norm_card_label(summary["card"])
        cur_d_norm = safe_die_short(summary["die_id_short"])
        if cur_c_norm and c_norm and cur_c_norm != c_norm:
            return
        if cur_d_norm and d_norm and not _dies_match(cur_d_norm, d_norm):
            return
        if c_disp and not summary["card"]:
            summary["card"] = c_disp
        if d_norm and not summary["die_id_short"]:
            summary["die_id_short"] = d_norm
    search_dirs = []
    if profile_dir and profile_dir.is_dir():
        search_dirs.append(profile_dir)
    if root not in search_dirs:
        search_dirs.append(root)
    if root.parent != root and root.parent not in search_dirs and any(
        (root.parent / fn).is_file() for fn in ("bench-burnstate.json", "burnstate.json", "burnstate-journal.jsonl")
    ):
        search_dirs.append(root.parent)

    bs_path = None
    for d in search_dirs:
        for fn in ("bench-burnstate.json", "burnstate.json"):
            cand = d / fn
            if cand.is_file() and not cand.is_symlink():
                bs_path = cand
                break
        if bs_path:
            break

    if bs_path:
        raw = _read_json_safe(bs_path)
        bs_iso, bs_ms = _mtime_iso(bs_path)
        summary["present"] = True
        summary["updated_at"] = bs_iso
        summary["updated_ms"] = bs_ms
        if not isinstance(raw, dict):
            summary["corrupt"] = True
            summary["reason"] = "unreadable burnstate"
        else:
            armed_raw = str(raw.get("armed_boot_id") or "").strip()
            if armed_raw == "__corrupt__":
                summary["corrupt"] = True
            elif armed_raw == "__conflict__":
                summary["conflict"] = True
            elif armed_raw:
                summary["armed"] = True
                summary["armed_boot_short"] = short_id(armed_raw, 8)
            cycled_raw = str(raw.get("cycled_boot_id") or "").strip()
            if cycled_raw:
                summary["cycled_boot_short"] = short_id(cycled_raw, 8)
            summary["verify_owed"] = bool(raw.get("verify_required") or raw.get("verify_required_list"))
            summary["media_owed"] = bool(raw.get("media_functional_owed"))
            summary["suspect"] = bool(raw.get("suspect") or raw.get("suspect_list"))
            summary["replan_required"] = bool(raw.get("replan_required"))
            summary["partial_pending"] = bool(raw.get("partial_pending"))
            summary["reason"] = redact_text(raw.get("reason") or "")

            lv_at = str(raw.get("last_verified_at") or "").strip()
            lv_ts = str(raw.get("last_verify_ts") or "").strip()
            summary["_has_last_verified_at"] = bool(lv_at)
            summary["_has_last_verify_ts"] = bool(lv_ts)
            lv_at_ms = _parse_iso_ms(lv_at) or 0
            lv_ts_ms = _parse_iso_ms(lv_ts) or 0
            if lv_at and (not lv_ts or lv_at_ms > lv_ts_ms):
                summary["last_verified_at"] = redact_text(lv_at)
                summary["last_verify_rc"] = _safe_int(
                    raw.get("last_verified_rc") if "last_verified_rc" in raw else raw.get("last_verify_rc")
                )
            elif lv_ts:
                summary["last_verified_at"] = redact_text(lv_ts)
                summary["last_verify_rc"] = _safe_int(
                    raw.get("last_verify_rc") if "last_verify_rc" in raw else raw.get("last_verified_rc")
                )
            else:
                summary["last_verify_rc"] = _safe_int(
                    raw.get("last_verify_rc") if "last_verify_rc" in raw else raw.get("last_verified_rc")
                )

            summary["_last_verify_dsov"] = _safe_int(raw.get("last_verify_dsov"))
            summary["last_media_ack_at"] = redact_text(raw.get("last_media_ack_at") or "")
            summary["_gpu_uuid"] = _norm_gpu_uuid(raw.get("gpu_uuid"))
            if raw.get("ts"):
                summary["updated_at"] = redact_text(raw.get("ts"))
                summary["updated_ms"] = _parse_iso_ms(raw.get("ts")) or bs_ms

            top_card = redact_text(raw.get("card") or "")
            top_die = safe_die_short(raw.get("die_id_sha256"))
            if top_card:
                summary["card"] = top_card
            if top_die:
                summary["die_id_short"] = top_die

            fcc = raw.get("fresh_cold_captures")
            fcc_list = (
                [e for e in fcc if isinstance(e, dict)]
                if isinstance(fcc, list)
                else (
                    sorted(
                        [e for e in fcc.values() if isinstance(e, dict)],
                        key=lambda e: (_parse_iso_ms(e.get("ts") or "") or 0, str(e.get("card") or "")),
                    )
                    if isinstance(fcc, dict)
                    else []
                )
            )
            if fcc_list:
                summary["fresh_cold_count"] = len(fcc_list)
                latest_fc = fcc_list[-1]
                if isinstance(latest_fc, dict):
                    _fill_summary_id(latest_fc.get("card"), latest_fc.get("die_id_sha256"))
                    fc_ms = _parse_iso_ms(latest_fc.get("ts")) or bs_ms
                    timeline.append({
                        "ts": redact_text(latest_fc.get("ts") or bs_iso),
                        "sort_ms": fc_ms,
                        "category": "burn",
                        "badge": "COLD",
                        "tone": "ok" if latest_fc.get("dsov") == 1 else "warn",
                        "title": f"Fresh cold capture ({redact_text(latest_fc.get('card') or 'card')})",
                        "detail": f"DSOV={latest_fc.get('dsov')} die={safe_die_short(latest_fc.get('die_id_sha256'))[:8]}",
                        "source": bs_path.name,
                    })
            for fld in ("verify_required", "verify_required_list", "media_functional_owed"):
                fc_card, fc_die = _first_card_die_from_entry(raw.get(fld))
                _fill_summary_id(fc_card, fc_die)

            # Bind each verification attempt strictly to identity recorded for that attempt;
            # never backfill missing verify die ID from fresh_cold_captures or another card.
            lv_card = redact_text(raw.get("last_verify_card") or "")
            lv_die = safe_die_short(raw.get("last_verify_die_id_sha256") or raw.get("last_verify_die"))
            lvd_card = redact_text(raw.get("last_verified_card") or "")
            lvd_die = safe_die_short(raw.get("last_verified_die_id_sha256") or raw.get("last_verified_die"))

            if not summary["card"] and not summary["die_id_short"] and lv_card:
                summary["card"] = lv_card
                if lv_die:
                    summary["die_id_short"] = lv_die

            if lv_card or lv_die:
                att_card, att_die = lv_card, lv_die
            else:
                att_card, att_die = top_card, top_die

            if lvd_card or lvd_die:
                clr_card, clr_die = lvd_card, lvd_die
            elif lv_card or lv_die:
                clr_card, clr_die = lv_card, lv_die
            else:
                clr_card, clr_die = top_card, top_die

            summary["_last_verify_card"] = att_card
            summary["_last_verify_die"] = att_die

            if ("last_verify_rc" in raw) or bool(lv_ts) or (("last_verify_dsov" in raw) and not lv_at):
                att_rc = _safe_int(raw.get("last_verify_rc"))
                att_dsov = _safe_int(raw.get("last_verify_dsov"))
                att_failed = (att_rc is not None and att_rc not in (0, 7, 8)) or (att_dsov is not None and att_dsov != 1)
                att_passed = (not att_failed) and bool(lv_ts) and (att_rc in (0, 7, 8))
                if att_failed or att_passed:
                    summary["_burnstate_verify_records"].append({
                        "source": "burnstate_attempt",
                        "card": att_card,
                        "die": att_die,
                        "rc": att_rc,
                        "dsov": att_dsov,
                        "ts": redact_text(lv_ts),
                        "ts_ms": lv_ts_ms,
                        "outcome": "fail" if att_failed else "pass",
                    })

            if bool(lv_at) or ("last_verified_rc" in raw):
                clr_rc = _safe_int(raw.get("last_verified_rc"))
                clr_dsov = _safe_int(raw.get("last_verify_dsov")) if (not lv_ts or lv_at_ms == lv_ts_ms) else None
                clr_failed = (clr_rc is not None and clr_rc not in (0, 7, 8)) or (clr_dsov is not None and clr_dsov != 1)
                clr_passed = (not clr_failed) and bool(lv_at) and (clr_rc is None or clr_rc in (0, 7, 8))
                if clr_failed or clr_passed:
                    summary["_burnstate_verify_records"].append({
                        "source": "burnstate_cleared",
                        "card": clr_card,
                        "die": clr_die,
                        "rc": clr_rc,
                        "dsov": clr_dsov,
                        "ts": redact_text(lv_at),
                        "ts_ms": lv_at_ms,
                        "outcome": "fail" if clr_failed else "pass",
                    })

    for d in search_dirs:
        sc = d / "burnstate.media-owed.json"
        if sc.is_file() and not sc.is_symlink():
            sc_data = _read_json_safe(sc)
            if isinstance(sc_data, dict):
                if sc_data.get("media_functional_owed"):
                    summary["media_owed"] = True
                if sc_data.get("partial_pending"):
                    summary["partial_pending"] = True

    for d in search_dirs:
        jp = d / "burnstate-journal.jsonl"
        if jp.is_file() and not jp.is_symlink():
            jrows = _read_jsonl_safe(jp, max_lines=200)
            summary["journal_events_count"] = len(jrows)
            for j_idx, rec in enumerate(jrows):
                ev_raw = str(rec.get("event") or "").strip().lower()
                if ev_raw in _ALL_COLD_VERIFY_JOURNAL_EVENTS:
                    vr_sub = rec.get("verify_required") if isinstance(rec.get("verify_required"), dict) else {}
                    j_card = redact_text(rec.get("card") or rec.get("last_verify_card") or vr_sub.get("card") or "")
                    j_die = safe_die_short(
                        rec.get("die_id_sha256")
                        or rec.get("die")
                        or rec.get("last_verify_die_id_sha256")
                        or vr_sub.get("die_id_sha256")
                    )
                    j_rc = _safe_int(
                        rec.get("verify_rc")
                        if "verify_rc" in rec
                        else (rec.get("last_verify_rc") if "last_verify_rc" in rec else rec.get("rc"))
                    )
                    j_dsov = _safe_int(rec.get("dsov") if "dsov" in rec else rec.get("last_verify_dsov"))
                    j_ok = rec.get("ok") if isinstance(rec.get("ok"), bool) else None
                    j_verdict = str(rec.get("verdict") or rec.get("status") or "").strip().lower()
                    j_ts = redact_text(rec.get("ts") or "")
                    j_ms = _parse_iso_ms(j_ts) or 0
                    j_failed = (
                        (ev_raw in _COLD_VERIFY_FAIL_JOURNAL_EVENTS)
                        or (j_ok is False)
                        or (j_verdict in ("fail", "failed", "error", "abandoned", "reject", "rejected"))
                        or (j_rc is not None and j_rc not in (0, 7, 8))
                        or (j_dsov is not None and j_dsov != 1)
                    )
                    if j_failed:
                        j_outcome = "fail"
                    elif ev_raw in ("verify_attempt", "record_verify_attempt"):
                        j_outcome = "pass" if (j_rc in (0, 7, 8) or j_ok is True) else ""
                    else:
                        j_outcome = "pass"
                    if j_outcome:
                        summary["_journal_verify_records"].append({
                            "source": "journal",
                            "seq": j_idx,
                            "event": ev_raw,
                            "card": j_card,
                            "die": j_die,
                            "rc": j_rc,
                            "dsov": j_dsov,
                            "ts": j_ts,
                            "ts_ms": j_ms,
                            "outcome": j_outcome,
                        })
            for rec in jrows[-30:]:
                ev = redact_text(rec.get("event") or "state")
                card = redact_text(rec.get("card") or "")
                ts = redact_text(rec.get("ts") or "")
                _fill_summary_id(card, rec.get("die_id_sha256"))
                ev_low = ev.strip().lower()
                j_rc_tl = _safe_int(
                    rec.get("verify_rc")
                    if "verify_rc" in rec
                    else (rec.get("last_verify_rc") if "last_verify_rc" in rec else rec.get("rc"))
                )
                j_dsov_tl = _safe_int(rec.get("dsov") if "dsov" in rec else rec.get("last_verify_dsov"))
                j_ok_tl = rec.get("ok") if isinstance(rec.get("ok"), bool) else None
                j_verdict_tl = str(rec.get("verdict") or rec.get("status") or "").strip().lower()
                ev_is_verify_fail = (
                    (ev_low in _COLD_VERIFY_FAIL_JOURNAL_EVENTS)
                    or (
                        ev_low in _COLD_VERIFY_JOURNAL_EVENTS
                        and (
                            (j_ok_tl is False)
                            or (j_verdict_tl in ("fail", "failed", "error", "abandoned", "reject", "rejected"))
                            or (j_rc_tl is not None and j_rc_tl not in (0, 7, 8))
                            or (j_dsov_tl is not None and j_dsov_tl != 1)
                        )
                    )
                )
                tone = (
                    "danger" if ("quarantine" in ev_low or "abandon" in ev_low or ev_is_verify_fail)
                    else ("ok" if ev_low in ("ack_media_functional", "replan_cleared") or ev_low in _COLD_VERIFY_JOURNAL_EVENTS else "warn")
                )
                detail_parts = []
                if card:
                    detail_parts.append(f"card {card}")
                if rec.get("source"):
                    detail_parts.append(f"via {redact_text(rec['source'])}")
                if isinstance(rec.get("media_receipt"), dict):
                    grps = rec["media_receipt"].get("groups") or []
                    if grps:
                        detail_parts.append("groups: " + "/".join(str(g) for g in grps))
                timeline.append({
                    "ts": ts,
                    "sort_ms": _parse_iso_ms(ts) or summary["updated_ms"],
                    "category": "burn",
                    "badge": "STATE",
                    "tone": tone,
                    "title": f"Burnstate {ev.replace('_', ' ')}",
                    "detail": ", ".join(detail_parts),
                    "source": jp.name,
                })
            break

    return summary, timeline


def _popcount(n: int) -> int:
    return bin(n & 0xFFFFFFFF).count("1")


def _snapshot_die_short_from_dict(data: dict) -> str:
    ident = data.get("identity") if isinstance(data.get("identity"), dict) else {}
    cid = data.get("card_identity") if isinstance(data.get("card_identity"), dict) else {}
    direct = safe_die_short(data.get("die_id_sha256") or ident.get("die_id_sha256") or cid.get("die_id_sha256"))
    if direct:
        return direct
    for key in ("ff_rows", "rows"):
        raw_rows = data.get(key)
        words = []
        if isinstance(raw_rows, list) and len(raw_rows) >= 16:
            for i in range(8, 16):
                v = _safe_int(raw_rows[i])
                if v is None:
                    words = []
                    break
                words.append(v & 0xFFFFFFFF)
        elif isinstance(raw_rows, dict):
            for i in range(8, 16):
                v = _safe_int(raw_rows.get(i) if i in raw_rows else raw_rows.get(str(i)))
                if v is None:
                    words = []
                    break
                words.append(v & 0xFFFFFFFF)
        if len(words) == 8:
            material = ",".join("%08x" % w for w in words).encode("utf-8")
            return hashlib.sha256(material).hexdigest()[:16]
    return ""


def _extract_snapshot_summary(path: Path, data: dict) -> dict:
    regs = data.get("regs") if isinstance(data.get("regs"), dict) else {}
    ident = data.get("identity") if isinstance(data.get("identity"), dict) else {}
    cid = data.get("card_identity") if isinstance(data.get("card_identity"), dict) else {}
    gpc_dis = _safe_int(regs.get("GPC_DISABLE"))
    fbp_dis = _safe_int(regs.get("FBP_DISABLE"))
    gpc_active = (8 - _popcount(gpc_dis & 0xFF)) if gpc_dis is not None else None
    fbp_active = (12 - _popcount(fbp_dis & 0xFFF)) if fbp_dis is not None else None
    pci_did = str(data.get("pci_did") or ident.get("device") or "").lower()
    m_name = _SNAP_RE.match(path.name)
    card_lbl = str(data.get("card") or cid.get("card_label") or (m_name.group(1) if (m_name and m_name.group(1)) else "")).strip()
    die_short = _snapshot_die_short_from_dict(data)
    gpu_uuid = _norm_gpu_uuid(data.get("gpu_uuid") or ident.get("gpu_uuid") or cid.get("gpu_uuid"))
    iso, ms = _mtime_iso(path)
    utc = str(data.get("utc") or iso)
    return {
        "file": path.name,
        "card": redact_text(card_lbl),
        "die_id_short": die_short,
        "_gpu_uuid": gpu_uuid,
        "label": redact_text(data.get("label") or (m_name.group(2) if m_name else "snapshot")),
        "utc": redact_text(utc),
        "sort_ms": _parse_iso_ms(utc) or ms,
        "bdf": redact_text(data.get("bdf") or ""),
        "pci_did": redact_text(pci_did),
        "driver": redact_text(ident.get("driver") or "none"),
        "gpc_active": gpc_active,
        "gpc_total": 8,
        "gpc_disable": regs.get("GPC_DISABLE"),
        "fbp_active": fbp_active,
        "fbp_total": 12,
        "fbp_disable": regs.get("FBP_DISABLE"),
        "vram_gib_est": (fbp_active * 8) if (fbp_active is not None and fbp_active >= 8) else None,
        "dsov": _safe_int(regs.get("DSOV")),
        "en_sw": _safe_int(regs.get("EN_SW_OVERRIDE")),
        "gfw": regs.get("GFW_BOOT_118234"),
        "crc": regs.get("CRC_STATUS"),
        "fb_lmr": regs.get("FB_LMR_100ce0"),
        "devida": regs.get("DEVIDA"),
        "sys_pipe_disable": regs.get("OPT_SYS_PIPE_DISABLE"),
        "nvdec_disable": regs.get("OPT_NVDEC_DISABLE"),
        "nvjpg_disable": regs.get("OPT_NVJPG_DISABLE"),
        "ofa_disable": regs.get("OPT_OFA_DISABLE"),
    }


def _scan_plan_and_burn(root: Path, profile_dir: Path | None, active_card: str | dict) -> tuple[dict, list[dict]]:
    """Scan active fuse plan, burn execution journals (*-burn-*.jsonl), and latest cold/postburn snapshots."""
    timeline = []
    plan_dirs = []
    for base in (profile_dir, root, root.parent if root.parent != root else None):
        if base and base.is_dir():
            if (base / "plans").is_dir():
                plan_dirs.append(base / "plans")
            plan_dirs.append(base)
    seen_d = set()
    dirs = []
    for d in plan_dirs:
        rd = d.resolve()
        if rd not in seen_d:
            seen_d.add(rd)
            dirs.append(d)

    burn_journals = []
    for d in dirs:
        try:
            for p in d.iterdir():
                if p.is_file() and not p.is_symlink() and (_BURN_JSONL_RE.match(p.name) or p.name.endswith("-burn.jsonl")):
                    burn_journals.append(p)
        except OSError:
            pass
    try:
        for sub in root.iterdir():
            if sub.is_dir() and not sub.is_symlink():
                for p in sub.glob("*-burn-*.jsonl"):
                    if p.is_file() and not p.is_symlink():
                        burn_journals.append(p)
    except OSError:
        pass
    burn_journals.sort(key=lambda p: p.stat().st_mtime_ns if p.is_file() else 0, reverse=True)

    active_id = active_card if isinstance(active_card, dict) else {"card": str(active_card or "")}
    active_card_norm = _norm_card_label(active_id.get("card"))
    active_die_norm = safe_die_short(active_id.get("die"))
    active_uuid_norm = _norm_gpu_uuid(active_id.get("gpu_uuid"))

    burn_run = None
    programmed_iff_rows = set()
    programmed_col_rows = set()
    sel_bj = None
    sel_jrows = None
    for cand_bj in burn_journals[:12]:
        cand_rows = _read_jsonl_safe(cand_bj, max_lines=300)
        start_rec = next((r for r in cand_rows if str(r.get("event") or "") == "start"), None)
        if isinstance(start_rec, dict):
            j_die = safe_die_short(start_rec.get("die_id_sha256") or start_rec.get("die_id"))
            j_card = _norm_card_label(start_rec.get("card") or "")
            if active_die_norm and j_die and not _dies_match(active_die_norm, j_die):
                continue
            if active_card_norm and j_card and j_card != active_card_norm:
                continue
        sel_bj = cand_bj
        sel_jrows = cand_rows
        break
    if sel_bj is not None and sel_jrows is not None:
        bj = sel_bj
        jrows = sel_jrows
        bj_iso, bj_ms = _mtime_iso(bj)
        mode = ""
        started_at = ""
        ended_at = ""
        rc = None
        aborted = False
        groups = []
        total_records = 0
        for rec in jrows:
            ev = str(rec.get("event") or "")
            utc = redact_text(rec.get("utc") or "")
            ev_ms = _parse_iso_ms(utc) or bj_ms
            if ev == "start":
                mode = redact_text(rec.get("mode") or "burn")
                started_at = utc
                groups = [redact_text(g) for g in (rec.get("groups") or [])]
                total_records = _safe_int(rec.get("records"), 0) or 0
                timeline.append({
                    "ts": utc or bj_iso, "sort_ms": ev_ms, "category": "burn", "badge": "BURN", "tone": "warn",
                    "title": f"Fuse burn started ({mode}, {total_records} rows)",
                    "detail": ", ".join(groups[:6]), "source": bj.name,
                })
            elif ev == "programmed":
                r = _safe_int(rec.get("row"))
                if r is not None:
                    programmed_iff_rows.add(r)
                timeline.append({
                    "ts": utc or bj_iso, "sort_ms": ev_ms, "category": "burn", "badge": "ROW", "tone": "ok",
                    "title": f"Programmed fuse row {r}",
                    "detail": redact_text(rec.get("result") or "verified"), "source": bj.name,
                })
            elif ev == "programmed-column":
                r = _safe_int(rec.get("row"))
                b = _safe_int(rec.get("bit"))
                if r is not None:
                    programmed_col_rows.add((r, b))
                timeline.append({
                    "ts": utc or bj_iso, "sort_ms": ev_ms, "category": "burn", "badge": "COL", "tone": "ok",
                    "title": f"Programmed column row {r} bit {b}",
                    "detail": redact_text(rec.get("result") or "verified"), "source": bj.name,
                })
            elif ev == "aborted":
                aborted = True
                timeline.append({
                    "ts": utc or bj_iso, "sort_ms": ev_ms, "category": "burn", "badge": "ABORT", "tone": "danger",
                    "title": f"Burn aborted before row {rec.get('before_row')}",
                    "detail": redact_text(rec.get("why") or rec.get("reason") or ""), "source": bj.name,
                })
            elif ev == "end":
                ended_at = utc
                rc = _safe_int(rec.get("rc"))
                timeline.append({
                    "ts": utc or bj_iso, "sort_ms": ev_ms, "category": "burn", "badge": "DONE" if rc == 0 else "BURN",
                    "tone": "ok" if rc == 0 else "danger",
                    "title": f"Burn finished (rc={rc}, writes={rec.get('writes', 0)})",
                    "detail": f"Mode {mode}", "source": bj.name,
                })
        burn_run = {
            "file": bj.name,
            "mode": mode or "burn",
            "started_at": started_at or bj_iso,
            "ended_at": ended_at,
            "sort_ms": _parse_iso_ms(ended_at or started_at) or bj_ms,
            "rc": rc,
            "aborted": aborted,
            "programmed_rows": sorted(programmed_iff_rows),
            "programmed_columns": [{"row": r, "bit": b} for r, b in sorted(programmed_col_rows)],
            "events_count": len(jrows),
        }

    plan_files = []
    for d in dirs:
        try:
            for p in d.iterdir():
                if p.is_file() and not p.is_symlink() and _PLAN_RE.match(p.name):
                    plan_files.append(p)
        except OSError:
            pass

    def _plan_key(p: Path):
        m = _PLAN_RE.match(p.name)
        card_match = 1 if (active_card_norm and m and _norm_card_label(m.group(1)) == active_card_norm) else 0
        mt = p.stat().st_mtime_ns if p.is_file() else 0
        return (card_match, mt)

    plan_files.sort(key=_plan_key, reverse=True)
    plan_summary = None
    for pp in plan_files[:12]:
        pdata = _read_json_safe(pp)
        if not isinstance(pdata, dict):
            continue
        m = _PLAN_RE.match(pp.name)
        p_card = str(pdata.get("card") or (m.group(1) if (m and m.group(1)) else "")).strip()
        p_die = safe_die_short(pdata.get("die_id_sha256"))
        if active_die_norm and p_die and not _dies_match(active_die_norm, p_die):
            continue
        if active_card_norm and p_card and _norm_card_label(p_card) != active_card_norm:
            continue
        if True:
            p_iso, p_ms = _mtime_iso(pp)
            analysis = pdata.get("analysis") if isinstance(pdata.get("analysis"), dict) else {}
            burn_list = pdata.get("burn") if isinstance(pdata.get("burn"), list) else []
            col_list = pdata.get("column_writes") if isinstance(pdata.get("column_writes"), list) else []
            rows_detail = []
            for cw in col_list:
                if not isinstance(cw, dict):
                    continue
                r = _safe_int(cw.get("row"))
                b = _safe_int(cw.get("bit"))
                rows_detail.append({
                    "row": r, "bit": b, "kind": "column",
                    "group": redact_text(cw.get("group") or "column"),
                    "fields": [redact_text(cw.get("name") or "")],
                    "status": "burned" if (r, b) in programmed_col_rows else "planned",
                })
            for br in burn_list:
                if not isinstance(br, dict):
                    continue
                r = _safe_int(br.get("row"))
                flds = [redact_text(x) for x in (br.get("fields") or [])]
                rows_detail.append({
                    "row": r, "bit": None, "kind": "iff",
                    "group": flds[0] if flds else "iff",
                    "fields": flds,
                    "status": "burned" if r in programmed_iff_rows else "planned",
                })
            burned_ops = sum(1 for x in rows_detail if x["status"] == "burned")
            plan_all_rows = rows_detail
            plan_summary = {
                "file": pp.name,
                "card": redact_text(p_card),
                "sku": redact_text(pdata.get("sku") or ""),
                "devid_target": redact_text(pdata.get("devid_target") or ""),
                "groups": [redact_text(g) for g in (pdata.get("groups") or [])],
                "extended_groups": [redact_text(g) for g in (pdata.get("allow_extended_groups") or [])],
                "red_groups": [redact_text(g) for g in (pdata.get("allow_red_groups") or [])],
                "burn_rows_total": len(burn_list),
                "column_writes_total": len(col_list),
                "total_ops": len(rows_detail),
                "burned_ops": burned_ops,
                "matched_ops": 0,
                "progress_source": "journal" if burned_ops else "none",
                "rows_truncated": max(0, len(rows_detail) - 40),
                "warnings_count": len(pdata.get("warnings") or []),
                "rows": rows_detail[:40],
                "target_geometry": {
                    "sm_count": _safe_int(analysis.get("sm_count")),
                    "fb_gib": _safe_int(analysis.get("fb_gib")),
                    "usable_fbp": _safe_int(analysis.get("usable_fbp")),
                },
                "updated_at": p_iso,
                "sort_ms": p_ms,
            }
            break

    snap_files = []
    for d in dirs:
        try:
            for p in d.iterdir():
                if p.is_file() and not p.is_symlink() and _SNAP_RE.match(p.name):
                    snap_files.append(p)
        except OSError:
            pass

    def _snap_key(p: Path):
        m = _SNAP_RE.match(p.name)
        card_match = 1 if (active_card_norm and m and _norm_card_label(m.group(1)) == active_card_norm) else 0
        is_ext = 1 if (m and m.group(2) == "cold-ext") else 0
        mt = p.stat().st_mtime_ns if p.is_file() else 0
        return (card_match, mt, is_ext)

    snap_files.sort(key=_snap_key, reverse=True)
    latest_snap = None
    latest_snap_raw = None
    postburn_snap = None
    postburn_snap_raw = None
    for sp in snap_files[:20]:
        sdata = _read_json_safe(sp)
        if not isinstance(sdata, dict) or not isinstance(sdata.get("regs"), dict):
            continue
        ss = _extract_snapshot_summary(sp, sdata)
        if active_die_norm and ss.get("die_id_short") and not _dies_match(active_die_norm, ss["die_id_short"]):
            continue
        if active_uuid_norm and ss.get("_gpu_uuid") and ss["_gpu_uuid"] != active_uuid_norm:
            continue
        if active_card_norm and ss.get("card") and _norm_card_label(ss["card"]) != active_card_norm:
            continue
        if latest_snap is None:
            latest_snap = ss
            latest_snap_raw = sdata
        if ss["label"] in ("post-burn", "postburn") and postburn_snap is None:
            postburn_snap = ss
            postburn_snap_raw = sdata
        if latest_snap and postburn_snap:
            break

    def _parse_u32(val):
        if val is None or isinstance(val, bool):
            return None
        try:
            return (int(str(val).strip(), 0) if isinstance(val, str) else int(val)) & 0xFFFFFFFF
        except (ValueError, TypeError):
            return None

    ref_raw = postburn_snap_raw or latest_snap_raw
    ref_ss = postburn_snap or latest_snap
    if plan_summary and plan_summary.get("burned_ops", 0) == 0 and isinstance(ref_raw, dict) and isinstance(ref_raw.get("rows"), list):
        ref_rows = ref_raw.get("rows") or []
        plan_die = safe_die_short(pdata.get("die_id_sha256")) if isinstance(locals().get("pdata"), dict) else ""
        ref_die = (ref_ss or {}).get("die_id_short") or ""
        if len(ref_rows) >= 488 and (not plan_die or not ref_die or _dies_match(plan_die, ref_die)):
            _plan_burn = pdata.get("burn") if isinstance(pdata.get("burn"), list) else []
            _plan_col = pdata.get("column_writes") if isinstance(pdata.get("column_writes"), list) else []
            _iff_word = {}
            for _br in _plan_burn:
                if isinstance(_br, dict):
                    _rr = _safe_int(_br.get("row"))
                    _ww = _parse_u32(_br.get("record") if _br.get("record") is not None else _br.get("word"))
                    if _rr is not None and _ww:
                        _iff_word[_rr] = _ww
            _col_mask = {}
            for _cw in _plan_col:
                if isinstance(_cw, dict):
                    _rr = _safe_int(_cw.get("row"))
                    _bb = _safe_int(_cw.get("bit"))
                    _dm = _parse_u32(_cw.get("delta_mask") if _cw.get("delta_mask") is not None else _cw.get("wdata"))
                    if _rr is not None and _bb is not None:
                        _col_mask[(_rr, _bb)] = _dm if _dm else (1 << _bb)
            _all_ops = locals().get("plan_all_rows") or plan_summary.get("rows") or []
            for _rd in _all_ops:
                _r = _rd.get("row")
                if not isinstance(_r, int) or _r < 0 or _r >= len(ref_rows):
                    continue
                _live_w = _parse_u32(ref_rows[_r])
                if _live_w is None:
                    continue
                if _rd.get("kind") == "iff":
                    _want_w = _iff_word.get(_r)
                    if _want_w and _live_w == _want_w:
                        _rd["status"] = "matched"
                elif _rd.get("kind") == "column":
                    _want_m = _col_mask.get((_r, _rd.get("bit")))
                    if _want_m and (_live_w & _want_m) == _want_m:
                        _rd["status"] = "matched"
            _matched_cnt = sum(1 for _x in _all_ops if _x.get("status") == "matched")
            plan_summary["matched_ops"] = _matched_cnt
            if _matched_cnt > 0:
                plan_summary["progress_source"] = "snapshot"
            plan_summary["rows"] = _all_ops[:40]

    briefs = []
    for d in dirs:
        try:
            for p in d.glob("verify-brief-*.json"):
                if p.is_file() and not p.is_symlink():
                    briefs.append(p)
        except OSError:
            pass
    briefs.sort(key=lambda p: p.stat().st_mtime_ns if p.is_file() else 0, reverse=True)
    latest_brief = None
    if briefs:
        bp = briefs[0]
        b_iso, b_ms = _mtime_iso(bp)
        b_kind = "preburn" if "preburn" in bp.name else ("prehunt" if "prehunt" in bp.name else "brief")
        latest_brief = {"file": bp.name, "kind": b_kind, "updated_at": b_iso, "sort_ms": b_ms}
        timeline.append({
            "ts": b_iso, "sort_ms": b_ms, "category": "ai", "badge": "BRIEF", "tone": "info",
            "title": f"Verification brief ready ({b_kind})",
            "detail": bp.name, "source": bp.name,
        })

    return {
        "plan": plan_summary,
        "burn_run": burn_run,
        "snapshot": latest_snap,
        "postburn_snapshot": postburn_snap,
        "latest_brief": latest_brief,
    }, timeline


def _scan_verification(root: Path, profile_dir: Path | None, active_card: str | dict) -> tuple[dict, list[dict]]:
    """Scan Stage 7 Media/ECC receipts (media-test-*.json) and HBM memory receipts (cimp.mem.receipt.v1)."""
    timeline = []
    verif_active_id = (
        dict(active_card)
        if isinstance(active_card, dict)
        else {"card": str(active_card or ""), "die": "", "bdf": "", "gpu_uuid": ""}
    )
    active_card_disp = redact_text(verif_active_id.get("card") or "")
    active_card_norm = _norm_card_label(verif_active_id.get("card"))

    search_dirs = []
    for base in (root, profile_dir, (profile_dir / "plans") if profile_dir else None, root / "plans"):
        if base and base.is_dir():
            search_dirs.append(base)
    try:
        for sub in root.iterdir():
            if sub.is_dir() and not sub.is_symlink() and sub.name not in ("a100-backups", "__pycache__"):
                search_dirs.append(sub)
    except OSError:
        pass

    seen = set()
    media_files = []
    hbm_files = []
    memtest_logs = []

    for d in search_dirs:
        rd = d.resolve()
        if rd in seen:
            continue
        seen.add(rd)
        try:
            for p in d.iterdir():
                if p.is_symlink() or not p.is_file():
                    continue
                name = p.name
                if name.startswith("media-test-") and name.endswith(".json"):
                    media_files.append(p)
                elif name.endswith(".json") and (
                    "receipt" in name.lower() or "mem" in name.lower() or "hbm" in name.lower()
                ) and not name.startswith("media-test-"):
                    hbm_files.append(p)
                elif name.endswith(".log") and "memtest" in name.lower():
                    memtest_logs.append(p)
        except OSError:
            pass

    media_files.sort(key=lambda p: (
        1 if (active_card_norm and f"-{active_card_norm}-" in p.name.lower()) else 0,
        p.stat().st_mtime_ns if p.is_file() else 0,
    ), reverse=True)
    hbm_files.sort(key=lambda p: (
        1 if (active_card_norm and active_card_norm in p.name.lower()) else 0,
        p.stat().st_mtime_ns if p.is_file() else 0,
    ), reverse=True)

    def _parse_media_file(mp: Path, mdata: dict | None = None) -> dict | None:
        if mdata is None:
            mdata = _read_json_safe(mp)
        if not isinstance(mdata, dict) or mdata.get("schema") != "cimp-media-test-v1":
            return None
        rep = mdata.get("report") if isinstance(mdata.get("report"), dict) else {}
        gpu = rep.get("gpu") if isinstance(rep.get("gpu"), dict) else {}
        post_h = rep.get("post_health") if isinstance(rep.get("post_health"), dict) else {}
        nvdec = rep.get("nvdec") if isinstance(rep.get("nvdec"), dict) else {}
        nvjpg = rep.get("nvjpg") if isinstance(rep.get("nvjpg"), dict) else {}
        ofa = rep.get("ofa") if isinstance(rep.get("ofa"), dict) else {}
        ecc = rep.get("ecc") if isinstance(rep.get("ecc"), dict) else {}
        ecc_sweep = ecc.get("sweep") if isinstance(ecc.get("sweep"), dict) else {}
        ecc_post = ecc.get("post") if isinstance(ecc.get("post"), dict) else {}
        try:
            mtime_ns = mp.stat().st_mtime_ns if mp.is_file() else 0
        except OSError:
            mtime_ns = 0
        iso, ms = _mtime_iso(mp)
        ts = redact_text(mdata.get("ts") or iso)
        sort_ms = _parse_iso_ms(ts) or ms
        mem_mib = _safe_int(gpu.get("memory_mib"))
        nvjpg_cases = nvjpg.get("cases") if isinstance(nvjpg.get("cases"), list) else []
        ofa_cases = ofa.get("cases") if isinstance(ofa.get("cases"), list) else []
        new_xids = [x for x in (rep.get("new_xids") or [])]
        new_xid_ct = _safe_int(rep.get("new_xid_count"), len(new_xids)) or 0
        errs = [redact_text(e)[:180] for e in (mdata.get("errors") or rep.get("errors") or [])[:4]]
        passed = bool(mdata.get("pass", rep.get("ok", False)))

        fn_m = _MEDIA_FILE_CARD_RE.match(mp.name)
        r_card_raw = str(mdata.get("card") or (fn_m.group(1) if fn_m else "")).strip()
        r_card_disp = redact_text(r_card_raw)
        explicitly_unverified_die = mdata.get("live_die_verified") is False
        r_die_short = "" if explicitly_unverified_die else safe_die_short(
            mdata.get("die_id_sha256") or rep.get("live_die_id_sha256")
        )
        r_uuid = _norm_gpu_uuid(
            mdata.get("gpu_uuid") or rep.get("gpu_uuid") or gpu.get("uuid") or gpu.get("gpu_uuid")
        )
        r_bdf = redact_text(gpu.get("bdf") or (rep.get("driver_state") or {}).get("bdf") or rep.get("bdf") or mdata.get("bdf") or "")
        bw = _safe_float(ecc_sweep.get("bandwidth_gibs"))
        bw_str = f"{bw:.1f} GiB/s, " if bw is not None else ""
        driver_restored = bool(rep.get("driver_restored", False))
        rst_str = "driver restored" if driver_restored else "driver not restored"

        return {
            "path": mp,
            "mtime_ns": mtime_ns,
            "ts": ts,
            "sort_ms": sort_ms,
            "card_raw": r_card_raw,
            "card_disp": r_card_disp,
            "die_short": r_die_short,
            "gpu_uuid": r_uuid,
            "bdf": r_bdf,
            "passed": passed,
            "bw_str": bw_str,
            "rst_str": rst_str,
            "new_xid_ct": new_xid_ct,
            "errs": errs,
            "media_obj": {
                "present": True,
                "file": mp.name,
                "ts": ts,
                "sort_ms": sort_ms,
                "card": r_card_disp,
                "die_id_short": r_die_short,
                "pass": passed,
                "live_die_verified": bool(mdata.get("live_die_verified", False)),
                "temp_driver_used": bool(mdata.get("temp_driver_used", False)),
                "driver_restored": driver_restored,
                "nvidia_still_loaded": bool(rep.get("nvidia_still_loaded", False)),
                "gpu_name": redact_text(gpu.get("name") or ""),
                "bdf": r_bdf,
                "pci_did": redact_text((gpu.get("pci_device_id") or (rep.get("driver_state") or {}).get("pci_did") or "").lower()),
                "memory_gib": round(mem_mib / 1024.0, 1) if mem_mib else None,
                "temp_pre_c": _safe_int(gpu.get("temp_pre_c")),
                "temp_post_c": _safe_int(post_h.get("temp_post_c")),
                "groups": [redact_text(g) for g in (mdata.get("groups") or [])],
                "nvdec": {
                    "ok": nvdec.get("ok"),
                    "active_engines": _safe_int((nvdec.get("bar0") or {}).get("active_engines"), _safe_int(nvdec.get("num_nvdecs"))),
                    "frames_decoded": _safe_int((nvdec.get("concurrent") or {}).get("frames_decoded")),
                },
                "nvjpg": {
                    "ok": nvjpg.get("ok"),
                    "cases_passed": sum(1 for c in nvjpg_cases if isinstance(c, dict) and c.get("ok")),
                    "cases_total": len(nvjpg_cases),
                },
                "ofa": {
                    "ok": ofa.get("ok"),
                    "api_version": redact_text(ofa.get("api_version") or ""),
                    "cases_passed": sum(1 for c in ofa_cases if isinstance(c, dict) and c.get("ok")),
                    "cases_total": len(ofa_cases),
                },
                "ecc": {
                    "ok": ecc.get("ok"),
                    "ecc_current": redact_text(ecc.get("ecc_post_current") or ecc.get("ecc_current") or post_h.get("ecc_current") or ""),
                    "bandwidth_gibs": bw,
                    "total_gib": _safe_int(ecc_sweep.get("total_gib")),
                    "verify_mismatches": _safe_int(ecc_sweep.get("verify_mismatches")),
                    "corr_dram": _safe_int(ecc_post.get("corr_dram"), 0),
                    "uncorr_dram": _safe_int(ecc_post.get("uncorr_dram"), 0),
                    "corr_sram": _safe_int(ecc_post.get("corr_sram"), 0),
                    "uncorr_sram": _safe_int(ecc_post.get("uncorr_sram"), 0),
                    "remapped_corr": _safe_int(ecc_post.get("remapped_corr"), 0),
                    "remapped_uncorr": _safe_int(ecc_post.get("remapped_uncorr"), 0),
                    "remapped_fail": redact_text(ecc_post.get("remapped_fail") or post_h.get("remapped_fail_post") or ""),
                },
                "new_xid_count": new_xid_ct,
                "new_xids": new_xids[:10],
                "errors": errs,
            },
        }

    def _parse_hbm_file(hp: Path, hdata: dict | None = None) -> dict | None:
        if hdata is None:
            hdata = _read_json_safe(hp)
        if not isinstance(hdata, dict):
            return None
        rep = hdata
        if hdata.get("schema") != "cimp.mem.receipt.v1":
            if isinstance(hdata.get("report"), dict) and ("verdict" in hdata["report"] or hdata["report"].get("schema") == "cimp.mem.receipt.v1"):
                rep = hdata["report"]
            elif "verdict" not in hdata or ("granularities" not in hdata and "ifttt" not in hdata and "runtime_context" not in hdata):
                return None
        try:
            mtime_ns = hp.stat().st_mtime_ns if hp.is_file() else 0
        except OSError:
            mtime_ns = 0
        iso, ms = _mtime_iso(hp)
        ts = redact_text(rep.get("ts") or rep.get("utc") or hdata.get("ts") or iso)
        sort_ms = _parse_iso_ms(ts) or ms
        cid = rep.get("card_identity") if isinstance(rep.get("card_identity"), dict) else {}
        rt = rep.get("runtime_context") if isinstance(rep.get("runtime_context"), dict) else {}
        hw_rr = rt.get("hw_remapped_rows") if isinstance(rt.get("hw_remapped_rows"), dict) else {}
        dh = rep.get("device_health") if isinstance(rep.get("device_health"), dict) else (
            hdata.get("device_health") if isinstance(hdata.get("device_health"), dict) else {}
        )
        ifttt = rep.get("ifttt") if isinstance(rep.get("ifttt"), dict) else (
            hdata.get("ifttt") if isinstance(hdata.get("ifttt"), dict) else {}
        )
        g64 = (rep.get("granularities") or {}).get("64k") if isinstance(rep.get("granularities"), dict) else None
        cand_64k = _safe_int(g64.get("unique_pages")) if isinstance(g64, dict) else None
        retired_64k = _safe_int(rt.get("driver_retired_pages_64k"))

        vram = _safe_float(rep.get("vram_gib_inferred") if rep.get("vram_gib_inferred") is not None else rep.get("vram_gib"))
        if vram is None:
            vram = _safe_float(hdata.get("vram_gib"))
        verdict_s = redact_text(rep.get("verdict") or "UNKNOWN")
        pass_ev = bool(rep.get("pass_evidence", False))
        sev = str(ifttt.get("severity") or "").lower()
        if not sev:
            if verdict_s == "CLEAN" and pass_ev:
                sev = "green"
            elif verdict_s == "INSUFFICIENT_EVIDENCE":
                sev = "cyan"
            elif verdict_s in ("WIDESPREAD_OR_SCATTERED", "OUT_OF_VRAM_BOUNDS", "NO_ADDRESSES_PARSED"):
                sev = "red"
            else:
                sev = "yellow"

        r_card_raw = str(cid.get("card_label") or rep.get("card_label") or hdata.get("card_label") or "").strip()
        r_card_disp = redact_text(r_card_raw)
        r_die_short = safe_die_short(cid.get("die_id_sha256") or rep.get("die_id_sha256"))
        r_uuid = _norm_gpu_uuid(cid.get("gpu_uuid") or rt.get("gpu_uuid") or rep.get("gpu_uuid") or hdata.get("gpu_uuid"))
        r_bdf = redact_text(cid.get("bdf") or rt.get("bdf") or rep.get("bdf") or hdata.get("bdf") or "")
        code_txt = redact_text(ifttt.get("code") or "") or verdict_s
        vram_rnd = round(vram, 1) if vram is not None else None
        iters_seen = _safe_int(rep.get("iterations_seen"), 0)

        return {
            "path": hp,
            "mtime_ns": mtime_ns,
            "ts": ts,
            "sort_ms": sort_ms,
            "card_raw": r_card_raw,
            "card_disp": r_card_disp,
            "die_short": r_die_short,
            "gpu_uuid": r_uuid,
            "bdf": r_bdf,
            "verdict_s": verdict_s,
            "code_txt": code_txt,
            "vram_rnd": vram_rnd,
            "iters_seen": iters_seen,
            "sev": sev,
            "ifttt_headline": redact_text(ifttt.get("headline") or ""),
            "hbm_obj": {
                "present": True,
                "file": hp.name,
                "ts": ts,
                "sort_ms": sort_ms,
                "card": r_card_disp,
                "die_id_short": r_die_short,
                "bdf": r_bdf,
                "verdict": verdict_s,
                "pass_evidence": pass_ev,
                "operation_ok": rep.get("operation_ok") is not False,
                "vram_gib": vram_rnd,
                "iterations_seen": iters_seen,
                "max_iteration": _safe_int(rep.get("max_iteration")),
                "event_count": _safe_int(rep.get("event_count"), 0),
                "unique_addresses": _safe_int(rep.get("unique_addresses"), 0),
                "candidate_pages_64k": cand_64k,
                "retired_pages_64k": retired_64k,
                "ecc_mode": redact_text(rt.get("ecc_mode") or ""),
                "hw_remapped_rows": {
                    "correctable": _safe_int(hw_rr.get("correctable")),
                    "uncorrectable": _safe_int(hw_rr.get("uncorrectable")),
                    "pending": hw_rr.get("pending"),
                    "failure_occurred": hw_rr.get("failure_occurred"),
                },
                "device_health_status": redact_text(dh.get("status") or ""),
                "cleared_for_production": dh.get("cleared_for_production"),
                "ifttt": {
                    "code": redact_text(ifttt.get("code") or ""),
                    "severity": redact_text(sev),
                    "stage": redact_text(ifttt.get("stage") or ""),
                    "headline": redact_text(ifttt.get("headline") or ""),
                    "steps": [redact_text(s)[:180] for s in (ifttt.get("steps") or [])[:4]],
                },
            },
        }

    def _prefilter_read_json(p: Path, needle_lower: str) -> dict | None:
        try:
            st = p.stat()
            if st.st_size <= 0 or st.st_size > _MAX_LOG_BYTES:
                return None
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if needle_lower not in raw.lower():
            return None
        try:
            obj = json.loads(raw)
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None

    display_cap = min(_MAX_DISPLAY_RECEIPTS, _MAX_IDENTITY_SCAN_FILES)
    identity_scan_truncated = (
        len(media_files) > _MAX_IDENTITY_SCAN_FILES
        or len(hbm_files) > _MAX_IDENTITY_SCAN_FILES
    )

    # Parse newest candidate media & HBM receipts upfront without mutating verif_active_id.
    parsed_media = []
    seen_media_paths = set()
    for mp in media_files[:display_cap]:
        rec = _parse_media_file(mp)
        if rec is not None:
            parsed_media.append(rec)
            seen_media_paths.add(mp)

    parsed_hbm = []
    seen_hbm_paths = set()
    for hp in hbm_files[:display_cap]:
        rec = _parse_hbm_file(hp)
        if rec is not None:
            parsed_hbm.append(rec)
            seen_hbm_paths.add(hp)

    # Phase 1: resolve durable silicon identity across the full receipt archive (up to
    # _MAX_IDENTITY_SCAN_FILES, well beyond display_cap) BEFORE classifying any receipt.
    # Prefiltering raw bytes by a_die/a_uuid skips unrelated standalone files in microseconds
    # while ensuring an older die-verified receipt (e.g. #81 of 81) is never blind-spotted.
    a_die = safe_die_short(verif_active_id.get("die"))
    a_uuid = _norm_gpu_uuid(verif_active_id.get("gpu_uuid"))
    a_card_norm = _norm_card_label(verif_active_id.get("card"))
    initial_active_die = a_die
    uuid_independently_corroborated = bool(a_uuid)

    if a_die:
        for mp in media_files[display_cap:_MAX_IDENTITY_SCAN_FILES]:
            if mp in seen_media_paths:
                continue
            mdata = _prefilter_read_json(mp, a_die)
            if mdata is None:
                continue
            rec = _parse_media_file(mp, mdata)
            if rec is not None and rec["die_short"] and _dies_match(a_die, rec["die_short"]):
                parsed_media.append(rec)
                seen_media_paths.add(mp)
        for hp in hbm_files[display_cap:_MAX_IDENTITY_SCAN_FILES]:
            if hp in seen_hbm_paths:
                continue
            hdata = _prefilter_read_json(hp, a_die)
            if hdata is None:
                continue
            rec = _parse_hbm_file(hp, hdata)
            if rec is not None and rec["die_short"] and _dies_match(a_die, rec["die_short"]):
                parsed_hbm.append(rec)
                seen_hbm_paths.add(hp)
    elif a_uuid:
        for mp in media_files[display_cap:_MAX_IDENTITY_SCAN_FILES]:
            if mp in seen_media_paths:
                continue
            mdata = _prefilter_read_json(mp, a_uuid)
            if mdata is None:
                continue
            rec = _parse_media_file(mp, mdata)
            if rec is not None and rec["gpu_uuid"] == a_uuid:
                parsed_media.append(rec)
                seen_media_paths.add(mp)
        for hp in hbm_files[display_cap:_MAX_IDENTITY_SCAN_FILES]:
            if hp in seen_hbm_paths:
                continue
            hdata = _prefilter_read_json(hp, a_uuid)
            if hdata is None:
                continue
            rec = _parse_hbm_file(hp, hdata)
            if rec is not None and rec["gpu_uuid"] == a_uuid:
                parsed_hbm.append(rec)
                seen_hbm_paths.add(hp)

    parsed_media.sort(key=lambda r: (r["sort_ms"], r["mtime_ns"], r["path"].name), reverse=True)
    parsed_hbm.sort(key=lambda r: (r["sort_ms"], r["mtime_ns"], r["path"].name), reverse=True)

    if a_die:
        die_matched_all = [
            r for r in (parsed_media + parsed_hbm)
            if r["die_short"]
            and _dies_match(a_die, r["die_short"])
            and not (a_card_norm and _norm_card_label(r["card_raw"]) and a_card_norm != _norm_card_label(r["card_raw"]))
            and not (a_uuid and r["gpu_uuid"] and a_uuid != r["gpu_uuid"])
        ]
        die_matched_all.sort(key=lambda r: (r["sort_ms"], r["mtime_ns"], r["path"].name), reverse=True)
        if not a_uuid:
            corroborated_uuids = {r["gpu_uuid"] for r in die_matched_all if r["gpu_uuid"]}
            if len(corroborated_uuids) == 1:
                resolved_uuid = next(iter(corroborated_uuids))
                _merge_active_id(verif_active_id, die=a_die, gpu_uuid=resolved_uuid)
                a_uuid = resolved_uuid
                uuid_independently_corroborated = True
        for r in die_matched_all:
            if verif_active_id.get("card") and verif_active_id.get("bdf"):
                break
            _merge_active_id(
                verif_active_id,
                card=r["card_raw"] if not verif_active_id.get("card") else "",
                die=a_die,
                bdf=r["bdf"] if not verif_active_id.get("bdf") else "",
            )
    elif a_uuid:
        uuid_matched_all = [
            r for r in (parsed_media + parsed_hbm)
            if r["gpu_uuid"]
            and r["gpu_uuid"] == a_uuid
            and not (a_card_norm and _norm_card_label(r["card_raw"]) and a_card_norm != _norm_card_label(r["card_raw"]))
        ]
        uuid_matched_all.sort(key=lambda r: (r["sort_ms"], r["mtime_ns"], r["path"].name), reverse=True)
        corroborated_dies = {r["die_short"] for r in uuid_matched_all if r["die_short"]}
        if len(corroborated_dies) == 1:
            _merge_active_id(verif_active_id, die=next(iter(corroborated_dies)), gpu_uuid=a_uuid)
        for r in uuid_matched_all:
            if verif_active_id.get("card") and verif_active_id.get("bdf"):
                break
            _merge_active_id(
                verif_active_id,
                card=r["card_raw"] if not verif_active_id.get("card") else "",
                bdf=r["bdf"] if not verif_active_id.get("bdf") else "",
                gpu_uuid=a_uuid,
            )

    active_card_disp = redact_text(verif_active_id.get("card") or "")
    active_card_norm = _norm_card_label(verif_active_id.get("card"))

    # Phase 2: classify all media receipts against the finalized silicon identity.
    media_out = {"present": False, "active_card": active_card_disp, "other_card_receipts": 0}
    other_media_count = 0
    classified_media = []
    for r in parsed_media:
        matched, reason = _match_receipt_identity(
            verif_active_id,
            {"card": r["card_raw"], "die": r["die_short"], "gpu_uuid": r["gpu_uuid"], "bdf": r["bdf"]},
        )
        classified_media.append((r, matched, reason))

    has_silicon_media = any(m and reason in ("die_match", "uuid_match") for _r, m, reason in classified_media)
    for r, matched, reason in classified_media:
        if not matched:
            other_media_count += 1
            if other_media_count <= 12:
                other_lbl = r["card_disp"] or (f"die {r['die_short'][:8]}" if r["die_short"] else "unknown")
                timeline.append({
                    "ts": r["ts"],
                    "sort_ms": r["sort_ms"],
                    "category": "verify",
                    "badge": "MEDIA (OTHER)",
                    "tone": "muted",
                    "other_card": True,
                    "card": r["card_disp"],
                    "title": f"Other card ({other_lbl}) Media/ECC {'PASSED' if r['passed'] else 'FAILED'}",
                    "detail": (
                        f"Different card (active: {active_card_disp or 'current'}); {r['bw_str']}Xids={r['new_xid_ct']}, {r['rst_str']}"
                        + (f"; {r['errs'][0]}" if (not r["passed"] and r["errs"]) else "")
                    ),
                    "source": r["path"].name,
                })
            continue

        if media_out["present"]:
            continue
        if has_silicon_media and reason not in ("die_match", "uuid_match"):
            continue

        media_out = dict(r["media_obj"])
        # Only in pure standalone mode (no die and no uuid on active_id) may the selected
        # media receipt supply card/bdf/uuid; never merge from secondary/unselected receipts.
        if not verif_active_id.get("die") and not verif_active_id.get("gpu_uuid"):
            _merge_active_id(
                verif_active_id,
                card=r["card_raw"],
                die=r["die_short"],
                bdf=r["bdf"],
                gpu_uuid=r["gpu_uuid"] if r["die_short"] else "",
            )
            active_card_disp = redact_text(verif_active_id.get("card") or "")
            active_card_norm = _norm_card_label(verif_active_id.get("card"))
            learned_die = safe_die_short(verif_active_id.get("die"))
            if learned_die and not verif_active_id.get("gpu_uuid"):
                learned_uuids = {
                    rec["gpu_uuid"] for rec in (parsed_media + parsed_hbm)
                    if rec["die_short"]
                    and _dies_match(learned_die, rec["die_short"])
                    and rec["gpu_uuid"]
                    and not (active_card_norm and _norm_card_label(rec["card_raw"]) and active_card_norm != _norm_card_label(rec["card_raw"]))
                }
                if len(learned_uuids) == 1:
                    _merge_active_id(verif_active_id, die=learned_die, gpu_uuid=next(iter(learned_uuids)))
        timeline.append({
            "ts": r["ts"],
            "sort_ms": r["sort_ms"],
            "category": "verify",
            "badge": "MEDIA PASS" if r["passed"] else "MEDIA FAIL",
            "tone": "ok" if r["passed"] else "danger",
            "other_card": False,
            "card": r["card_disp"],
            "title": f"Stage 7 Media/ECC {'PASSED' if r['passed'] else 'FAILED'} ({r['card_disp'] or 'card'})",
            "detail": f"{r['bw_str']}Xids={r['new_xid_ct']}, {r['rst_str']}" + (f"; {r['errs'][0]}" if (not r["passed"] and r["errs"]) else ""),
            "source": r["path"].name,
        })

    media_out["other_card_receipts"] = other_media_count

    # Phase 3: classify all HBM receipts against the finalized silicon identity, and require
    # silicon ownership (die_match or corroborated uuid_match) before displaying production clearance.
    hbm_out = {"present": False, "active_card": active_card_disp, "other_card_receipts": 0}
    other_hbm_count = 0
    rejected_hbm_dirs = set()
    active_card_identified = bool(
        verif_active_id.get("card") or verif_active_id.get("die") or verif_active_id.get("gpu_uuid")
    )
    classified_hbm = []
    for r in parsed_hbm:
        matched, reason = _match_receipt_identity(
            verif_active_id,
            {"card": r["card_raw"], "die": r["die_short"], "gpu_uuid": r["gpu_uuid"], "bdf": r["bdf"]},
        )
        classified_hbm.append((r, matched, reason))

    has_silicon_hbm = any(
        m and ((reason == "die_match" and bool(initial_active_die)) or (reason == "uuid_match" and uuid_independently_corroborated))
        for _r, m, reason in classified_hbm
    )
    for r, matched, reason in classified_hbm:
        if not matched:
            other_hbm_count += 1
            rejected_hbm_dirs.add(r["path"].parent.resolve())
            if other_hbm_count <= 12:
                other_lbl = r["card_disp"] or (f"die {r['die_short'][:8]}" if r["die_short"] else "unknown")
                timeline.append({
                    "ts": r["ts"],
                    "sort_ms": r["sort_ms"],
                    "category": "verify",
                    "badge": "HBM (OTHER)",
                    "tone": "muted",
                    "other_card": True,
                    "card": r["card_disp"],
                    "title": f"Other card ({other_lbl}) HBM receipt: {r['verdict_s']} ({r['code_txt']})",
                    "detail": (
                        f"Different card (active: {active_card_disp or 'current'}); "
                        + (r["ifttt_headline"] or f"VRAM {r['vram_rnd']} GiB, iters={r['iters_seen']}")
                    ),
                    "source": r["path"].name,
                })
            continue

        if hbm_out["present"]:
            continue
        if has_silicon_hbm and not (
            (reason == "die_match" and bool(initial_active_die))
            or (reason == "uuid_match" and uuid_independently_corroborated)
        ):
            continue

        silicon_proven = (
            (reason == "die_match" and bool(initial_active_die))
            or (reason == "uuid_match" and uuid_independently_corroborated)
        )
        hbm_out = dict(r["hbm_obj"])
        hbm_out["identity_corroborated"] = bool(silicon_proven)
        sev = r["sev"]
        code_txt = r["code_txt"]
        if (active_card_identified or identity_scan_truncated) and not silicon_proven:
            if hbm_out.get("cleared_for_production") is True or (hbm_out.get("ifttt") or {}).get("code") == "VERIFIED_CLEAN_80GB":
                hbm_out["cleared_for_production"] = None
                hbm_out["device_health_status"] = "UNCORROBORATED_IDENTITY"
                sev = "yellow"
                code_txt = "UNCORROBORATED_GPU_IDENTITY"
                hbm_out["ifttt"] = {
                    "code": "UNCORROBORATED_GPU_IDENTITY",
                    "severity": "yellow",
                    "stage": "verify_health",
                    "headline": (
                        "HBM receipt matches label and slot only (no matching die_id_sha256 or "
                        "corroborated GPU UUID); production clearance withheld until silicon ownership is verified."
                    ),
                    "steps": [
                        "Run cimp media or cimp mem run --snapshot on the active card so silicon die_id_sha256 and GPU UUID are corroborated.",
                    ],
                }
        tone = "ok" if sev == "green" else ("danger" if sev == "red" else ("info" if sev in ("cyan", "info") else "warn"))
        timeline.append({
            "ts": r["ts"],
            "sort_ms": r["sort_ms"],
            "category": "verify",
            "badge": "HBM",
            "tone": tone,
            "other_card": False,
            "card": r["card_disp"],
            "title": f"HBM receipt: {hbm_out['verdict']} ({code_txt})",
            "detail": hbm_out["ifttt"]["headline"] or f"VRAM {hbm_out['vram_gib']} GiB, iters={hbm_out['iterations_seen']}",
            "source": r["path"].name,
        })

    if not hbm_out["present"] and memtest_logs:
        memtest_logs.sort(key=lambda p: p.stat().st_mtime_ns if p.is_file() else 0, reverse=True)
        a_uuid = _norm_gpu_uuid(verif_active_id.get("gpu_uuid"))
        a_bdf = _norm_bdf(verif_active_id.get("bdf"))
        a_bus_dev = _bdf_bus_dev(a_bdf)
        for ml in memtest_logs[:10]:
            try:
                if ml.parent.resolve() in rejected_hbm_dirs:
                    continue
                st = ml.stat()
                if st.st_size > _MAX_LOG_BYTES:
                    continue
                txt = ml.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            tested_gpu = _parse_memtest_tested_gpu(txt)
            exp_bdfs = []
            for raw_b in (tested_gpu.get("explicit_full_bdfs") or []):
                nb = _norm_bdf(raw_b)
                if nb and nb not in exp_bdfs:
                    exp_bdfs.append(nb)
            exp_uuids = []
            for raw_u in (tested_gpu.get("explicit_uuids") or []):
                nu = _norm_gpu_uuid(raw_u)
                if nu and nu not in exp_uuids:
                    exp_uuids.append(nu)
            other_bdfs = {_norm_bdf(b) for b in (tested_gpu.get("other_index_full_bdfs") or []) if _norm_bdf(b)}
            other_uuids = {_norm_gpu_uuid(u) for u in (tested_gpu.get("other_index_uuids") or []) if _norm_gpu_uuid(u)}

            mixed_gpus = bool(tested_gpu.get("mixed_gpus"))
            pass_before_hdr = bool(tested_gpu.get("pass_before_header"))
            ambig_log = bool(tested_gpu.get("ambiguous"))
            dup_bd_listed = bool(tested_gpu.get("duplicate_bus_dev_listed"))
            conflicting_ids = (len(exp_bdfs) > 1) or (len(exp_uuids) > 1)
            dup_bd_unresolved = bool(dup_bd_listed and not (len(exp_bdfs) == 1 or len(exp_uuids) == 1))

            log_bdf = exp_bdfs[0] if (len(exp_bdfs) == 1 and not mixed_gpus and not ambig_log) else None
            log_bus_dev = tested_gpu.get("bus_dev") or (_bdf_bus_dev(log_bdf) if log_bdf else None)
            if mixed_gpus or ambig_log:
                log_bus_dev = None
            tested_idx = tested_gpu.get("index") if (not mixed_gpus and not ambig_log) else None

            parsed_log = _parse_raw_memtest_log(txt, tested_gpu=tested_gpu)
            verdict_s = parsed_log["verdict"]
            pass_ev = parsed_log["pass_evidence"]
            iters_seen = parsed_log["iterations_seen"]
            max_iter = parsed_log["max_iteration"]
            ev_ct = parsed_log["event_count"]
            cand_64k = parsed_log["candidate_pages_64k"]
            iso, ms = _mtime_iso(ml)

            identity_unsafe = mixed_gpus or ambig_log or conflicting_ids or dup_bd_unresolved
            effective_ambiguous = identity_unsafe or (pass_before_hdr and (verdict_s == "CLEAN" or pass_ev))
            if effective_ambiguous:
                verdict_s = "INSUFFICIENT_EVIDENCE"
                pass_ev = False

            # Check strict adapter identity against active card (tested GPU only, never first listed GPU)
            is_other_adapter = False
            if a_uuid:
                if (a_uuid in other_uuids and a_uuid not in exp_uuids) or (exp_uuids and a_uuid not in exp_uuids):
                    is_other_adapter = True
            if not is_other_adapter and a_bdf:
                if (a_bdf in other_bdfs and a_bdf not in exp_bdfs) or (exp_bdfs and a_bdf not in exp_bdfs):
                    is_other_adapter = True
                elif log_bus_dev and a_bus_dev and log_bus_dev != a_bus_dev:
                    is_other_adapter = True

            if is_other_adapter:
                other_hbm_count += 1
                if other_hbm_count <= 12:
                    other_lbl = log_bdf or (f"bus {log_bus_dev}" if log_bus_dev else "other GPU")
                    timeline.append({
                        "ts": iso,
                        "sort_ms": ms,
                        "category": "verify",
                        "badge": "HBM (OTHER)",
                        "tone": "muted",
                        "other_card": True,
                        "card": "",
                        "title": f"Other adapter ({other_lbl}) memtest_vulkan log: {verdict_s}",
                        "detail": (
                            f"Different adapter (active: {active_card_disp or a_bdf or 'current'}); "
                            f"VRAM {parsed_log['vram_gib']} GiB, iters={iters_seen}"
                        ),
                        "source": ml.name,
                    })
                continue

            if effective_ambiguous:
                if mixed_gpus:
                    ambig_why = "log mixes multiple tested GPUs"
                elif pass_before_hdr:
                    ambig_why = "pass banner precedes tested GPU header"
                elif dup_bd_unresolved:
                    ambig_why = f"duplicate short PCI bus {log_bus_dev or '?'} without disambiguating full BDF or UUID"
                elif conflicting_ids:
                    ambig_why = "conflicting adapter identifiers on tested workload"
                else:
                    ambig_why = "multi-GPU log does not identify which adapter was tested"
                ifttt_obj = {
                    "code": "AMBIGUOUS_GPU_IDENTITY",
                    "severity": "yellow",
                    "stage": "capture",
                    "headline": (
                        f"memtest_vulkan attribution is ambiguous ({ambig_why}); "
                        "do not treat as CLEAN; run cimp mem run --save-receipt with an explicit target GPU."
                    ),
                    "steps": [
                        "Run cimp mem run --save-receipt targeting a single explicit PCI BDF so workload and telemetry bind cleanly.",
                    ],
                }
            elif verdict_s == "CLEAN" and pass_ev and ev_ct == 0:
                ifttt_obj = {
                    "code": "HEALTH_EVIDENCE_INCOMPLETE",
                    "severity": "yellow",
                    "stage": "verify_health",
                    "headline": (
                        f"memtest_vulkan log PASSed ({max_iter if max_iter is not None else iters_seen} iterations, 0 errors), "
                        "but nvidia-smi and dmesg health telemetry are absent; run cimp mem run --save-receipt before clearing."
                    ),
                    "steps": [
                        "Run cimp mem run --save-receipt to capture post-test nvidia-smi -q and kernel dmesg Xid telemetry.",
                    ],
                }
            elif verdict_s == "INSUFFICIENT_EVIDENCE":
                prog_txt = (
                    f"{iters_seen} iteration(s) logged (max iter {max_iter})"
                    if iters_seen > 0
                    else "0 iterations logged"
                )
                ifttt_obj = {
                    "code": "INSUFFICIENT_EVIDENCE",
                    "severity": "cyan",
                    "stage": "capture",
                    "headline": (
                        f"memtest_vulkan incomplete ({prog_txt}, no pass completion banner); "
                        "wait for completion or run cimp mem run --save-receipt."
                    ),
                    "steps": [
                        "Capture a completed 5-minute run until Standard 5-minute test PASSed! or failing offsets appear.",
                    ],
                }
            elif verdict_s in ("FIXED_SINGLE_BIT", "FIXED_CLUSTERED"):
                ifttt_obj = {
                    "code": "ERRORS_LOGGED",
                    "severity": "yellow",
                    "stage": "triage",
                    "headline": (
                        f"memtest_vulkan logged {ev_ct} error(s) ({cand_64k if cand_64k is not None else '?'} candidate 64 KiB page(s)); "
                        "run cimp mem run --save-receipt with HBM_DIAG for physical mapping."
                    ),
                    "steps": [
                        "Run cimp mem run --save-receipt with matching HBM_DIAG kernel telemetry before exporting any retirement kit.",
                    ],
                }
            else:
                ifttt_obj = {
                    "code": "ERRORS_LOGGED",
                    "severity": "red",
                    "stage": "triage",
                    "headline": (
                        f"memtest_vulkan reported {verdict_s} ({ev_ct} error(s)); "
                        "inspect raw output and capture full telemetry via cimp mem run --save-receipt."
                    ),
                    "steps": [
                        "Inspect kernel dmesg Xids and nvidia-smi -q counters; do not clear the card.",
                    ],
                }

            hbm_out = {
                "present": True,
                "file": ml.name,
                "ts": iso,
                "sort_ms": ms,
                "card": "",
                "die_id_short": "",
                "bdf": log_bdf,
                "bus_dev": log_bus_dev,
                "gpu_index": tested_idx,
                "log_only": True,
                "verdict": verdict_s,
                "pass_evidence": pass_ev,
                "operation_ok": True,
                "vram_gib": parsed_log["vram_gib"],
                "iterations_seen": iters_seen,
                "max_iteration": max_iter,
                "event_count": ev_ct,
                "unique_addresses": parsed_log["unique_addresses"],
                "candidate_pages_64k": cand_64k,
                "retired_pages_64k": None,
                "ecc_mode": "",
                "hw_remapped_rows": {"correctable": None, "uncorrectable": None, "pending": None, "failure_occurred": None},
                "device_health_status": "",
                "cleared_for_production": None,
                "ifttt": ifttt_obj,
            }
            break

    hbm_out["other_card_receipts"] = other_hbm_count

    return {"media": media_out, "hbm": hbm_out}, timeline


def _evaluate_cold_verify(burnstate: dict, post_snap: dict | None, active_id: dict | None) -> tuple[bool, bool]:
    """Evaluate chronological cold-verify state for the active card -> (cold_verified, cold_verify_failed).

    Rules:
    - Each verification record uses strictly the card/die evidence recorded for that attempt (never backfilled).
    - Conflicting card labels NEVER match, even if a die were present.
    - A newer same-card (or unattributed bench) verification failure is NEVER overturned by an older
      pass or by any post-burn cold snapshot alone; only a strictly newer same-card passing verification
      event can overturn a recorded failure.
    """
    if not burnstate.get("present"):
        return False, False
    if any(burnstate.get(k) for k in ("corrupt", "conflict", "verify_owed", "armed", "suspect", "partial_pending", "replan_required")):
        return False, False

    aid = active_id if isinstance(active_id, dict) else {}
    a_card = _norm_card_label(aid.get("card"))
    a_die = safe_die_short(aid.get("die"))

    def _matches_active(card_val: str, die_val: str) -> bool:
        c_norm = _norm_card_label(card_val)
        d_norm = safe_die_short(die_val)
        if a_card and c_norm and a_card != c_norm:
            return False
        if a_die and d_norm:
            return _dies_match(a_die, d_norm)
        if a_card and c_norm:
            return True
        if a_card or a_die:
            return False
        return True

    def _is_unattributed(card_val: str, die_val: str) -> bool:
        return (not _norm_card_label(card_val)) and (not safe_die_short(die_val))

    def _pass_strictly_newer(p: dict, f: dict) -> bool:
        p_ms = int(p.get("ts_ms") or 0)
        f_ms = int(f.get("ts_ms") or 0)
        if p_ms > 0 and f_ms > 0:
            if p_ms != f_ms:
                return p_ms > f_ms
            if p.get("source") == "journal" and f.get("source") == "journal":
                return int(p.get("seq", -1)) > int(f.get("seq", -1))
            return False
        if p_ms == 0 and f_ms == 0 and p.get("source") == "journal" and f.get("source") == "journal":
            return int(p.get("seq", -1)) > int(f.get("seq", -1))
        return False

    passes = []
    fails = []
    all_records = list(burnstate.get("_burnstate_verify_records") or []) + list(burnstate.get("_journal_verify_records") or [])
    for rec in all_records:
        if not isinstance(rec, dict):
            continue
        r_card = rec.get("card") or ""
        r_die = rec.get("die") or ""
        outcome = rec.get("outcome")
        if outcome == "pass":
            if _matches_active(r_card, r_die):
                passes.append(rec)
        elif outcome == "fail":
            if _matches_active(r_card, r_die) or (
                rec.get("source") in ("burnstate_attempt", "burnstate_cleared") and _is_unattributed(r_card, r_die)
            ):
                fails.append(rec)

    if fails:
        if any(all(_pass_strictly_newer(p, f) for f in fails) for p in passes):
            return True, False
        return False, True

    if passes:
        return True, False

    # Post-burn cold snapshot (DSOV=1) alongside clear bench state only when no verification failure exists
    if isinstance(post_snap, dict) and post_snap.get("dsov") == 1:
        if _matches_active(post_snap.get("card") or "", post_snap.get("die_id_short") or ""):
            return True, False

    return False, False


def _has_affirmative_cold_verify(burnstate: dict, post_snap: dict | None, active_id: dict | None) -> bool:
    """Return True only when known-clear bench state plus affirmative cold-verify evidence match the active card."""
    cold_verified, _failed = _evaluate_cold_verify(burnstate, post_snap, active_id)
    return cold_verified


def _infer_pipeline_and_pills(
    hunt: dict,
    burnstate: dict,
    burn_info: dict,
    verif: dict,
    boot_counts: dict,
    active_run: dict | None,
    active_id: dict | None = None,
) -> tuple[dict, list[dict]]:
    """Infer active 7-stage bench state and top-strip safety pills."""
    plan = burn_info.get("plan")
    burn_run = burn_info.get("burn_run")
    snap = burn_info.get("snapshot")
    post_snap = burn_info.get("postburn_snapshot")
    brief = burn_info.get("latest_brief")
    media = verif.get("media") or {}
    hbm = verif.get("hbm") or {}

    cold_verified, cold_verify_failed = _evaluate_cold_verify(burnstate, post_snap, active_id)
    media_passed = bool(media.get("present") and media.get("pass"))
    media_failed = bool(media.get("present") and not media.get("pass"))
    hbm_red = bool(hbm.get("present") and (hbm.get("ifttt") or {}).get("severity") == "red")
    verify_complete = bool(cold_verified and media_passed and not burnstate.get("media_owed"))

    has_setup = bool(snap or plan or hunt["kpis"]["total_shots"] or boot_counts.get("attempts") or burnstate.get("present") or burn_run)
    has_inspect = bool(snap or hbm.get("present"))
    has_plan = bool(plan)
    has_hunt = bool(hunt["kpis"]["total_shots"] or hunt.get("win") or boot_counts.get("attempts"))
    has_hold = bool(
        hunt.get("win")
        or hunt["kpis"]["holds"] > 0
        or (active_run and active_run.get("status") == "HOLD")
        or (brief and brief.get("kind") == "preburn")
    )
    has_burn = bool(burn_run or post_snap or burnstate.get("armed") or burnstate.get("verify_owed") or cold_verified)
    has_verify = bool(
        media.get("present")
        or cold_verified
        or burnstate.get("last_media_ack_at")
        or burnstate.get("verify_owed")
        or burnstate.get("media_owed")
        or post_snap
    )

    ar_upd = (active_run or {}).get("updated_at")
    hold_ms = _parse_iso_ms((hunt.get("win") or {}).get("timestamp")) or (_parse_iso_ms(ar_upd) if ar_upd else 0) or 0
    verify_ms = max(
        media.get("sort_ms") or 0,
        _parse_iso_ms(burnstate.get("last_media_ack_at")) or 0,
        (_parse_iso_ms(burnstate.get("last_verified_at")) or 0) if cold_verified else 0,
        (post_snap or {}).get("sort_ms") or 0,
    )
    burn_ms = (burn_run or {}).get("sort_ms") or 0

    hold_is_live = has_hold and not burnstate.get("armed") and hold_ms >= max(verify_ms, burn_ms)
    if burnstate.get("cycled_boot_short") and burnstate.get("updated_ms", 0) > hold_ms:
        hold_is_live = False

    if burnstate.get("verify_owed") or burnstate.get("media_owed") or burnstate.get("suspect") or (
        (media.get("present") or cold_verified) and verify_ms >= hold_ms and verify_ms >= burn_ms
    ):
        current = 7
    elif burnstate.get("armed") or (burn_run and burn_ms >= hold_ms and burn_ms >= verify_ms and burn_run.get("rc") is None):
        current = 6
    elif burn_run and burn_ms >= hold_ms and not has_verify:
        current = 6
    elif hold_is_live or (brief and brief.get("kind") == "preburn" and brief.get("sort_ms", 0) >= hold_ms):
        current = 5
    elif has_hunt and (not has_verify or (active_run and active_run.get("status") == "RUNNING")):
        current = 4
    elif has_plan and not has_verify:
        current = 3
    elif has_inspect and not has_verify:
        current = 2
    elif has_verify:
        current = 7
    else:
        current = 1

    stage_evidence = {
        1: has_setup,
        2: has_inspect,
        3: has_plan,
        4: has_hunt,
        5: has_hold,
        6: has_burn,
        7: has_verify,
    }

    if burnstate.get("verify_owed"):
        stage7_detail = "VERIFY OWED"
    elif burnstate.get("media_owed"):
        stage7_detail = "MEDIA OWED"
    elif verify_complete:
        stage7_detail = "Cold verified & Media/ECC PASS"
    elif media_failed:
        stage7_detail = "Media/ECC FAIL"
    elif media_passed and not burnstate.get("present"):
        stage7_detail = "Media/ECC PASS (no bench state / cold verify)"
    elif media_passed and cold_verify_failed:
        stage7_detail = "Media/ECC PASS (cold verify failed)"
    elif media_passed:
        stage7_detail = "Media/ECC PASS (cold verify unconfirmed)"
    elif cold_verify_failed:
        stage7_detail = "Cold verify failed"
    elif cold_verified:
        stage7_detail = "Cold verified (no Media/ECC receipt)"
    else:
        stage7_detail = "Pending cold verify"

    stage_details = {
        1: "Profile & bench online" if has_setup else "Waiting for bench logs",
        2: (
            f"HBM {hbm.get('verdict')}" if hbm.get("present")
            else (f"{snap.get('fbp_active')}/{snap.get('fbp_total')} FBPs, DSOV={snap.get('dsov')}" if snap else "No cold snapshot")
        ),
        3: (f"{plan['total_ops']} ops ({len(plan['groups'])} groups)" if plan else "No fuse plan"),
        4: (
            f"{hunt['kpis']['total_shots']} shots ({hunt['mode_badge']})"
            + (f", {hunt['kpis']['holds']} hold" if hunt["kpis"]["holds"] else "")
            if hunt["kpis"]["total_shots"] else "No shots logged"
        ),
        5: (
            f"HOLD @ {hunt['win']['v_mv']} mV" if (hunt.get("win") and hunt["win"].get("v_mv"))
            else ("Pre-burn brief ready" if brief and brief.get("kind") == "preburn" else ("Hold reached" if has_hold else "Awaiting hold"))
        ),
        6: (
            "ARMED on silicon" if burnstate.get("armed")
            else (
                f"{plan['burned_ops']}/{plan['total_ops']} ops burned" if (plan and burn_run)
                else ("Post-burn captured" if post_snap else ("Cold verified" if cold_verified else "Not burned"))
            )
        ),
        7: stage7_detail,
    }

    stages = []
    for num, key, label, short_desc in _STAGE_DEFS:
        if num == 7 and verify_complete and current == 7:
            status = "done"
        elif num == 7 and (burnstate.get("verify_owed") or burnstate.get("media_owed") or burnstate.get("suspect") or media_failed):
            status = "attention"
        elif num == 6 and (burnstate.get("armed") or (burn_run and burn_run.get("aborted"))):
            status = "attention" if burn_run and burn_run.get("aborted") else "active"
        elif num == 2 and hbm_red:
            status = "attention"
        elif num == current:
            status = "active"
        elif num < current and stage_evidence[num]:
            status = "done"
        else:
            status = "pending"
        stages.append({
            "stage": num, "key": key, "label": label, "short": short_desc,
            "status": status, "detail": stage_details[num],
        })

    pills = []
    if burnstate.get("corrupt"):
        pills.append({"code": "CORRUPT", "label": "BURNSTATE CORRUPT", "tone": "danger", "detail": "Cold-cycle via Stage 7 [C]"})
    if burnstate.get("conflict"):
        pills.append({"code": "CONFLICT", "label": "BENCH CONFLICT", "tone": "danger", "detail": "Identity conflict"})
    if burnstate.get("armed"):
        pills.append({"code": "ARMED", "label": "ARMED", "tone": "danger", "detail": f"boot {burnstate.get('armed_boot_short')}"})
    if burnstate.get("suspect"):
        pills.append({"code": "SUSPECT", "label": "SUSPECT", "tone": "danger", "detail": "Operator review required"})
    if burnstate.get("verify_owed"):
        pills.append({"code": "VERIFY_OWED", "label": "VERIFY OWED", "tone": "warn", "detail": "Cold verify required"})
    if burnstate.get("media_owed"):
        pills.append({"code": "MEDIA_OWED", "label": "MEDIA OWED", "tone": "warn", "detail": "Stage 7 media check owed"})
    if burnstate.get("replan_required"):
        pills.append({"code": "REPLAN_OWED", "label": "REPLAN OWED", "tone": "warn", "detail": "Fresh cold snapshot needed"})
    if burnstate.get("partial_pending"):
        pills.append({"code": "PARTIAL", "label": "PARTIAL", "tone": "warn", "detail": "Partial burn prefix pending"})
    if hold_is_live:
        pills.append({"code": "HOLD", "label": "HOLD", "tone": "ok", "detail": "Goldilocks window held"})
    if burnstate.get("cycled_boot_short") and not burnstate.get("armed"):
        pills.append({"code": "COLD_CYCLED", "label": "COLD CYCLED", "tone": "info", "detail": f"boot {burnstate.get('cycled_boot_short')}"})
    has_gate = any(
        p["code"] in ("CORRUPT", "CONFLICT", "ARMED", "SUSPECT", "VERIFY_OWED", "MEDIA_OWED", "REPLAN_OWED", "PARTIAL")
        for p in pills
    )
    if not has_gate:
        if burnstate.get("present"):
            pills.append({"code": "CLEAN", "label": "CLEAN", "tone": "ok", "detail": "Bench burnstate loaded; no owed safety gates"})
        else:
            pills.append({"code": "NO_BENCH_STATE", "label": "NO BENCH STATE", "tone": "muted", "detail": "No bench burnstate found; safety state unknown"})

    cur_label = _STAGE_DEFS[current - 1][2]
    if verify_complete and current == 7:
        if all(stage_evidence[n] for n in range(1, 7)):
            summary_msg = "All 7 stages verified complete (cold boot and Media/ECC passed)"
        else:
            summary_msg = "Stage 7 verified complete (cold boot and Media/ECC passed)"
    elif current == 7 and media_passed and not cold_verified and not burnstate.get("verify_owed") and not burnstate.get("media_owed") and not burnstate.get("suspect"):
        if not burnstate.get("present"):
            summary_msg = "Media/ECC passed (no cold-verify record or bench state found)"
        elif cold_verify_failed:
            summary_msg = "Media/ECC passed (latest cold verification failed)"
        else:
            summary_msg = "Media/ECC passed (no cold-verify record found for active card)"
    else:
        summary_msg = f"Stage {current} ({cur_label}): {stage_details[current]}"
    return {
        "current_stage": current,
        "current_label": cur_label,
        "summary": summary_msg,
        "cold_verified": cold_verified,
        "media_passed": media_passed,
        "verify_complete": verify_complete,
        "bench_state_present": bool(burnstate.get("present")),
        "stages": stages,
    }, pills


def scan(root, run_prefix="", profile_dir=None, profile_name=""):
    root = Path(root)
    counts = dict.fromkeys(COUNT_KEYS, 0)
    elapsed = []
    startup_seconds = []
    causes = collections.Counter()
    ssh_ready_seconds = []
    files = {}
    # Controller .out contains the outer power sequence and the runner's mirror.
    for pattern in ("boot-*.*", "*/boot-*.*"):
        for path in root.glob(pattern):
            if run_prefix and not path.parent.name.startswith(run_prefix):
                continue
            match = ATTEMPT.fullmatch(path.name)
            if not match or path.is_symlink() or path.parent.is_symlink() or not path.is_file():
                continue
            key = (str(path.parent.relative_to(root)), int(match[1]))
            if key not in files or match[2] == "out":
                files[key] = path
    previous, attempts = {}, []
    power_timeline = []
    for (run, number), path in sorted(files.items()):
        try:
            st = path.stat()
            events, identity = parse_file(path, st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            counts["read_errors"] += 1
            continue
        quantities = collections.Counter(e["kind"] for e in events)
        requests = quantities["request"]
        cycles = observed_cycles(events)
        for cycle in cycles:
            causes[cycle["cause"]] += 1
            counts["ssh_observed"] += int(cycle["ready_line"] is not None)
            if cycle["request_to_ssh_s"] is not None:
                ssh_ready_seconds.append(cycle["request_to_ssh_s"])
            if cycle["request_to_on_s"] is not None:
                elapsed.append(cycle["request_to_on_s"])
                if number == 1:
                    startup_seconds.append(cycle["request_to_on_s"])
        counts["attempts"] += 1
        counts["requests"] += requests
        counts["starts"] += requests if number == 1 else 0
        counts["repeat_requests"] += max(0, requests - 1)
        for source, dest in (("off", "off"), ("reuse", "reuse"), ("drop", "drops"),
                             ("stop", "stops"), ("hold", "holds")):
            counts[dest] += quantities[source]
        prior = previous.get((run, number - 1), "")
        status = "Baseline only" if identity else "Boot ID unavailable"
        if not identity:
            counts["missing_id"] += 1
        elif prior:
            if prior == identity:
                status = "Same boot ID"
                counts["same_after_request"] += int(requests > 0)
            else:
                status = "Boot ID changed"
                counts["changed"] += 1
        previous[(run, number)] = identity
        updated_ms = st.st_mtime_ns // 1_000_000
        rel_src = str(path.relative_to(root))
        attempts.append({"source": rel_src, "boot": number,
                         "identity": status, "requests": requests, "events": events, "cycles": cycles,
                         "updated": updated_ms})
        if cycles:
            c0 = cycles[-1]
            c_label = CAUSES.get(c0["cause"], c0["cause"])
            timing_bits = []
            if c0["request_to_on_s"] is not None:
                timing_bits.append(f"off->on {c0['request_to_on_s']}s")
            if c0["request_to_ssh_s"] is not None:
                timing_bits.append(f"ssh {c0['request_to_ssh_s']}s")
            timing_bits.append(status)
            power_timeline.append({
                "ts": next((e["time"] for e in reversed(events) if e.get("time")), ""),
                "sort_ms": updated_ms,
                "category": "power",
                "badge": "CYCLE",
                "tone": "warn" if status == "Same boot ID" or quantities["stop"] else "info",
                "title": f"Boot #{number}: {len(cycles)} power cycle(s) ({c_label})",
                "detail": ", ".join(timing_bits),
                "source": rel_src,
            })
        elif quantities["drop"] or quantities["stop"]:
            power_timeline.append({
                "ts": next((e["time"] for e in reversed(events) if e.get("time")), ""),
                "sort_ms": updated_ms,
                "category": "power",
                "badge": "STOP" if quantities["stop"] else "DROP",
                "tone": "danger",
                "title": f"Boot #{number}: {'stop recorded' if quantities['stop'] else 'PCIe link loss'}",
                "detail": status,
                "source": rel_src,
            })
    attempts.sort(key=lambda a: (a["updated"], a["source"]), reverse=True)

    pdir = Path(profile_dir) if profile_dir else None
    hunt, hunt_tl, hunt_meta = _scan_hunt(root, run_prefix, pdir)
    burnstate, bs_tl = _scan_burnstate(root, pdir)
    active_id = {"card": "", "die": "", "bdf": "", "gpu_uuid": ""}
    _merge_active_id(
        active_id,
        card=hunt_meta["card"],
        die=hunt_meta["die_id_short"],
        bdf=hunt_meta["bdf"],
    )
    _merge_active_id(
        active_id,
        card=burnstate["card"],
        die=burnstate["die_id_short"],
        gpu_uuid=burnstate.get("_gpu_uuid") or "",
    )
    burn_info, burn_tl = _scan_plan_and_burn(root, pdir, active_id)
    snap_obj = burn_info.get("snapshot") or {}
    plan_obj = burn_info.get("plan") or {}
    _merge_active_id(
        active_id,
        card=snap_obj.get("card") or "",
        die=snap_obj.get("die_id_short") or "",
        bdf=snap_obj.get("bdf") or "",
        gpu_uuid=snap_obj.get("_gpu_uuid") or "",
    )
    _merge_active_id(active_id, card=plan_obj.get("card") or "")
    verif, verif_tl = _scan_verification(root, pdir, active_id)

    media = verif.get("media") or {}
    hbm = verif.get("hbm") or {}
    if media.get("present"):
        _merge_active_id(active_id, card=media.get("card") or "", die=media.get("die_id_short") or "", bdf=media.get("bdf") or "")
    if hbm.get("present"):
        _merge_active_id(active_id, card=hbm.get("card") or "", die=hbm.get("die_id_short") or "", bdf=hbm.get("bdf") or "")

    plan_geom = plan_obj.get("target_geometry") or {}
    card_label = active_id.get("card") or ""
    die_short = active_id.get("die") or ""
    bdf = active_id.get("bdf") or ""
    pci_did = snap_obj.get("pci_did") or (media.get("pci_did") if media.get("present") else "") or ""
    product = (media.get("gpu_name") if media.get("present") else "") or _PCI_DID_NAMES.get(pci_did.lower(), "") or (f"PCI {pci_did}" if pci_did else "")
    driver = hunt_meta["driver"] or snap_obj.get("driver") or ""
    if str(driver).strip().lower() in ("none", "null"):
        driver = "unbound"
    sm_active = hunt_meta["sm_active"] if hunt_meta["sm_active"] is not None else plan_geom.get("sm_count")
    sm_ceiling = hunt_meta["sm_ceiling"] if hunt_meta["sm_ceiling"] is not None else plan_geom.get("sm_count")
    snap_newer_than_hunt = (snap_obj.get("sort_ms") or 0) > (hunt_meta.get("latest_run_ms") or 0)
    if snap_newer_than_hunt and plan_geom.get("sm_count") and (
        (media.get("present") and media.get("pass")) or burnstate.get("last_media_ack_at") or burnstate.get("last_verified_at")
    ):
        sm_active = plan_geom.get("sm_count")
    vram_gib = (
        (media.get("memory_gib") if media.get("present") else None)
        or (hbm.get("vram_gib") if hbm.get("present") else None)
        or snap_obj.get("vram_gib_est")
        or plan_geom.get("fb_gib")
    )

    pipeline, safety_pills = _infer_pipeline_and_pills(
        hunt, burnstate, burn_info, verif, counts, hunt_meta["active_run"], active_id=active_id,
    )

    # Strip strictly internal fields before exposing burn_info and burnstate publicly
    for sk in ("snapshot", "postburn_snapshot"):
        if isinstance(burn_info.get(sk), dict):
            burn_info[sk] = {k: v for k, v in burn_info[sk].items() if not k.startswith("_")}

    merged_tl = hunt_tl + bs_tl + burn_tl + verif_tl + power_timeline[:60]
    merged_tl.sort(key=lambda e: (e.get("sort_ms") or 0, e.get("title") or ""), reverse=True)
    merged_tl = merged_tl[:180]

    bench = {
        "profile": redact_text(profile_name or (pdir.name if pdir else "")),
        "card": redact_text(card_label),
        "die_id_short": die_short,
        "bdf": redact_text(bdf),
        "pci_did": redact_text(pci_did),
        "product": redact_text(product),
        "driver": redact_text(driver),
        "sm_active": sm_active,
        "sm_ceiling": sm_ceiling,
        "vram_gib": vram_gib,
        "fbp_active": snap_obj.get("fbp_active") if snap_obj else plan_geom.get("usable_fbp"),
        "fbp_total": 12,
        "active_run": hunt_meta["active_run"],
        "safety_pills": safety_pills,
        "burnstate": {k: v for k, v in burnstate.items() if k != "updated_ms" and not k.startswith("_")},
    }

    return {
        "counts": counts,
        "attempts": attempts,
        "power_seconds": elapsed,
        "startup_seconds": startup_seconds,
        "cycle_causes": dict(causes),
        "cause_labels": CAUSES,
        "ssh_ready_seconds": ssh_ready_seconds,
        "bench": bench,
        "pipeline": pipeline,
        "hunt": hunt,
        "burn": burn_info,
        "verification": verif,
        "timeline": merged_tl,
    }


def statements(snapshot):
    n = snapshot["counts"]
    items = {
        "volume": f'{n["requests"]} shutdown requests were logged across {n["attempts"]} attempts. '
                  f'{n["starts"]} came from first attempts.',
        "power": f'The BMC confirmed power off {n["off"]} times.',
        "identity": f'{n["changed"]} boot ID changes were observed between adjacent attempts in the same run.',
    }
    for code, key, phrase in (
        ("duplicate", "repeat_requests", "additional shutdown requests within an attempt"),
        ("unchanged", "same_after_request", "attempts with a shutdown request and the same boot ID as the preceding attempt"),
        ("missing", "missing_id", "attempts without a readable boot ID"),
        ("reuse", "reuse", "launcher reports of boot reuse"),
        ("drops", "drops", "link-loss events recorded separately from shutdown requests"),
        ("stops", "stops", "stop records in the evidence"),
        ("unreadable", "read_errors", "source read errors"),
    ):
        if n[key]:
            items[code] = f'{n[key]} {phrase}.'
    if durations := snapshot["power_seconds"]:
        items["time"] = (f'{sum(durations)} seconds elapsed across {len(durations)} logged shutdown-request '
                         'to power-on intervals. This excludes subsequent startup time.')
    if startup := snapshot["startup_seconds"]:
        items["startup"] = (f'{len(startup)} measured first-attempt shutdown-to-power-on intervals totaled '
                            f'{sum(startup)} seconds before OS startup.')
    if n["requests"]:
        causes = snapshot["cycle_causes"]
        items["reasons"] = "Recorded cycle reasons. " + ", ".join(
            f"{CAUSES[key]} ({value})" for key, value in sorted(causes.items(), key=lambda item: -item[1])) + "."
        times = snapshot["ssh_ready_seconds"]
        items["readiness"] = f'SSH answered after {n["ssh_observed"]} of {n["requests"]} requests. '
        if times:
            items["readiness"] += f'{sum(times)} seconds across {len(times)} measured request-to-SSH intervals.'
        else:
            items["readiness"] += "The logs contain no measured request-to-SSH intervals."
    return items


def selections(response, allowed):
    """Read OpenAI-style SSE content. Publish only complete, distinct evidence IDs."""
    document = ""
    selected = []
    for raw in response:
        if len(raw) > 131072:
            raise ValueError("Model stream event too large")
        if not raw.startswith(b"data:"):
            continue
        data = raw[5:].strip()
        if data == b"[DONE]":
            record = json.loads(document)
            sections = record.get("sections") if isinstance(record, dict) else None
            if (not isinstance(sections, list) or not 1 <= len(sections) <= 5
                    or not all(isinstance(code, str) and code in allowed for code in sections)):
                raise ValueError("Model returned an invalid evidence selection")
            if list(dict.fromkeys(sections)) != selected:
                raise ValueError("Streamed edits do not match the finished report")
            return
        chunk = json.loads(data)
        if "error" in chunk:
            raise ValueError("Model endpoint returned a stream error")
        choices = chunk.get("choices") or []
        if not choices:
            continue
        document += choices[0].get("delta", {}).get("content") or ""
        if len(document) > 8192:
            raise ValueError("Model response exceeded the report limit")
        for code in re.findall(r'"([a-z]+)"', document):
            if code in allowed and code not in selected:
                selected.append(code)
                yield code
    raise ValueError("Model stream ended before completion")


class Observer:
    def __init__(self, logs, reports, endpoint, model="", run_prefix="", profile_dir=None, profile_name="",
                 demo_mode: bool = False, demo_meta_fn=None):
        self.run_prefix = run_prefix
        self.logs, self.reports, self.model = Path(logs), Path(reports), (model or "")
        self.profile_dir = Path(profile_dir) if profile_dir else None
        self.profile_name = profile_name or ""
        self.demo_mode = bool(demo_mode)
        self.demo_meta_fn = demo_meta_fn
        if self.demo_mode:
            self.model = ""
            endpoint = ""
        self.endpoint = urlsplit(endpoint) if endpoint else None
        if self.model or endpoint:
            if (not self.endpoint or self.endpoint.scheme != "http"
                    or self.endpoint.hostname not in ("localhost", "127.0.0.1", "::1")
                    or self.endpoint.username or self.endpoint.password or self.endpoint.query or self.endpoint.fragment):
                raise ValueError("Use a local HTTP model endpoint ending in /v1")
        self.lock = threading.Lock()
        self.report = None
        if self.reports.is_dir():
            for path in reversed(sorted(self.reports.glob("review-*.json"))):
                try:
                    record = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(record, dict) and isinstance(record.get("paragraphs"), list):
                        self.report = record
                        break
                except (OSError, ValueError):
                    continue
        self.state = "Idle" if self.model else "Disabled"
        self.activity = []
        self.draft = []

    def view(self):
        snap = scan(self.logs, self.run_prefix, profile_dir=self.profile_dir, profile_name=self.profile_name)
        with self.lock:
            act = self.activity.copy()
            tl = list(snap.get("timeline") or [])
            if act:
                now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
                for idx, msg in enumerate(act[-10:]):
                    tl.append({
                        "ts": "",
                        "sort_ms": now_ms - (len(act) - idx),
                        "category": "ai",
                        "badge": "AI",
                        "tone": "danger" if "failed" in msg.lower() else "info",
                        "title": redact_text(msg),
                        "detail": self.model or "observer",
                        "source": "observer",
                    })
                tl.sort(key=lambda e: (e.get("sort_ms") or 0, e.get("title") or ""), reverse=True)
                snap["timeline"] = tl[:180]
            out = dict(
                snap,
                state=("Simulated Example" if self.demo_mode else self.state),
                activity=act,
                draft=self.draft.copy(),
                report=self.report,
                model=("" if self.demo_mode else self.model),
                model_enabled=(False if self.demo_mode else bool(self.model)),
                demo_mode=self.demo_mode,
            )
            if self.demo_mode:
                meta = {}
                if callable(self.demo_meta_fn):
                    try:
                        meta = dict(self.demo_meta_fn() or {})
                    except Exception:
                        meta = {}
                out["demo_banner"] = "SIMULATED EXAMPLE - OFFLINE DEMO (NO LIVE HARDWARE)"
                out["demo_scene"] = meta
            return out

    def start(self):
        with self.lock:
            if not self.model:
                raise ValueError("No --model configured for local review")
            if self.state == "Reviewing":
                return False
            snap = scan(self.logs, self.run_prefix, profile_dir=self.profile_dir, profile_name=self.profile_name)
            if not snap["counts"]["attempts"]:
                raise ValueError("No boot logs found")
            self.state, self.draft = "Reviewing", []
            self.activity = ["Captured log counts", "Waiting for the local model"]
        threading.Thread(target=self.review, args=(snap,), daemon=True).start()
        return True

    def review(self, snap):
        connection = None
        try:
            self.reports.mkdir(parents=True, exist_ok=True, mode=0o700)
            facts = statements(snap)
            context = [k for k in ("reasons", "readiness") if k in facts]
            choices = {k: v for k, v in facts.items() if k not in context}
            slots = 5 - len(context)
            if context:
                with self.lock:
                    self.draft = [facts[k] for k in context]
                    self.activity.append("Included recorded cycle reasons and SSH coverage")
            connection = http.client.HTTPConnection(self.endpoint.hostname, self.endpoint.port, timeout=60)
            schema = {"type": "object", "additionalProperties": False, "required": ["sections"],
                      "properties": {"sections": {"type": "array", "minItems": 3, "maxItems": slots,
                                                  "items": {"type": "string", "enum": list(choices)}}}}
            body = {"model": self.model, "stream": True, "temperature": 0, "max_tokens": 256,
                    "response_format": {"type": "json_schema",
                                        "json_schema": {"name": "evidence_report", "strict": True, "schema": schema}},
                    "messages": [{"role": "system",
                                  "content": "Choose the most informative facts for a reboot-evidence report. Return JSON only."},
                                 {"role": "user", "content": json.dumps(choices)}]}
            connection.request("POST", self.endpoint.path.rstrip("/") + "/chat/completions",
                               body=json.dumps(body), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError("Model endpoint returned HTTP %d" % response.status)
            for code in selections(response, choices):
                if len(self.draft) >= 5:
                    continue
                with self.lock:
                    self.draft.append(facts[code])
                    self.activity.append("Added evidence: " + code)
            now = dt.datetime.now(dt.timezone.utc)
            record = {"time": now.isoformat(timespec="seconds"), "model": self.model,
                      "paragraphs": list(self.draft), "counts": snap["counts"]}
            name = f'review-{now:%Y%m%dT%H%M%S%fZ}-{uuid.uuid4().hex[:8]}.json'
            with tempfile.NamedTemporaryFile("w", dir=self.reports, delete=False, encoding="utf-8") as f:
                tmp = Path(f.name)
                try:
                    json.dump(record, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                    f.close()
                    tmp.replace(self.reports / name)
                finally:
                    tmp.unlink(missing_ok=True)
            with self.lock:
                self.report, self.state = record, "Saved"
                self.activity.append("Saved " + name)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as exc:
            with self.lock:
                self.state = "Review failed"
                self.activity.append(redact_text(str(exc))[:180])
        finally:
            if connection is not None:
                connection.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, data, mime="application/json"):
        if mime == "application/json":
            data = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def host_ok(self):
        hdr = (self.headers.get("Host") or "").strip()
        if not hdr:
            return False
        port = self.server.server_port
        bind_host = getattr(self.server, "bind_host", "127.0.0.1")
        allowed = {f"{h}:{port}" for h in ("localhost", "127.0.0.1")}
        if bind_host not in ("127.0.0.1", "localhost", "0.0.0.0"):
            allowed.add(f"{bind_host}:{port}")
        if hdr in allowed:
            return True
        if bind_host == "0.0.0.0":
            return hdr.endswith(f":{port}") and len(hdr) > len(f":{port}") and "/" not in hdr and " " not in hdr
        return False

    def do_GET(self):
        if not self.host_ok():
            return self.send(403, {"error": "Invalid host"})
        if self.path == "/api/state":
            return self.send(200, self.server.observer.view())
        if self.path == "/api/health":
            return self.send(200, {"ok": True, "readonly": True})
        if self.path == "/":
            return self.send(200, Path(__file__).with_name("observer.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            return
        return self.send(404, {"error": "Unknown path"})

    def do_POST(self):
        if getattr(self.server.observer, "demo_mode", False):
            return self.send(403, {"error": "SIMULATED EXAMPLE: live review actions are disabled"})
        if (not self.host_ok() or self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                or self.headers.get("X-Observer-Action") != "review"):
            return self.send(403, {"error": "Same-origin review required"})
        if self.path != "/api/review":
            return self.send(404, {"error": "Unknown path"})
        try:
            if not self.server.observer.start():
                return self.send(409, {"error": "A review is already running"})
        except ValueError as e:
            return self.send(422, {"error": str(e)})
        return self.send(202, {"state": "Reviewing"})


def _load_cimp_mod():
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import cimp as cimp_mod  # noqa: E402
    return cimp_mod


def resolve_logs_dir(logs_arg: Path | None, profile: str | None = None) -> Path:
    # Explicit --logs always overrides; otherwise resolve from profile log_dir.
    if logs_arg is not None:
        return logs_arg.expanduser().resolve()
    cimp_mod = _load_cimp_mod()
    prof_name = profile or os.environ.get("CIMP_PROFILE") or ""
    if not prof_name:
        data = cimp_mod.load_file()
        if data and data.get("profiles"):
            prof_name = cimp_mod.pick_profile(None)
    if not prof_name:
        raise ValueError("--logs is required when no --profile or configured CiMP profile is set")
    eff, _src, _cards = cimp_mod.resolve(prof_name)
    log_dir = cimp_mod.abs_log_dir(eff)
    if not log_dir:
        raise ValueError(f"profile {prof_name!r} has no configured log_dir; pass --logs explicitly")
    return Path(log_dir).expanduser().resolve()


def resolve_profile_dir(root: Path, profile: str | None = None, profile_dir_arg: Path | None = None) -> tuple[Path | None, str]:
    """Resolve optional profile directory without leaking unrelated user profiles into isolated --logs dirs."""
    if profile_dir_arg is not None:
        p = profile_dir_arg.expanduser().resolve()
        return (p if p.is_dir() else None), (profile or p.name)
    if profile:
        try:
            cimp_mod = _load_cimp_mod()
            p = Path(cimp_mod.profile_dir(profile)).expanduser().resolve()
            if p.is_dir():
                return p, profile
        except Exception:
            pass
    markers = ("bench-burnstate.json", "burnstate.json", "burnstate-journal.jsonl", "plans")
    for cand in (root, root.parent):
        if cand.is_dir() and any((cand / m).exists() for m in markers):
            return cand, (profile or cand.name)
    try:
        cimp_mod = _load_cimp_mod()
        data = cimp_mod.load_file()
        if isinstance(data, dict) and isinstance(data.get("profiles"), dict):
            for pname in data["profiles"]:
                try:
                    eff, _src, _cards = cimp_mod.resolve(pname)
                    ldir = cimp_mod.abs_log_dir(eff)
                    if ldir:
                        rp = Path(ldir).expanduser().resolve()
                        if rp == root or rp == root.parent:
                            p = Path(cimp_mod.profile_dir(pname)).expanduser().resolve()
                            if p.is_dir():
                                return p, pname
                except Exception:
                    continue
    except Exception:
        pass
    return None, (profile or "")


def main(argv=None, *, default_profile: str | None = None):
    p = argparse.ArgumentParser(prog="cimp observe", description=__doc__)
    p.add_argument("--logs", type=Path, default=None,
                   help="One run directory or its parent (optional when --profile is set; overrides profile log_dir)")
    p.add_argument("--profile", default=default_profile,
                   help="CiMP profile name to resolve default --logs and profile state from")
    p.add_argument("--profile-dir", type=Path, default=None,
                   help="Explicit profile directory containing burnstate/plans (read-only)")
    p.add_argument("--json", action="store_true", help="Print the current evidence and exit")
    p.add_argument("--run-prefix", default="", help="Include only run directories beginning with this text")
    p.add_argument("--host", default="127.0.0.1",
                   help="Bind address (default 127.0.0.1 loopback; for remote viewing prefer ssh -L <port>:127.0.0.1:<port> <host>)")
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--model-url", default="http://localhost:8002/v1", help="Local OpenAI-compatible API base")
    p.add_argument("--model", default="", help="Optional model ID served by the local endpoint for AI report drafts")
    p.add_argument("--reports", type=Path, help="Directory for this campaign's private report revisions")
    p.add_argument("--open", action="store_true", help="Open the loopback Observer URL in the Windows (WSL) or local browser")
    a = p.parse_args(argv)
    try:
        root = resolve_logs_dir(a.logs, a.profile)
    except ValueError as exc:
        p.error(str(exc))
    if not root.is_dir():
        p.error(f"--logs must be an existing directory ({root})")
    pdir, pname = resolve_profile_dir(root, a.profile, a.profile_dir)
    if a.json:
        print(json.dumps(scan(root, a.run_prefix, profile_dir=pdir, profile_name=pname), indent=2))
        return 0
    key = hashlib.sha256(os.fsencode(root) + b"\0" + a.run_prefix.encode()).hexdigest()[:16]
    reports = a.reports or Path(os.getenv("XDG_STATE_HOME") or Path.home() / ".local/state") / "cimp/observer" / key
    bind_host = (a.host or "127.0.0.1").strip()
    with ThreadingHTTPServer((bind_host, a.port), Handler) as server:
        server.bind_host = bind_host
        server.observer = Observer(
            root, reports, a.model_url, a.model, a.run_prefix,
            profile_dir=pdir, profile_name=pname,
        )
        if bind_host in ("127.0.0.1", "localhost"):
            obs_url = f"http://127.0.0.1:{server.server_port}/"
            print(
                f"CiMP observer on http://localhost:{server.server_port}/ "
                f"(remote browser: ssh -L {server.server_port}:127.0.0.1:{server.server_port} <host>)",
                flush=True,
            )
            if a.open:
                try:
                    import cimp_demo as _cd_open  # noqa: E402
                    _cd_open.open_loopback_browser(obs_url)
                except Exception:
                    pass
        elif a.open:
            print("WARNING: --open is only supported when bound to 127.0.0.1 or localhost.", flush=True)
        else:
            print(
                f"WARNING: CiMP observer bound on {bind_host}:{server.server_port} with no authentication; "
                f"use on a trusted LAN only or bind 127.0.0.1 with ssh -L.",
                flush=True,
            )
            print(f"CiMP observer on http://{bind_host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
