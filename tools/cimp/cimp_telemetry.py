#!/usr/bin/env python3
"""Opt-in glitch telemetry collector, privacy scrubber, and sender (`cimp telemetry`).

Strictly opt-in (default OFF / unset). Never sends anything without explicit operator
consent ("enabled") or explicit `cimp telemetry send`, and honors DO_NOT_TRACK=1 /
CIMP_TELEMETRY=0 across both automatic and manual sends.

What is collected (numeric/enum allowlist only, never raw log text):
  - CiMP version/build/commit, Pico firmware tag, adaptive plan flags (mode, bounds, fast_shot)
  - A random per-install ID (not derived from hardware) so repeat runs can be grouped
  - Boot VRM PMBus status/profile regs (0x13/46/7e/79/88/8b/8d) and boot_temp_raw
  - Measured NVVDD calibration (d_card_mv, base/trough summary) and timing metrics
  - Per-shot parameters (regime, v_dip, td, np, pw, vr, fast, tv) and outcome classes
  - Winning shot recipe (if Goldilocks held)

Never collected or transmitted:
  - Hostnames, IPs, MACs, usernames, paths, SSH/IPMI credentials, card labels/tags,
    GPU serials, boot IDs, raw die IDs, fuse dumps, or burn records.

Pure Python standard library; fail-closed hygiene gate before export or HTTPS POST.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import statistics
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)

SCHEMA = "cimp-glitch-telemetry-v1"
DEFAULT_ENDPOINT = "https://cmp.wiki/api/cimp-telemetry"
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_SHOTS_RECORDED = 400
MAX_BOOTS_RECORDED = 50
_UNASSIGNED_INSTALL_ID = "0000000000000000"
SEND_TIMEOUT_S = 5.0

CONSENT_VALUES = ("unset", "enabled", "disabled")
_ALLOWED_FW_RE = re.compile(r"\bfw=(lab-psr1-push[123](?:-debug)?)\b")
_ALLOWED_PMBUS_REGS = frozenset(("13", "46", "7e", "79", "88", "8b", "8d"))
_HEX_BYTES_RE = re.compile(r"^[0-9a-fA-F]{2,8}$")

_ADAPT_LINE_RE = re.compile(r"^\s*ADAPT\s+(.*)$")
_SHOT_LINE_RE = re.compile(r"^\s*SHOT\s+(.*)$")
_STALL_CRC_RE = re.compile(r"\bCRC=0x([0-9a-fA-F]+)\b", re.IGNORECASE)
_STALL_PLM_RE = re.compile(r"\b(?:PLM|priv)=0x([0-9a-fA-F]+)\b", re.IGNORECASE)
_TIMING_LINE_RE = re.compile(r"^\s*TIMING\s+(n=\d+.*)$")
_TIMING_SUM_RE = re.compile(r"^\s*TIMING SUMMARY\s+(.*)$")
_START_TEMP_RE = re.compile(r"^\s*START\s+temp_raw=(\d+)\b")
_PMBUS_LINE_RE = re.compile(r"boot pmbus\b[^:]*:\s*(.*)$")
_KV_TOK_RE = re.compile(r"([A-Za-z0-9_]+)=([^\s|]+)")

_ALLOWED_REGIMES = frozenset(("cond", "slow_edge", "push3_overlap", "fast_single", "train", "unknown"))
_ALLOWED_PHASES = frozenset(("cond", "warm", "calibrate", "slow_cliff", "overlap_sweep", "fast_fallback", "explore", "exploit", "unknown"))
_ALLOWED_KINDS = frozenset((
    "under", "goldilocks", "partial", "poison", "lost", "stall", "mistimed",
    "incomplete", "nodip", "latch", "unknown", "dsov0_unconfirmed", "dsov0_mistimed",
))
_ALLOWED_OUTCOMES = frozenset((
    "under", "goldilocks", "partial", "warm", "sent0", "poison", "over", "lost", "compass",
    "stall_01", "stall_warm", "unknown",
))
_ALLOWED_MODES = frozenset(("trough", "turbo", "fast3d", "slow", "overlap", "static", "unknown"))

# Fail-closed privacy firewall regexes applied to serialized JSON output
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_SHA64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_NV_SERIAL_RE = re.compile(r"\b132\d{10}\b")
_PATH_RE = re.compile(r"(?:/root/|/home/|/Users/|/opt/|/etc/|/var/|/tmp/|[A-Za-z]:\\)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_FORBIDDEN_KEYS = frozenset((
    "bench_host", "bench_addr", "bench_mac", "wol_mac", "ipmi_host", "ipmi_user",
    "ipmi_passfile", "jump_host", "bench_user", "ssh_key", "password", "passwd",
    "token", "secret", "die_id_sha256", "boot_id", "tag", "card", "card_label",
    "hostname", "log_dir", "repo_dir",
))


def _env_disabled() -> bool:
    dnt = os.environ.get("DO_NOT_TRACK", "").strip().lower()
    if dnt in ("1", "true", "yes"):
        return True
    env_v = os.environ.get("CIMP_TELEMETRY", "").strip().lower()
    if env_v in ("0", "off", "false", "no", "disabled"):
        return True
    return False


def _env_enabled() -> bool:
    if _env_disabled():
        return False
    env_v = os.environ.get("CIMP_TELEMETRY", "").strip().lower()
    return env_v in ("1", "on", "true", "yes", "enabled")


def _atomic_write_json_0600(path: str | Path, data: dict) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp.%d" % os.getpid()
    raw = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, str(p))
    try:
        os.chmod(str(p), 0o600)
    except OSError:
        pass
    return str(p)


def get_telemetry_config(cimp_mod) -> dict:
    """Return normalized telemetry preference dict from config.json without mutating disk."""
    data = cimp_mod.load_file() or {}
    raw = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else {}
    consent = str(raw.get("consent") or "unset").strip().lower()
    if consent not in CONSENT_VALUES:
        consent = "unset"
    endpoint = str(
        os.environ.get("CIMP_TELEMETRY_ENDPOINT")
        or raw.get("endpoint")
        or DEFAULT_ENDPOINT
    ).strip()
    install_id = str(raw.get("install_id") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{16}", install_id):
        install_id = ""
    decided_at = str(raw.get("decided_at") or "").strip()
    return {
        "consent": consent,
        "endpoint": endpoint,
        "install_id": install_id,
        "decided_at": decided_at,
        "env_disabled": _env_disabled(),
        "env_enabled": _env_enabled(),
    }


def _ensure_install_id(cimp_mod) -> str:
    """Return persisted 16-hex install_id from config.json, creating one without altering consent."""
    cfg = get_telemetry_config(cimp_mod)
    if cfg["install_id"]:
        return cfg["install_id"]
    data = cimp_mod.load_file()
    if not isinstance(data, dict):
        data = {"version": getattr(cimp_mod, "VERSION", 1), "default_profile": "default", "profiles": {}}
    cur = dict(data.get("telemetry")) if isinstance(data.get("telemetry"), dict) else {}
    cur.setdefault("consent", cfg["consent"])
    cur.setdefault("endpoint", cfg["endpoint"] or DEFAULT_ENDPOINT)
    iid = secrets.token_hex(8)
    cur["install_id"] = iid
    data["telemetry"] = cur
    cimp_mod.save_file(data)
    return iid


def set_telemetry_consent(cimp_mod, consent: str, *, endpoint: str | None = None) -> dict:
    """Persist telemetry consent ("enabled" | "disabled" | "unset") to config.json (mode 0600)."""
    val = str(consent or "").strip().lower()
    if val in ("on", "yes", "true", "1"):
        val = "enabled"
    elif val in ("off", "no", "false", "0"):
        val = "disabled"
    if val not in CONSENT_VALUES:
        raise ValueError("invalid telemetry consent %r (expected enabled, disabled, or unset)" % (consent,))

    data = cimp_mod.load_file()
    if not isinstance(data, dict):
        data = {"version": getattr(cimp_mod, "VERSION", 1), "default_profile": "default", "profiles": {}}
    cur = dict(data.get("telemetry")) if isinstance(data.get("telemetry"), dict) else {}
    cur["consent"] = val
    cur["decided_at"] = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if endpoint is not None:
        ep = str(endpoint).strip()
        validate_endpoint(ep)
        cur["endpoint"] = ep
    else:
        cur.setdefault("endpoint", DEFAULT_ENDPOINT)
    iid = str(cur.get("install_id") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{16}", iid):
        cur["install_id"] = secrets.token_hex(8)
    data["telemetry"] = cur
    cimp_mod.save_file(data)
    return get_telemetry_config(cimp_mod)


def telemetry_enabled(cimp_mod) -> bool:
    if _env_disabled():
        return False
    if _env_enabled():
        return True
    return get_telemetry_config(cimp_mod)["consent"] == "enabled"


def needs_consent_prompt(cimp_mod) -> bool:
    """True when consent has never been decided and no environment override is active."""
    if _env_disabled() or _env_enabled():
        return False
    return get_telemetry_config(cimp_mod)["consent"] == "unset"


def validate_endpoint(url: str) -> str:
    """Allow HTTPS endpoints everywhere; permit plain HTTP only for localhost/127.0.0.1 testing."""
    u = str(url or "").strip()
    if not u:
        raise ValueError("telemetry endpoint URL is empty")
    parsed = urllib.parse.urlparse(u)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("telemetry endpoint URL missing hostname: %r" % (u,))
    if parsed.username or parsed.password:
        raise ValueError("telemetry endpoint URL must not embed credentials")
    if scheme == "https":
        return u
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return u
    raise ValueError("telemetry endpoint must use https:// (got %r)" % (u,))


def consent_summary_lines() -> list[str]:
    return [
        "Help improve CiMP's adaptive glitch hunter for hard CMP 170HX cards?",
        "If enabled, after each hunt finishes CiMP sends ONLY hardware-free glitch data:",
        "  - CiMP version/build/commit, Pico firmware tag, hunt mode & fast-shot flags",
        "  - A random per-install ID (not derived from hardware) to group repeat runs",
        "  - Boot VRM PMBus regs (13/46/7e/79/88/8b/8d), boot temp, d_card_mv",
        "  - Per-shot params (regime, v_dip, td, pw, vr, fast, tv) & outcomes",
        "  - NVVDD trough/base mV, timing summary, and winning shot (if held)",
        "NEVER sent: hostnames, IPs, MACs, usernames, paths, credentials,",
        "GPU serials, card labels, boot IDs, fuse dumps, or raw die IDs.",
        "Preview anytime: ./cimp telemetry preview <log-dir>  |  Change: ./cimp telemetry on|off",
    ]


def maybe_prompt_telemetry_cli(
    cimp_mod,
    *,
    input_fn=input,
    out_stream=None,
    force_tty: bool = False,
) -> str | None:
    """Ask the operator once up front (y/N) on interactive CLI runs when consent is unset.

    Returns the saved consent ("enabled" or "disabled") if prompted, else None.
    """
    if not needs_consent_prompt(cimp_mod):
        return None
    if os.environ.get("CIMP_IN_CURSES") == "1":
        return None
    if not force_tty and not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    out = out_stream if out_stream is not None else sys.stdout
    out.write("\n=== OPTIONAL GLITCH TELEMETRY (OPT-IN) ===\n")
    for ln in consent_summary_lines():
        out.write(ln + "\n")
    out.flush()
    try:
        ans = input_fn("Send opt-in glitch telemetry after hunts? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    choice = "enabled" if ans in ("y", "yes") else "disabled"
    set_telemetry_consent(cimp_mod, choice)
    if choice == "enabled":
        out.write("telemetry: enabled (opt-in saved to config.json; disable anytime with `./cimp telemetry off`)\n\n")
    else:
        out.write("telemetry: disabled (saved to config.json; enable anytime with `./cimp telemetry on`)\n\n")
    out.flush()
    return choice


def _cimp_build_meta() -> dict:
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_update as cu  # noqa: E402
        info = cu.local_build_info() if hasattr(cu, "local_build_info") else {}
        bnum = info.get("build_num") if isinstance(info.get("build_num"), int) else info.get("build")
        return {
            "version": str(info.get("version") or "unknown")[:24],
            "build": int(bnum) if isinstance(bnum, int) else None,
            "commit": str(info.get("git_sha") or info.get("short_sha") or info.get("commit") or "")[:12],
        }
    except Exception:
        return {"version": "unknown", "build": None, "commit": ""}


def _parse_kv_line(text: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in _KV_TOK_RE.finditer(text or "")}


def _opt_int(val, base: int = 10) -> int | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s in ("-", "none", "null", "None"):
        return None
    try:
        return int(s, base)
    except ValueError:
        return None


def _opt_float(val) -> float | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s in ("-", "none", "null", "None"):
        return None
    try:
        v = float(s)
        if v != v or v in (float("inf"), float("-inf")):
            return None
        return round(v, 3)
    except ValueError:
        return None


def _enum(val, allowed: frozenset[str], default: str = "unknown") -> str:
    s = str(val or "").strip().lower()
    return s if s in allowed else default


def _parse_boot_file(boot_path: Path, boot_index: int) -> tuple[dict, list[dict], dict]:
    """Parse one boot-NN.out file using strict numeric/enum allowlists."""
    text = boot_path.read_text(encoding="utf-8", errors="replace")
    pico_fw = ""
    boot_pmbus: dict[str, str] = {}
    start_temp: int | None = None
    timing_summary: dict | None = None
    terminal = "unknown"

    shot_by_step: dict[int, dict] = {}
    shot_extra: dict[tuple[int, int], dict] = {}
    step_order: list[int] = []
    d_samples: list[float] = []
    base_samples: list[int] = []
    trough_samples: list[int] = []
    last_d_card: float | None = None

    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if not pico_fw:
            m_fw = _ALLOWED_FW_RE.search(ln)
            if m_fw:
                pico_fw = m_fw.group(1)
        m_pm = _PMBUS_LINE_RE.search(ln)
        if m_pm:
            for tok in m_pm.group(1).split():
                if "=" in tok:
                    rk, rv = tok.split("=", 1)
                    rk = rk.lower()
                    if rk in _ALLOWED_PMBUS_REGS and _HEX_BYTES_RE.fullmatch(rv):
                        boot_pmbus[rk] = rv.lower()
            continue
        m_st = _START_TEMP_RE.match(ln)
        if m_st:
            start_temp = _opt_int(m_st.group(1))
            continue

        m_sh = _SHOT_LINE_RE.match(ln)
        if m_sh:
            kv = _parse_kv_line(m_sh.group(1))
            step = _opt_int(kv.get("step"))
            if step is None:
                continue
            rec = shot_by_step.get(step)
            if rec is None:
                rec = {"boot": boot_index, "step": step}
                shot_by_step[step] = rec
                step_order.append(step)
            rec["v"] = _opt_int(kv.get("v"))
            rec["td"] = _opt_int(kv.get("td"))
            rec["np"] = _opt_int(kv.get("np"))
            rec["pw"] = _opt_int(kv.get("pw"))
            rec["vr"] = _opt_int(kv.get("vr"))
            rec["fast"] = _opt_int(kv.get("fast"))
            rec["tv"] = _opt_int(kv.get("tv"))
            dly = _opt_int(kv.get("delay"))
            gp = _opt_int(kv.get("gap"))
            if dly is not None or gp is not None:
                shot_extra[(boot_index, step)] = {"delay_us": dly, "gap_us": gp}
            rec["first"] = bool(_opt_int(kv.get("first")) == 1)
            rec["stall"] = bool(_opt_int(kv.get("stall")) == 1)
            rec["kind"] = _enum(kv.get("kind"), _ALLOWED_KINDS)
            dsov = _opt_int(kv.get("DSOV"), 0)
            crc = _opt_int(kv.get("CRC"), 0)
            plm = _opt_int(kv.get("PLM"), 0)
            sent = _opt_int(kv.get("SENTINEL"), 0)
            if dsov is not None:
                rec["dsov"] = dsov & 0xFF
            if crc is not None:
                rec["crc"] = crc & 0xFF
            if plm is not None:
                rec["plm_full"] = (plm == 0xFFFFFFFF)
            if sent is not None:
                rec["sent0"] = (sent == 0)
            continue

        m_tm = _TIMING_LINE_RE.match(ln)
        if m_tm:
            kv = _parse_kv_line(m_tm.group(1))
            step = _opt_int(kv.get("step"))
            if step is not None and step in shot_by_step:
                rec = shot_by_step[step]
                rec["early_closed"] = bool(_opt_int(kv.get("early_closed")) == 1)
                t_tot = _opt_float(kv.get("t_total_ms"))
                if t_tot is not None:
                    rec["t_ms"] = round(t_tot, 1)
            continue

        m_ad = _ADAPT_LINE_RE.match(ln)
        if m_ad:
            kv = _parse_kv_line(m_ad.group(1))
            n_val = _opt_int(kv.get("n"))
            step_guess = (n_val - 1) if (n_val is not None and n_val >= 1) else None
            if step_guess is not None and step_guess in shot_by_step:
                rec = shot_by_step[step_guess]
                rec["regime"] = _enum(kv.get("regime"), _ALLOWED_REGIMES)
                rec["phase"] = _enum(kv.get("phase"), _ALLOWED_PHASES)
                rec["outcome"] = _enum(kv.get("outcome"), _ALLOWED_OUTCOMES)
                tr_v = _opt_int(kv.get("trough"))
                bs_v = _opt_int(kv.get("base"))
                dc_v = _opt_float(kv.get("d_card"))
                if tr_v is not None:
                    rec["trough_mv"] = tr_v
                    trough_samples.append(tr_v)
                if bs_v is not None:
                    rec["base_mv"] = bs_v
                    base_samples.append(bs_v)
                if dc_v is not None:
                    rec["d_card_mv"] = round(dc_v, 1)
                    last_d_card = round(dc_v, 1)
                    if tr_v is not None and rec.get("v") is not None and not rec.get("first"):
                        d_samples.append(float(tr_v - int(rec["v"])))
            continue

        m_ts = _TIMING_SUM_RE.match(ln)
        if m_ts:
            kv = _parse_kv_line(m_ts.group(1))
            timing_summary = {
                "shots": _opt_int(kv.get("shots")) or 0,
                "fast_shot": bool(_opt_int(kv.get("fast_shot")) == 1),
                "early_classify": bool(_opt_int(kv.get("early_classify")) == 1),
                "early_closed": _opt_int(kv.get("early_closed")) or 0,
                "median_ms": _opt_float(kv.get("median_ms")),
                "p95_ms": _opt_float(kv.get("p95_ms")),
                "shots_per_sec": _opt_float(kv.get("shots_per_sec")),
                "med_glitch_ms": _opt_float(kv.get("med_glitch_ms")),
                "med_vrm_ms": _opt_float(kv.get("med_vrm_ms")),
                "med_restore_ms": _opt_float(kv.get("med_restore_ms")),
                "med_classify_ms": _opt_float(kv.get("med_classify_ms")),
                "holds": _opt_int(kv.get("holds")) or 0,
                "poisons": _opt_int(kv.get("poisons")) or 0,
                "lost": _opt_int(kv.get("lost")) or 0,
            }
            continue

        if ">>> GOLDILOCKS HELD" in ln or "HOLD SEEN" in ln:
            terminal = "goldilocks_held"
        elif ">>> PARTIAL HELD" in ln and terminal == "unknown":
            terminal = "partial_hold"
        elif ">>> STALL DSOV0 HELD" in ln and terminal == "unknown":
            # Mistimed DSOV=0 stall holds stay unqualified ("unknown").
            if "(MISTIMED" not in ln and "MISTIMED;" not in ln:
                low_ln = ln.lower()
                if "[crc55_full_mask]" in low_ln or "goldilocks signature" in low_ln:
                    terminal = "goldilocks_held"
                elif "[partial]" in low_ln or ": dsov 0 while gfw is stalled" in low_ln:
                    terminal = "partial_hold"
                else:
                    # Legacy adaptive_shots.py log without explicit [crc55_full_mask]/[partial] tag:
                    # fall back to CRC+PLM on the line, then to the last parsed shot record.
                    m_crc = _STALL_CRC_RE.search(ln)
                    m_plm = _STALL_PLM_RE.search(ln)
                    if m_crc and m_plm:
                        crc_v = int(m_crc.group(1), 16)
                        plm_v = int(m_plm.group(1), 16)
                        terminal = "goldilocks_held" if (crc_v == 0x55 and plm_v == 0xFFFFFFFF) else "partial_hold"
                    elif step_order:
                        last_sh = shot_by_step[step_order[-1]]
                        if last_sh.get("kind") == "goldilocks" or last_sh.get("outcome") == "goldilocks":
                            terminal = "goldilocks_held"
                        elif last_sh.get("kind") == "partial" or last_sh.get("outcome") == "partial":
                            terminal = "partial_hold"
        elif ln.startswith("TIPPED ") and terminal == "unknown":
            terminal = "poison_tip" if "poison" in ln.lower() else "tipped"
        elif ln.startswith("STOP: unresolved GFW stall") and terminal == "unknown":
            terminal = "stall_stop"
        elif (
            ln.startswith("STOP: per-boot safety budget")
            or "sequence exhausted, no hold" in ln
            or "SHOT CAP " in ln
        ) and terminal == "unknown":
            terminal = "exhausted"
        elif (
            ln.startswith("STOPPED:")
            or "RESULT: STOPPED" in ln
            or "stop requested" in ln.lower()
            or "user stop" in ln.lower()
        ) and terminal == "unknown":
            terminal = "stopped"
        elif ln.startswith("TEMP GATE FAILED") and terminal == "unknown":
            terminal = "temp_gate_timeout"
        elif (
            ln.startswith("PREFLIGHT FAILED")
            or "RESULT: NO DIP" in ln
            or "RESULT: HOST GUARD" in ln
        ) and terminal == "unknown":
            terminal = "preflight_failed"

    shots = [shot_by_step[s] for s in step_order]
    boot_summary = {
        "boot": boot_index,
        "start_temp_raw": start_temp,
        "pmbus": boot_pmbus,
        "shots": len(shots),
        "terminal": terminal,
    }
    if timing_summary is not None:
        boot_summary["timing"] = timing_summary
    meta = {
        "pico_fw": pico_fw,
        "d_samples": d_samples,
        "base_samples": base_samples,
        "trough_samples": trough_samples,
        "last_d_card": last_d_card,
        "shot_extra": shot_extra,
    }
    return boot_summary, shots, meta


def _downsample_shots(shots: list[dict], cap: int = MAX_SHOTS_RECORDED) -> tuple[list[dict], bool]:
    if len(shots) <= cap:
        return shots, False
    interesting_idx = {
        i for i, s in enumerate(shots)
        if s.get("kind") != "under" or s.get("outcome") not in (None, "under") or s.get("sent0") or s.get("stall")
    }
    keep = sorted(interesting_idx)
    if len(keep) >= cap:
        return [shots[i] for i in keep[-cap:]], True
    rem_slots = cap - len(keep)
    other = [i for i in range(len(shots)) if i not in interesting_idx]
    if other and rem_slots > 0:
        stride = max(1.0, len(other) / float(rem_slots))
        picked = [other[min(len(other) - 1, int(k * stride))] for k in range(rem_slots)]
        keep = sorted(set(keep).union(picked))
    return [shots[i] for i in keep[:cap]], True


def _load_plan_allowlist(log_dir: Path) -> dict:
    out = {
        "mode": "unknown",
        "min_v": None,
        "max_v": None,
        "allow_overlap": None,
        "fast_shot": None,
        "early_classify": None,
        "budget": None,
        "poison_streak": None,
    }
    seen_paths: set[Path] = set()
    plan_candidates: list[Path] = []
    for name in (
        "hunt-plan-adaptive.json",
        "reviewed-plan.json",
        "hunt-plan-slow.json",
        "hunt-plan-overlap.json",
        "hunt-plan-train.json",
        "hunt-plan-init.json",
        "plan.json",
    ):
        cand = log_dir / name
        if cand not in seen_paths:
            seen_paths.add(cand)
            plan_candidates.append(cand)
    for cand in sorted(log_dir.glob("hunt-plan-*.json")):
        if cand not in seen_paths:
            seen_paths.add(cand)
            plan_candidates.append(cand)
    _skip_tokens = ("win", "state", "telemetry", "receipt", "summary", "brief", "snap")
    for cand in sorted(log_dir.glob("*.json")):
        bn = cand.name.lower()
        if cand not in seen_paths and not any(tok in bn for tok in _skip_tokens):
            seen_paths.add(cand)
            plan_candidates.append(cand)

    for p in plan_candidates:
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        ad = doc.get("adaptive") if isinstance(doc.get("adaptive"), dict) else {}
        env = doc.get("env") if isinstance(doc.get("env"), dict) else {}
        raw_mode = ad.get("mode") or doc.get("phase")
        raw_mode_l = str(raw_mode or "").strip().lower()
        phase_l = str(doc.get("phase") or "").strip().lower()
        is_plan_doc = bool(
            ad
            or isinstance(doc.get("columns"), list)
            or isinstance(doc.get("steps"), list)
            or raw_mode_l in _ALLOWED_MODES
            or phase_l in ("train", "init", "dwell", "readmap")
        )
        if not is_plan_doc:
            continue
        if raw_mode_l in _ALLOWED_MODES:
            out["mode"] = _enum(raw_mode, _ALLOWED_MODES)
        elif phase_l in ("train", "init", "dwell", "readmap") or isinstance(doc.get("columns"), list) or isinstance(doc.get("steps"), list):
            out["mode"] = "static"
        else:
            out["mode"] = "unknown"
        out["min_v"] = _opt_int(ad.get("min_v"))
        out["max_v"] = _opt_int(ad.get("max_v"))
        if out["min_v"] is None and isinstance(doc.get("columns"), list):
            step_vs: list[int] = []
            for col in doc["columns"]:
                if not isinstance(col, dict):
                    continue
                for st in col.get("steps") or []:
                    if isinstance(st, (list, tuple)) and st:
                        sv = _opt_int(st[0])
                        if sv is not None:
                            step_vs.append(sv)
            if step_vs:
                out["min_v"] = min(step_vs)
                out["max_v"] = max(step_vs)
        if isinstance(ad.get("allow_overlap"), bool):
            out["allow_overlap"] = ad["allow_overlap"]
        elif isinstance(doc.get("allow_overlap"), bool):
            out["allow_overlap"] = doc["allow_overlap"]
        elif str(doc.get("phase") or "").strip().lower() == "overlap":
            out["allow_overlap"] = True
        out["budget"] = _opt_int(ad.get("budget") or doc.get("max_shots_per_boot") or env.get("SHOTCAP"))
        out["poison_streak"] = _opt_int(env.get("POISON_STREAK"))
        if "FAST_SHOT" in env:
            out["fast_shot"] = bool(_opt_int(env.get("FAST_SHOT")) == 1)
        elif isinstance(ad.get("fast_shot"), bool):
            out["fast_shot"] = ad["fast_shot"]
        if "EARLY_CLASSIFY" in env:
            out["early_classify"] = bool(_opt_int(env.get("EARLY_CLASSIFY")) == 1)
        elif isinstance(ad.get("early_classify"), bool):
            out["early_classify"] = ad["early_classify"]
        break
    if out["mode"] == "unknown":
        st_p = log_dir / "adaptive-state.json"
        if st_p.is_file():
            try:
                sdoc = json.loads(st_p.read_text(encoding="utf-8"))
            except Exception:
                sdoc = None
            if isinstance(sdoc, dict):
                sm = str(sdoc.get("mode") or "").strip().lower()
                if sm in _ALLOWED_MODES and sm != "unknown":
                    out["mode"] = sm
                if out["min_v"] is None:
                    out["min_v"] = _opt_int(sdoc.get("min_v"))
                if out["max_v"] is None:
                    out["max_v"] = _opt_int(sdoc.get("max_v"))
                if out["allow_overlap"] is None and isinstance(sdoc.get("allow_overlap"), bool):
                    out["allow_overlap"] = sdoc["allow_overlap"]
    return out


def _load_win_allowlist(log_dir: Path) -> dict | None:
    candidates = sorted(log_dir.glob("*win*.json"))
    for p in candidates:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("shot"), dict):
            continue
        sh = doc["shot"]
        return {
            "regime": _enum(sh.get("regime"), _ALLOWED_REGIMES),
            "v_dip_mv": _opt_int(sh.get("v_dip_mv")),
            "td_us": _opt_int(sh.get("td_us")),
            "pulses": _opt_int(sh.get("pulses")),
            "pw_us": _opt_int(sh.get("pw_us")),
            "v_restore_mv": _opt_int(sh.get("v_restore_mv")),
            "fast": _opt_int(sh.get("fast")),
            "delay_us": _opt_int(sh.get("delay_us")),
            "gap_us": _opt_int(sh.get("gap_us")),
            "tv_us": _opt_int(sh.get("tv_us")),
            "allow_overlap": bool(sh.get("allow_overlap", False)),
            "d_card_mv": _opt_float(doc.get("d_card_mv")),
            "trough_mv": _opt_int(doc.get("trough_mv")),
            "base_mv": _opt_int(doc.get("base_mv")),
            "boot_temp_raw": _opt_int(doc.get("boot_temp_raw")),
        }
    return None


def verify_payload_clean(payload: dict) -> tuple[bool, list[str]]:
    """Fail-closed privacy firewall: verify zero PII, paths, IPs, MACs, serials, or secrets."""
    issues: list[str] = []

    def _walk_keys(obj, prefix=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in _FORBIDDEN_KEYS:
                    issues.append("forbidden key %s%s" % (prefix, k))
                _walk_keys(v, prefix + str(k) + ".")
        elif isinstance(obj, list):
            for item in obj:
                _walk_keys(item, prefix)

    _walk_keys(payload)
    try:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as e:
        return False, ["non-serializable payload: %s" % e]

    if len(raw.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        issues.append("payload exceeds %d byte cap" % MAX_PAYLOAD_BYTES)
    for label, rx in (
        ("ipv4", _IPV4_RE),
        ("mac", _MAC_RE),
        ("uuid", _UUID_RE),
        ("sha256", _SHA64_RE),
        ("nv_serial", _NV_SERIAL_RE),
        ("path", _PATH_RE),
        ("email", _EMAIL_RE),
    ):
        m = rx.search(raw)
        if m:
            issues.append("privacy firewall matched %s (%r)" % (label, m.group(0)[:32]))
    return (len(issues) == 0), issues


def _load_saved_payload(log_dir: Path) -> dict | None:
    """Load an existing verified telemetry-payload.json from log_dir if present and valid."""
    pp = log_dir / "telemetry-payload.json"
    if not pp.is_file():
        return None
    try:
        doc = json.loads(pp.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    if doc.get("schema") != SCHEMA:
        return None
    rid = str(doc.get("run_id") or "")
    iid = str(doc.get("install_id") or "")
    du = str(doc.get("date_utc") or "")
    if not (re.fullmatch(r"[0-9a-f]{16}", rid) and re.fullmatch(r"[0-9a-f]{16}", iid) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", du)):
        return None
    if isinstance(doc.get("boots"), list) and len(doc["boots"]) > MAX_BOOTS_RECORDED:
        return None
    ok, _issues = verify_payload_clean(doc)
    return doc if ok else None


def _deterministic_run_id(payload: dict) -> str:
    """Derive a stable 16-hex run_id solely from scrubbed physics fields (never paths or hardware IDs)."""
    stable_core = {k: v for k, v in payload.items() if k not in ("run_id", "install_id", "date_utc")}
    raw = json.dumps(stable_core, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def build_hunt_telemetry_payload(
    log_dir: str | Path,
    *,
    install_id: str = "",
) -> dict:
    """Build a strictly scrubbed, allowlisted `cimp-glitch-telemetry-v1` payload from a hunt log dir."""
    ld = Path(log_dir)
    if not ld.is_dir():
        raise FileNotFoundError("hunt log directory not found: %s" % log_dir)
    saved = _load_saved_payload(ld)

    boot_files: list[tuple[int, Path]] = []
    for p in ld.glob("boot-*.out"):
        m = re.match(r"^boot-(\d+)\.out$", p.name)
        if m:
            boot_files.append((int(m.group(1)), p))
    if not boot_files:
        for p in ld.glob("boot-*.log"):
            m = re.match(r"^boot-(\d+)\.log$", p.name)
            if m:
                boot_files.append((int(m.group(1)), p))
    boot_files.sort(key=lambda x: x[0])

    boots: list[dict] = []
    all_shots: list[dict] = []
    shot_extra_all: dict[tuple[int, int], dict] = {}
    pico_fw = ""
    d_samples: list[float] = []
    base_samples: list[int] = []
    trough_samples: list[int] = []
    last_d_card: float | None = None

    for b_idx, bp in boot_files:
        bsum, bshots, bmeta = _parse_boot_file(bp, b_idx)
        boots.append(bsum)
        all_shots.extend(bshots)
        shot_extra_all.update(bmeta.get("shot_extra") or {})
        if bmeta["pico_fw"] and not pico_fw:
            pico_fw = bmeta["pico_fw"]
        d_samples.extend(bmeta["d_samples"])
        base_samples.extend(bmeta["base_samples"])
        trough_samples.extend(bmeta["trough_samples"])
        if bmeta["last_d_card"] is not None:
            last_d_card = bmeta["last_d_card"]

    boot_temp_by_idx = {b["boot"]: b.get("start_temp_raw") for b in boots}
    plan = _load_plan_allowlist(ld)
    if plan["mode"] == "unknown" and all_shots and not (ld / "adaptive-state.json").is_file():
        if not any(sh.get("phase") not in (None, "", "unknown") for sh in all_shots):
            plan["mode"] = "static"
    win = _load_win_allowlist(ld)
    if win is None:
        for sh in reversed(all_shots):
            if sh.get("kind") == "goldilocks":
                ex = shot_extra_all.get((sh.get("boot"), sh.get("step")), {})
                dly_u = ex.get("delay_us")
                gap_u = ex.get("gap_us")
                ov_flag = plan.get("allow_overlap")
                if not isinstance(ov_flag, bool):
                    ov_flag = bool(sh.get("tv") == 171 or (dly_u is not None and dly_u >= 300))
                reg = sh.get("regime")
                if not reg or reg == "unknown":
                    if (sh.get("np") or 1) >= 2:
                        reg = "train"
                    elif plan.get("mode") == "overlap" or sh.get("tv") == 171 or ov_flag:
                        reg = "push3_overlap"
                    elif sh.get("fast") == 0:
                        reg = "slow_edge"
                    elif sh.get("fast") == 1:
                        reg = "fast_single"
                    else:
                        reg = "unknown"
                win = {
                    "regime": _enum(reg, _ALLOWED_REGIMES),
                    "v_dip_mv": sh.get("v"),
                    "td_us": sh.get("td"),
                    "pulses": sh.get("np"),
                    "pw_us": sh.get("pw"),
                    "v_restore_mv": sh.get("vr"),
                    "fast": sh.get("fast"),
                    "delay_us": dly_u,
                    "gap_us": gap_u,
                    "tv_us": sh.get("tv"),
                    "allow_overlap": ov_flag,
                    "d_card_mv": sh.get("d_card_mv"),
                    "trough_mv": sh.get("trough_mv"),
                    "base_mv": sh.get("base_mv"),
                    "boot_temp_raw": boot_temp_by_idx.get(sh.get("boot")),
                }
                break
    elif win.get("boot_temp_raw") is None:
        win_boot = next((sh.get("boot") for sh in reversed(all_shots) if sh.get("kind") == "goldilocks"), None)
        bt = boot_temp_by_idx.get(win_boot) if win_boot is not None else (boots[-1].get("start_temp_raw") if boots else None)
        if bt is not None:
            win["boot_temp_raw"] = bt

    final_result = "goldilocks_held" if win is not None else (boots[-1]["terminal"] if boots else "empty")
    d_med = round(float(statistics.median(d_samples)), 1) if d_samples else last_d_card
    base_med = int(round(statistics.median(base_samples))) if base_samples else None

    req_iid = str(install_id or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{16}", req_iid):
        req_iid = ""
    boots_out = boots[-MAX_BOOTS_RECORDED:]

    if saved is not None:
        s_out = saved.get("outcome") if isinstance(saved.get("outcome"), dict) else {}
        same_run = (s_out.get("total_shots") == len(all_shots) and s_out.get("boots") == len(boots))
        s_iid = str(saved.get("install_id") or "")
        if same_run and (not req_iid or s_iid == req_iid):
            if req_iid or s_iid != _UNASSIGNED_INSTALL_ID:
                return saved

    saved_rid = ""
    saved_date = ""
    if saved is not None:
        s_out = saved.get("outcome") if isinstance(saved.get("outcome"), dict) else {}
        if s_out.get("total_shots") == len(all_shots) and s_out.get("boots") == len(boots):
            saved_rid = str(saved.get("run_id") or "")
            saved_date = str(saved.get("date_utc") or "")

    iid = req_iid or (
        str(saved.get("install_id") or "")
        if (saved is not None and str(saved.get("install_id") or "") != _UNASSIGNED_INSTALL_ID)
        else _UNASSIGNED_INSTALL_ID
    )
    date_utc = saved_date or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")

    cap = MAX_SHOTS_RECORDED
    while True:
        shots_out, truncated = _downsample_shots(all_shots, cap=cap)
        payload = {
            "schema": SCHEMA,
            "run_id": saved_rid or _UNASSIGNED_INSTALL_ID,
            "install_id": iid,
            "date_utc": date_utc,
            "cimp": _cimp_build_meta(),
            "bench": {
                "pico_fw": pico_fw or "unknown",
                "fw_push3": "push3" in pico_fw,
                "fw_debug": pico_fw.endswith("-debug"),
            },
            "plan": plan,
            "calibration": {
                "d_card_mv": d_med,
                "base_mv_median": base_med,
                "trough_mv_min": min(trough_samples) if trough_samples else None,
                "trough_mv_max": max(trough_samples) if trough_samples else None,
                "traced_shots": len(trough_samples),
            },
            "outcome": {
                "result": final_result,
                "boots": len(boots),
                "total_shots": len(all_shots),
                "shots_included": len(shots_out),
                "shots_truncated": truncated,
                "winning_shot": win,
            },
            "boots": boots_out,
            "shots": shots_out,
        }
        if not saved_rid:
            payload["run_id"] = _deterministic_run_id(payload)
        raw_bytes = len(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))
        if raw_bytes <= MAX_PAYLOAD_BYTES or cap <= 20:
            break
        cap = max(20, cap // 2)

    ok, issues = verify_payload_clean(payload)
    if not ok:
        raise ValueError("telemetry privacy firewall blocked payload: %s" % "; ".join(issues))
    return payload


def send_telemetry_payload(
    payload: dict,
    *,
    endpoint: str = DEFAULT_ENDPOINT,
    timeout_s: float = SEND_TIMEOUT_S,
) -> dict:
    """Validate and POST scrubbed telemetry JSON over HTTPS (never raises on network errors)."""
    if _env_disabled():
        return {
            "ok": False,
            "status_code": 0,
            "bytes": 0,
            "endpoint": str(endpoint),
            "error": "blocked by DO_NOT_TRACK / CIMP_TELEMETRY=0",
        }
    ok, issues = verify_payload_clean(payload)
    if not ok:
        return {"ok": False, "status_code": 0, "bytes": 0, "endpoint": endpoint, "error": "; ".join(issues)}
    try:
        url = validate_endpoint(endpoint)
    except ValueError as e:
        return {"ok": False, "status_code": 0, "bytes": 0, "endpoint": str(endpoint), "error": str(e)}

    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ver = str((payload.get("cimp") or {}).get("version") or "2.2")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "CiMP/%s" % ver,
            "X-CiMP-Telemetry-Schema": SCHEMA,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=float(timeout_s)) as resp:
            code = int(getattr(resp, "status", 0) or resp.getcode() or 0)
            return {
                "ok": 200 <= code < 300,
                "status_code": code,
                "bytes": len(body),
                "endpoint": url,
                "error": "" if (200 <= code < 300) else ("HTTP %d" % code),
            }
    except urllib.error.HTTPError as e:
        return {
            "ok": False,
            "status_code": int(getattr(e, "code", 0) or 0),
            "bytes": len(body),
            "endpoint": url,
            "error": "HTTP %s" % getattr(e, "code", "error"),
        }
    except Exception as e:
        return {
            "ok": False,
            "status_code": 0,
            "bytes": len(body),
            "endpoint": url,
            "error": str(e)[:160],
        }


def submit_hunt_telemetry(
    log_dir: str | Path,
    cimp_mod,
    *,
    force: bool = False,
    manual: bool = False,
    dry_run: bool = False,
    endpoint_override: str | None = None,
    quiet_skip: bool = False,
) -> dict:
    """Build, persist locally (0600), and send telemetry for a completed hunt log directory."""
    ld = Path(log_dir)
    status_path = ld / "telemetry-status.json"
    payload_path = ld / "telemetry-payload.json"

    if not dry_run and _env_disabled():
        return {
            "ok": False,
            "skipped": True,
            "reason": "env_disabled",
            "error": "blocked by DO_NOT_TRACK / CIMP_TELEMETRY=0",
        }

    if not manual and not force and not telemetry_enabled(cimp_mod):
        return {"skipped": True, "reason": "disabled"}

    if not force and not dry_run and status_path.is_file():
        try:
            prev = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(prev, dict) and prev.get("sent") is True:
                return {"ok": True, "skipped": True, "reason": "already_sent", "status_path": str(status_path)}
        except Exception:
            pass

    cfg = get_telemetry_config(cimp_mod)
    iid = cfg["install_id"]
    if not iid and not dry_run:
        try:
            iid = _ensure_install_id(cimp_mod)
        except Exception:
            iid = secrets.token_hex(8)
    endpoint = endpoint_override or cfg["endpoint"] or DEFAULT_ENDPOINT

    try:
        payload = build_hunt_telemetry_payload(ld, install_id=iid)
    except Exception as e:
        if not quiet_skip:
            print("telemetry: skipped (%s)" % e, flush=True)
        return {"ok": False, "skipped": True, "error": str(e)}

    if (payload.get("outcome") or {}).get("total_shots", 0) == 0 and not (payload.get("boots") or []):
        return {"skipped": True, "reason": "no_hunt_data"}

    _atomic_write_json_0600(payload_path, payload)
    raw_len = len(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "bytes": raw_len,
            "endpoint": endpoint,
            "payload_path": str(payload_path),
            "payload": payload,
        }

    res = send_telemetry_payload(payload, endpoint=endpoint)
    rec = {
        "schema": SCHEMA,
        "sent": bool(res["ok"]),
        "status_code": res["status_code"],
        "bytes": res["bytes"],
        "endpoint": res["endpoint"],
        "error": res["error"],
        "ts": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _atomic_write_json_0600(status_path, rec)
    if res["ok"]:
        print("telemetry: sent %.1f KB (HTTP %d) -> %s" % (res["bytes"] / 1024.0, res["status_code"], res["endpoint"]), flush=True)
    else:
        print(
            "telemetry: saved scrubbed payload at %s (send deferred: %s)"
            % (payload_path, res["error"] or "unreachable"),
            flush=True,
        )
    return {**res, "payload_path": str(payload_path), "status_path": str(status_path)}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp telemetry",
        description="Opt-in glitch telemetry (hardware-free numeric/enum physics data + random per-install ID).",
    )
    sub = p.add_subparsers(dest="sub", required=True)
    sub.add_parser("status", help="show current telemetry opt-in consent and endpoint")
    sp_on = sub.add_parser("on", help="opt in to sending glitch telemetry after hunts")
    sp_on.add_argument("--endpoint", help="optional custom HTTPS ingest endpoint URL")
    sub.add_parser("off", help="disable glitch telemetry (default)")

    sp_prev = sub.add_parser("preview", help="build and display the exact scrubbed payload for a hunt log dir (sends nothing)")
    sp_prev.add_argument("log_dir", help="path to hunt log directory")
    sp_prev.add_argument("--json", action="store_true", help="print full JSON payload")

    sp_exp = sub.add_parser("export", help="write scrubbed telemetry JSON (mode 0600) to a file without sending")
    sp_exp.add_argument("log_dir", help="path to hunt log directory")
    sp_exp.add_argument("--out", required=True, help="output JSON path")

    sp_send = sub.add_parser("send", help="send scrubbed telemetry for one completed hunt log directory")
    sp_send.add_argument("log_dir", help="path to hunt log directory")
    sp_send.add_argument("--endpoint", help="override ingest endpoint URL")
    sp_send.add_argument("--dry-run", action="store_true", help="build, verify, and save payload locally without HTTP POST")
    sp_send.add_argument("--yes", action="store_true", help="confirm send without interactive y/N prompt")
    sp_send.add_argument("--force", action="store_true", help="resend even if telemetry-status.json already records a sent receipt")
    return p


def main(cimp_mod, argv: list[str]) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)

    if a.sub == "status":
        cfg = get_telemetry_config(cimp_mod)
        eff = "ENABLED" if telemetry_enabled(cimp_mod) else "DISABLED"
        print("Telemetry status : %s (saved consent=%s)" % (eff, cfg["consent"]))
        if cfg["env_disabled"]:
            print("Env override     : disabled via CIMP_TELEMETRY / DO_NOT_TRACK")
        elif cfg["env_enabled"]:
            print("Env override     : enabled via CIMP_TELEMETRY")
        print("Endpoint         : %s" % cfg["endpoint"])
        print("Install ID       : %s" % (cfg["install_id"] or "(none until opted in)"))
        if cfg["decided_at"]:
            print("Decided at       : %s" % cfg["decided_at"])
        return 0

    if a.sub == "on":
        try:
            cfg = set_telemetry_consent(cimp_mod, "enabled", endpoint=a.endpoint)
        except ValueError as e:
            print("error: %s" % e, file=sys.stderr)
            return 2
        print("Telemetry ENABLED (opt-in saved, mode 0600). Endpoint: %s" % cfg["endpoint"])
        return 0

    if a.sub == "off":
        set_telemetry_consent(cimp_mod, "disabled")
        print("Telemetry DISABLED (saved, mode 0600).")
        return 0

    if a.sub == "preview":
        cfg = get_telemetry_config(cimp_mod)
        try:
            payload = build_hunt_telemetry_payload(a.log_dir, install_id=cfg["install_id"])
        except Exception as e:
            print("error: %s" % e, file=sys.stderr)
            return 1
        raw = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)
        wire_n = len(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))
        if a.json:
            print(raw)
            return 0
        out = payload["outcome"]
        cal = payload["calibration"]
        print("TELEMETRY PREVIEW (%s, %d wire bytes, privacy firewall: PASS)" % (SCHEMA, wire_n))
        print("  run_id=%s  install_id=%s%s" % (
            payload["run_id"],
            payload["install_id"],
            " (assigned on opt-in/send)" if payload["install_id"] == _UNASSIGNED_INSTALL_ID else "",
        ))
        print("  cimp=%s build=%s commit=%s  pico_fw=%s" % (
            payload["cimp"]["version"], payload["cimp"]["build"], payload["cimp"].get("commit") or "-", payload["bench"]["pico_fw"],
        ))
        print("  plan=%s v=%s..%s fast_shot=%s" % (payload["plan"]["mode"], payload["plan"]["min_v"], payload["plan"]["max_v"], payload["plan"]["fast_shot"]))
        print("  result=%s boots=%d total_shots=%d shots_included=%d" % (out["result"], out["boots"], out["total_shots"], out["shots_included"]))
        print("  calibration: d_card_mv=%s base_med=%s trough=[%s..%s] traced=%d" % (
            cal["d_card_mv"], cal["base_mv_median"], cal["trough_mv_min"], cal["trough_mv_max"], cal["traced_shots"],
        ))
        if out.get("winning_shot"):
            ws = out["winning_shot"]
            print("  winning_shot: regime=%s v=%s td=%s pw=%s vr=%s fast=%s trough=%s" % (
                ws.get("regime"), ws.get("v_dip_mv"), ws.get("td_us"), ws.get("pw_us"),
                ws.get("v_restore_mv"), ws.get("fast"), ws.get("trough_mv"),
            ))
        print("  (pass --json to inspect every byte; nothing was sent)")
        return 0

    if a.sub == "export":
        cfg = get_telemetry_config(cimp_mod)
        try:
            payload = build_hunt_telemetry_payload(a.log_dir, install_id=cfg["install_id"])
            out_p = _atomic_write_json_0600(a.out, payload)
        except Exception as e:
            print("error: %s" % e, file=sys.stderr)
            return 1
        n_b = len(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))
        print("Exported scrubbed telemetry (%d bytes, mode 0600) to %s" % (n_b, out_p))
        return 0

    if a.sub == "send":
        if not a.dry_run and _env_disabled():
            print("REFUSED: telemetry blocked by DO_NOT_TRACK / CIMP_TELEMETRY=0", file=sys.stderr)
            return 2
        if not a.dry_run and not a.yes and not telemetry_enabled(cimp_mod):
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                print("REFUSED: telemetry is disabled; pass --yes or run `./cimp telemetry on` first", file=sys.stderr)
                return 2
            ans = input("Send scrubbed glitch telemetry for %s? [y/N]: " % a.log_dir).strip().lower()
            if ans not in ("y", "yes"):
                print("Cancelled (nothing sent).")
                return 0
        res = submit_hunt_telemetry(
            a.log_dir,
            cimp_mod,
            force=bool(a.force),
            manual=True,
            dry_run=bool(a.dry_run),
            endpoint_override=a.endpoint,
        )
        if a.dry_run:
            print("Dry-run OK: %d bytes verified clean at %s (endpoint %s)" % (
                res.get("bytes", 0), res.get("payload_path", ""), res.get("endpoint", ""),
            ))
            return 0
        if res.get("reason") == "env_disabled":
            print("REFUSED: %s" % (res.get("error") or "blocked by DO_NOT_TRACK / CIMP_TELEMETRY=0"), file=sys.stderr)
            return 2
        if res.get("reason") == "already_sent":
            print("telemetry: already sent (see %s); pass --force to resend" % res.get("status_path", ""))
            return 0
        return 0 if res.get("ok") else 1

    return 2
