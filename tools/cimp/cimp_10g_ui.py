#!/usr/bin/env python3
"""CiMP Phase 3: Unified GA100 auto-detection and 6-stage 10 GB Software AIO TUI.

Provides:
  1. Read-only GA100 PCI SKU detection (local sysfs + remote SSH probe tokens)
     to distinguish 10 GB CMP 170HX (0x2082, software RIR, no Pico needed) from
     8 GB CMP 170HX (0x20C2, factory-spent RIR, Pico voltage glitch required),
     plus converted A100-PCIE-40GB (0x20F1), A100 80GB PCIe (0x20B5), and
     A800 80GB PCIe (0x20F5).
  2. A seamless 6-stage curses TUI (`[1:Intake] > [2:RIR Unlock] > [3:TPC & Plan]
     > [4:Burn OTP] > [5:A100 Flash] > [6:Verify & Diag]`) that omits all 8 GB
     Pico / Auto-Hunt / Hold-Gate stages and dispatches every operation through
     the audited `cimp_10g.py` and `cimp_diag.py` entrypoints under `python3 -I`
     (preserving hardware locks, controller locks, host-global safety gates, live
     silicon plan rebuilds, signal deferral during OTP writes, and interactive TTY
     typed confirmations without ever passing `--non-interactive-confirm`).
"""
from __future__ import annotations

from contextlib import contextmanager
import curses
import errno
import io
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import subprocess
import sys
import tarfile
import termios
import threading
import time
from typing import Any, Callable

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(HERE)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from ten_gb import constants as C  # noqa: E402
from ten_gb.bar0 import decode_ecid, normalize_bdf  # noqa: E402
from ten_gb import constants as C10  # noqa: E402
from ten_gb.state import (  # noqa: E402
    FleetWorkspace,
    _global_state_root,
    active_volatile_probe_taint,
    effective_manual_exclusions,
    find_a100_40g_rom,
    get_burn_in_progress,
    get_pass1_cold_verify_receipt,
    get_pending_cold_verify,
    sha256_bytes,
)

SWITCH_TO_8G = "SWITCH_TO_8G"

GA100_PCI_IDS = frozenset((0x2082, 0x20C2, 0x20F1, 0x20B5, 0x20F5))
TEN_GB_FAMILY_IDS = frozenset((0x2082, 0x20F1))
EIGHT_GB_FAMILY_IDS = frozenset((0x20C2, 0x20B5, 0x20F5))

_BDF_RE = re.compile(r"^[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$")
_ECID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _canon_bdf(raw: str) -> str:
    """Return canonical lower-case BDF (handling 5-digit/8-digit VMD domains consistently)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    try:
        return normalize_bdf(s).lower()
    except ValueError:
        return s.lower()
_STAGE_DIR_RE = re.compile(r"^/tmp/cimp-10g-stage\.[A-Za-z0-9]+$")
_ALLOWED_TOOLS = frozenset(("cimp_10g", "cimp_diag", "cimp_cycle"))
_ALLOWED_STAGE_EXTS = frozenset((".py", ".cu", ".c", ".h", ".md"))
_ALLOWED_STAGE_NAMES = frozenset(("Makefile", "LICENSE", "LICENSE-cmpctl"))

STAGES_10G: tuple[tuple[int, str], ...] = (
    (1, "Intake"),
    (2, "RIR Unlock"),
    (3, "TPC & Plan"),
    (4, "Burn OTP"),
    (5, "A100 Flash"),
    (6, "Verify & Diag"),
)

HOTKEYS_10G: dict[int, str] = {
    1: "[I]Intake [P]LivePeek [S]48GScreen [V]48GProbe [Up/Dn]Card [Enter]Next [8]8GBMode [?]Help [Q]Quit",
    2: "[O]OpenPLM [D]DryRun [B]BurnRIR [C]ColdCycle [I]ReIntake [Enter]Next [8]8GBMode [?]Help [Q]Quit",
    3: "[M]TPCMatrix [1]Pass1 [2]Pass2 [F]48G [N]NVL [G]MIG [E]Media [X]DisOnly [Enter]Burn [?]Help [Q]Quit",
    4: "[D]DryRun [B]BurnOTP [C]ColdCycle [V]VerifyCold [H]Hold [Enter]A100 [8]8GBMode [?]Help [Q]Quit",
    5: "[R]ROM [P]Preflight [G]Bridge [W]RepBr [L]RestBr [D]DryFlash [F]Flash [I]IFR-Dry [K]IFR-Exec [E]ECC [?]Help [Q]Quit",
    6: "[U]Qualify [S]SMCheck [V]VRAMStress [B]Blackbox [I]Refresh [8]8GBMode [?]Help [Q]Quit",
}

HELP_10G: dict[int, list[tuple[str, str]]] = {
    1: [
        ("[I] Intake", "Run driverless 2-pass 512+8-row fuse/RIR dump on selected live 10 GB slot."),
        ("[P] LivePeek", "Read-only BAR0 inspection via /dev/gpcprobe when nvidia.ko is loaded."),
        ("[S] 48GScreen", "Screen saved intake snapshots for 6-stack 48 GiB candidates."),
        ("[V] 48GProbe", "Run zero-OTP volatile SW-IFF + FLR + PRAMIN stack probe (dry-run or execute)."),
        ("[Up/Dn]", "Select active GA100 card in the detected/workspace table."),
        ("[8] 8GBMode", "Switch seamlessly to the 8 GB Pico voltage-glitch TUI."),
    ],
    2: [
        ("[O] OpenPLM", "Load/unload gpu_unlock.ko to open BAR0 PLMs (0x2082 only; prompts OPENPLM)."),
        ("[D] DryRun", "Dry-run RIR DSOV plan check (zero OTP writes)."),
        ("[B] BurnRIR", "Burn proven row-0 0x00950015 RIR DSOV record on 0x2082 (interactive TTY confirm)."),
        ("[C] ColdCycle", "Power-cycle remote bench via IPMI/WoL (refused if any hold/in-progress active)."),
        ("[I] ReIntake", "Re-run driverless intake after cold boot to confirm DSOV=0 latched."),
    ],
    3: [
        ("[M] TPCMatrix", "Open the interactive curses 8x8 GPC x TPC exclusion editor (defective locked)."),
        ("[1] Pass1", "Generate strict-order Pass-1 plan (FF + DEVIDA/B=0x20F1 last, zero columns)."),
        ("[2] Pass2", "Generate Pass-2 column plan (ECC/remapper/FP64/TTU; requires Pass-1 receipt)."),
        ("[F] 48G", "Toggle --48g target (clean OPT_FBP_DEFECTIVE==0x000 6-stack dies only)."),
        ("[N/G/E]", "Toggle optional NVLink (--nvlink), MIG (--mig), or Media (--nvdec --nvjpg-ofa)."),
        ("[X] DisOnly", "Toggle --disable-only for mixed-direction step-1 split plans (built with [1])."),
    ],
    4: [
        ("[D] DryRun", "Rebuild plan from live 512 OTP rows and verify simulator (zero writes)."),
        ("[B] BurnOTP", "Execute irreversible 10 GB OTP burn (shows plan options; TTY confirm)."),
        ("[C] ColdCycle", "Verified cold power cycle (refused with DO NOT COLD-BOOT on any hold)."),
        ("[V] VerifyCold", "Cold-boot 512-row + OPT_* verification (clears gate & mints Pass-1 receipt)."),
        ("[H] Hold", "Inspect active ECID partial-burn hold (or clear interactively with reason)."),
    ],
    5: [
        ("[R] ROM", "Set HPE A100-PCIE-40GB VBIOS ROM path (e.g. 92.00.90.00.08)."),
        ("[P] Preflight", "Check PCIR, MMIO64, driverless state, bridge readiness, and nvflashk BDF."),
        ("[G/W/L]", "Inspect bridge ([G]), clamp/repair ([W], prompts REPAIR), restore LnkCtl2 ([L])."),
        ("[D] DryFlash", "Run A100 flash dry-run (preflight, ROM/BDF, nvflashk --list, ECID/gates; no ROM write)."),
        ("[F] Flash", "Cross-flash A100-PCIE-40GB VBIOS (refused while verify owed or hold active)."),
        ("[I/K/E]", "InfoROM dry-run ([I]), execute ([K], --match-img-ids), cycle ECC mode ([E]: OFF / ON / DISABLE)."),
    ],
    6: [
        ("[U] Qualify", "Run full `cimp diag qualify` gate (uses cold-verified SM record, no stale snap)."),
        ("[S] SMCheck", "Run per-SM silicon health check (`cimp diag sm-check`)."),
        ("[V] VRAMStress", "Run full-VRAM multi-pattern + CE stress (`cimp diag vram-stress`)."),
        ("[B] Blackbox", "Decode live InfoROM Blackbox objects (`cimp diag blackbox`)."),
        ("[I] Refresh", "Refresh PCI card detection, driver state, and workspace status."),
    ],
}


def _norm_bdf_loose(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not _BDF_RE.match(s):
        raise ValueError(f"Invalid PCI BDF {raw!r}")
    return s


def build_detected_card(bdf: str, dev_id: int) -> dict[str, Any]:
    """Construct a normalized GA100 detection entry from PCI BDF and 16-bit device ID."""
    norm_bdf = _norm_bdf_loose(bdf)
    sku = C.SKU_INFO.get(dev_id, {"name": f"GA100 (0x{dev_id:04X})", "rir_supported": False})
    family = "10g" if dev_id in TEN_GB_FAMILY_IDS else "8g"
    converted = dev_id in (0x20F1, 0x20B5, 0x20F5)
    pico_required = dev_id == 0x20C2
    rir_supported = bool(sku.get("rir_supported", False))
    if dev_id == 0x2082:
        unlock_summary = "Software RIR (NO Pico needed)"
    elif dev_id == 0x20C2:
        unlock_summary = "Pico VFI glitch REQUIRED"
    elif dev_id == 0x20F1:
        unlock_summary = "Converted A100-40GB (10GB family)"
    elif dev_id == 0x20B5:
        unlock_summary = "Converted A100-80GB (8GB family)"
    elif dev_id == 0x20F5:
        unlock_summary = "A800 80GB / A100 VF (8GB family)"
    else:
        unlock_summary = f"GA100 (0x{dev_id:04X})"
    return {
        "bdf": norm_bdf,
        "device_id": int(dev_id),
        "device_hex": f"0x{dev_id:04X}",
        "sku_name": str(sku.get("name", f"GA100 (0x{dev_id:04X})")),
        "family": family,
        "converted": converted,
        "pico_required": pico_required,
        "rir_supported": rir_supported,
        "unlock_summary": unlock_summary,
    }


def detect_local_ga100_cards_detailed(
    sysfs_root: Path | str = Path("/sys/bus/pci/devices"),
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Read-only sysfs scan returning (ga100_cards, unreadable_count, other_nvidia_hex_ids).

    Reads only plain-text `vendor` and `device` files. Supports 4- and 5-digit PCI
    domains (e.g. Intel VMD). Tracks unreadable entries so callers fail safe instead
    of assuming 10 GB-only when a card could not be read.
    """
    root = Path(sysfs_root)
    if not root.is_dir():
        return [], 0, []
    found: list[dict[str, Any]] = []
    unreadable = 0
    other_nv: list[str] = []
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return [], 1, []
    for entry in entries:
        name = entry.name
        if not _BDF_RE.match(name):
            continue
        try:
            v_txt = (entry / "vendor").read_text(encoding="ascii", errors="ignore").strip()
            d_txt = (entry / "device").read_text(encoding="ascii", errors="ignore").strip()
            vendor = int(v_txt, 16)
            dev_id = int(d_txt, 16)
        except (OSError, ValueError):
            unreadable += 1
            continue
        if vendor != C.NVIDIA_VENDOR_ID:
            continue
        if dev_id not in GA100_PCI_IDS:
            hx = f"0x{dev_id:04X}"
            if hx not in other_nv:
                other_nv.append(hx)
            continue
        found.append(build_detected_card(name, dev_id))
    return found, unreadable, other_nv


def detect_local_ga100_cards(sysfs_root: Path | str = Path("/sys/bus/pci/devices")) -> list[dict[str, Any]]:
    """Read-only sysfs scan for local GA100 PCI devices (0x2082/0x20C2/0x20F1/0x20B5/0x20F5)."""
    cards, _unr, _other = detect_local_ga100_cards_detailed(sysfs_root)
    return cards


def parse_probe_gpu_tokens(tokens: list[str]) -> list[dict[str, Any]]:
    """Parse `gpu:<bdf>:<dev_hex>` tokens emitted by `cimp.py:run_checks` over SSH."""
    seen: set[str] = set()
    cards: list[dict[str, Any]] = []
    for tok in tokens:
        if not isinstance(tok, str) or not tok.startswith("gpu:"):
            continue
        parts = tok.split(":")
        if len(parts) != 5:
            continue
        raw_bdf = f"{parts[1]}:{parts[2]}:{parts[3]}"
        raw_dev = parts[4]
        if not _BDF_RE.match(raw_bdf):
            continue
        try:
            dev_id = int(raw_dev, 16)
        except ValueError:
            continue
        if dev_id not in GA100_PCI_IDS:
            continue
        norm = raw_bdf.lower()
        if norm in seen:
            continue
        seen.add(norm)
        cards.append(build_detected_card(norm, dev_id))
    cards.sort(key=lambda c: c["bdf"])
    return cards


def classify_detected_cards(
    cards: list[dict[str, Any]],
    *,
    unreadable_count: int = 0,
    other_nvidia_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Classify detected GA100 cards into `10g`, `8g`, `mixed`, or `none`."""
    c_10g = [c for c in cards if c.get("family") == "10g"]
    c_8g = [c for c in cards if c.get("family") == "8g"]
    has_10g = bool(c_10g)
    has_8g = bool(c_8g)
    pico_required = any(bool(c.get("pico_required")) for c in cards)
    unr_note = f" [WARN: {unreadable_count} unreadable PCI sysfs entry]" if unreadable_count > 0 else ""
    if has_10g and has_8g:
        mode = "mixed"
        summary = (
            f"Mixed bench: {len(c_10g)}x 10GB (Software RIR, NO Pico) + "
            f"{len(c_8g)}x 8GB (Pico VFI glitch required){unr_note}"
        )
    elif has_10g:
        mode = "10g"
        names = ", ".join(f"{c['bdf']} ({c['device_hex']})" for c in c_10g[:3])
        if len(c_10g) > 3:
            names += f" +{len(c_10g) - 3} more"
        summary = f"10 GB family detected: {names} - NO Pico required (Software RIR / A100-40GB){unr_note}"
    elif has_8g:
        mode = "8g"
        names = ", ".join(f"{c['bdf']} ({c['device_hex']})" for c in c_8g[:3])
        if len(c_8g) > 3:
            names += f" +{len(c_8g) - 3} more"
        note = "Pico VFI glitch required" if pico_required else "Converted A100/A800 80GB"
        summary = f"8 GB family detected: {names} - {note}{unr_note}"
    else:
        mode = "none"
        other_s = f" (ignored non-GA100 NVIDIA: {', '.join(other_nvidia_ids)})" if other_nvidia_ids else ""
        summary = f"No GA100 (CMP 170HX / A100) PCI devices detected{other_s}{unr_note}"
    return {
        "mode": mode,
        "cards": list(cards),
        "cards_10g": c_10g,
        "cards_8g": c_8g,
        "has_10g": has_10g,
        "has_8g": has_8g,
        "pico_required": pico_required,
        "unreadable_count": int(unreadable_count),
        "other_nvidia_ids": list(other_nvidia_ids or ()),
        "summary": summary,
    }


def resolve_start_mode(
    requested_mode: str,
    *,
    has_remote_bench: bool,
    explicit_8g_flags: bool,
    sysfs_root: Path | str = Path("/sys/bus/pci/devices"),
) -> tuple[str, dict[str, Any]]:
    """Decide whether `./cimp start` launches the 8 GB Pico TUI or 10 GB Software AIO TUI.

    Fails safe: if any PCI sysfs entry is unreadable under `--mode auto`, stays in 8 GB
    mode with a warning banner instead of silently assuming 10 GB-only.
    """
    req = (requested_mode or "auto").strip().lower()
    empty = classify_detected_cards([])
    if req == "10g":
        if has_remote_bench:
            return "10g", empty
        cards, unr, other = detect_local_ga100_cards_detailed(sysfs_root)
        return "10g", classify_detected_cards(cards, unreadable_count=unr, other_nvidia_ids=other)
    if req == "8g":
        return "8g", empty
    if explicit_8g_flags or has_remote_bench:
        return "8g", empty
    cards, unr, other = detect_local_ga100_cards_detailed(sysfs_root)
    cls = classify_detected_cards(cards, unreadable_count=unr, other_nvidia_ids=other)
    if cls["mode"] == "10g" and unr == 0:
        return "10g", cls
    return "8g", cls


def read_local_driver_status(modules_path: Path | str = Path("/proc/modules")) -> tuple[bool, str]:
    """Fail-closed read-only check for loaded `nvidia` / `nouveau` / `nova_core` kernel modules."""
    p = Path(modules_path)
    try:
        txt = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False, "unknown (/proc/modules unreadable)"
    if not txt.strip():
        return False, "unknown (/proc/modules empty)"
    loaded = []
    for ln in txt.splitlines():
        name = (ln.split(None, 1) or [""])[0]
        if name in ("nvidia", "nouveau", "nova_core") and name not in loaded:
            loaded.append(name)
    if loaded:
        return False, f"driver loaded ({', '.join(loaded)})"
    return True, "driverless (OK for BAR0/OTP/flash)"


def collect_host_10g_snapshot(
    state_dir: str | Path | None = None,
    *,
    sysfs_root: Path | str = Path("/sys/bus/pci/devices"),
    modules_path: Path | str = Path("/proc/modules"),
) -> dict[str, Any]:
    """Collect a read-only JSON status snapshot of local PCI cards, driver, and 10 GB workspace."""
    pci_cards, unr, other_nv = detect_local_ga100_cards_detailed(sysfs_root)
    drv_ok, drv_detail = read_local_driver_status(modules_path)
    ws = FleetWorkspace.open(state_dir or None, read_only=True)
    host_taint = active_volatile_probe_taint()
    cards_out: list[dict[str, Any]] = []
    for rec in ws.list_cards():
        ecid = str(rec.get("ecid") or "")
        if not ecid:
            continue
        hold = ws.get_partial_hold(ecid)
        pending = get_pending_cold_verify(ecid)
        p1_rcpt = get_pass1_cold_verify_receipt(ecid)
        bip = get_burn_in_progress(ecid)
        excl_corrupt = ""
        try:
            eff_g, eff_t, _meta = effective_manual_exclusions(ws, ecid, card_rec=rec)
        except Exception as exc:
            eff_g, eff_t = set(), set()
            excl_corrupt = str(exc)
        latest_intake_info: dict[str, Any] = {}
        verified_ecc_locked_11 = False
        verified_ecc_locked_reason = ""
        ip = rec.get("latest_intake")
        if ip and Path(ip).is_file():
            try:
                snap = json.loads(Path(ip).read_text(encoding="utf-8"))
                verified_ecc_locked_11, verified_ecc_locked_reason = _verified_10g_ecc_locked_11(snap, ecid)
                latest_intake_info = {
                    "path": str(ip),
                    "utc": snap.get("utc", ""),
                    "boot_id": str((snap.get("host") or {}).get("boot_id") or ""),
                    "mode": snap.get("mode", ""),
                    "dsov": snap.get("dsov"),
                    "devida": snap.get("devida", ""),
                    "sku_id": snap.get("sku_id", 0),
                    "sku_name": snap.get("sku_name", ""),
                    "subsys_device": (snap.get("pci") or {}).get("subsys_device"),
                    "gfw_boot": snap.get("gfw_boot", ""),
                    "free_ff_rows": snap.get("free_ff_rows"),
                    "ecc_locked_11": bool((snap.get("ecc_lock") or {}).get("ecc_locked_11")),
                    "verified_ecc_locked_11": verified_ecc_locked_11,
                    "sms_now": (snap.get("sm") or {}).get("sms_now"),
                    "sms_ceiling": (snap.get("sm") or {}).get("sms_ceiling"),
                    "hbm": snap.get("hbm") or {},
                    "rir": {
                        "readable": bool((snap.get("rir") or {}).get("readable")),
                        "free_slots": (snap.get("rir") or {}).get("free_slots", 0),
                        "spent": bool((snap.get("rir") or {}).get("spent")),
                    },
                }
            except (OSError, ValueError):
                latest_intake_info = {}
                verified_ecc_locked_11 = False
                verified_ecc_locked_reason = ""
        latest_plan_info: dict[str, Any] = {}
        pp = rec.get("latest_plan")
        if pp and Path(pp).is_file():
            try:
                raw_pl = Path(pp).read_bytes()
                pl = json.loads(raw_pl.decode("utf-8"))
                latest_plan_info = {
                    "path": str(pp),
                    "sha256": sha256_bytes(raw_pl),
                    "kind": pl.get("pass_kind") or pl.get("plan_kind", ""),
                    "ff_count": len((pl.get("ff") or {}).get("records") or []),
                    "col_pending": int((pl.get("column") or {}).get("pending_count", 0)),
                    "target_devida": ((pl.get("ff") or {}).get("summary") or {}).get("devida_after", ""),
                    "target_fbp": ((pl.get("ff") or {}).get("summary") or {}).get("fbp_after", ""),
                }
            except (OSError, ValueError):
                latest_plan_info = {}
        cards_out.append({
            "ecid": ecid,
            "last_bdf": str(rec.get("last_bdf") or ""),
            "sku_id": int(rec.get("sku_id") or 0),
            "sku_name": str(rec.get("sku_name") or ""),
            "dsov": rec.get("dsov"),
            "stage": str(rec.get("stage") or ""),
            "sms_now": rec.get("sms_now"),
            "sms_ceiling": rec.get("sms_ceiling"),
            "ecc_locked_11": bool(rec.get("ecc_locked_11")),
            "verified_ecc_locked_11": verified_ecc_locked_11,
            "verified_ecc_locked_reason": verified_ecc_locked_reason,
            "candidate_48g": bool(rec.get("candidate_48g")),
            "candidate_48g_reason": rec.get("candidate_48g_reason"),
            "qualified_pass": bool(rec.get("qualified_pass")),
            "vbios_flashed": rec.get("vbios_flashed") if isinstance(rec.get("vbios_flashed"), dict) else None,
            "last_inforom": rec.get("last_inforom") if isinstance(rec.get("last_inforom"), dict) else None,
            "latest_intake": latest_intake_info,
            "latest_plan": latest_plan_info,
            "manual_exclude_gpcs": sorted(eff_g),
            "manual_exclude_tpcs": [[g, t] for g, t in sorted(eff_t)],
            "partial_hold": hold,
            "pending_cold_verify": pending,
            "pass1_receipt": bool(p1_rcpt),
            "burn_in_progress": bip,
            "volatile_probe_taint": bool(host_taint),
            "exclusions_corrupt": excl_corrupt,
        })
    global_blockers: list[dict[str, str]] = []
    g_root = _global_state_root()
    for sub_name, gkind in (("holds", "partial_burn_hold"), ("in_progress", "burn_in_progress")):
        gdir = g_root / sub_name
        try:
            if not gdir.exists():
                continue
            if not gdir.is_dir():
                global_blockers.append({"id": str(gdir), "kind": f"unreadable_{gkind}"})
                continue
            for p_entry in sorted(gdir.iterdir()):
                if p_entry.name.endswith(".json"):
                    global_blockers.append({"id": p_entry.stem, "kind": gkind})
        except FileNotFoundError:
            continue
        except OSError:
            global_blockers.append({"id": str(gdir), "kind": f"unreadable_{gkind}"})
    return {
        "state_dir": str(ws.root),
        "driver_ok": drv_ok,
        "driver_detail": drv_detail,
        "pci_cards": pci_cards,
        "unreadable_count": unr,
        "other_nvidia_ids": other_nv,
        "classification": classify_detected_cards(pci_cards, unreadable_count=unr, other_nvidia_ids=other_nv),
        "workspace_cards": cards_out,
        "global_blockers": global_blockers,
        "volatile_probe_taint": bool(host_taint),
        "discovered_a100_40g_rom": find_a100_40g_rom(ws),
    }


def _verified_10g_ecc_locked_11(snap_obj: Any, expected_ecid: str) -> tuple[bool, str]:
    """Fail-closed verification from saved driverless 512-row OTP intake that this exact ECID is (1,1) ECC-locked."""
    if not isinstance(snap_obj, dict) or not expected_ecid:
        return False, ""
    if str(snap_obj.get("mode") or "") != "driverless":
        return False, ""
    if str(snap_obj.get("ecid") or "").strip() != expected_ecid:
        return False, ""
    ecid_w_raw = snap_obj.get("ecid_words")
    if not isinstance(ecid_w_raw, dict):
        return False, ""
    try:
        ecid_w = {
            k: (int(v, 0) if isinstance(v, str) else int(v))
            for k, v in ecid_w_raw.items()
        }
        dec_human, _ = decode_ecid(ecid_w)
    except Exception:
        return False, ""
    if dec_human != expected_ecid:
        return False, ""
    rows = snap_obj.get("rows_512")
    if not isinstance(rows, list) or len(rows) != 512:
        return False, ""
    try:
        r6 = int(rows[6], 0) if isinstance(rows[6], str) else int(rows[6])
        r7 = int(rows[7], 0) if isinstance(rows[7], str) else int(rows[7])
    except (ValueError, TypeError):
        return False, ""
    if r6 == 0xFFFFFFFF or r7 == 0xFFFFFFFF:
        return False, ""
    ecc_lock_meta = snap_obj.get("ecc_lock")
    if isinstance(ecc_lock_meta, dict) and ecc_lock_meta.get("ecc_locked_11") is False:
        return False, ""
    b6 = (r6 >> 29) & 1
    b7 = (r7 >> 29) & 1
    if b6 == 1 or b7 == 1:
        return True, f"verified OTP rows 6/7 b29=({b6},{b7}) (1,1) ECC-locked die"
    return False, ""


def _is_intake_stale_after_vbios_flash(ws: dict[str, Any]) -> bool:
    """Return True if VBIOS was flashed and latest intake does not yet reflect a cold-booted A100 VBIOS."""
    vf = ws.get("vbios_flashed")
    if not isinstance(vf, dict):
        return False
    li = ws.get("latest_intake")
    if not isinstance(li, dict) or not li:
        return True
    vf_boot = str(vf.get("boot_id") or "").strip()
    li_boot = str(li.get("boot_id") or "").strip()
    if vf_boot and li_boot and vf_boot == li_boot:
        return True
    sub_raw = li.get("subsys_device")
    try:
        sub_val = int(sub_raw, 0) if isinstance(sub_raw, str) else int(sub_raw or 0)
    except (ValueError, TypeError):
        sub_val = 0
    gfw_raw = li.get("gfw_boot")
    try:
        gfw_val = int(gfw_raw, 0) if isinstance(gfw_raw, str) else int(gfw_raw or 0)
    except (ValueError, TypeError):
        gfw_val = 0
    if sub_val not in C10.A100_40G_SUBSYS_ALLOWLIST or gfw_val != 0x000003FF:
        return True
    return False


def _validate_rom_path(raw: str) -> tuple[bool, str]:
    p = (raw or "").strip()
    if not p:
        return False, "ROM path is empty."
    if p.startswith("-"):
        return False, "ROM path cannot start with '-'."
    if any(ord(c) < 32 or ord(c) == 127 for c in p):
        return False, "ROM path contains invalid control characters."
    return True, p


def _validate_ecid(raw: str) -> str:
    s = (raw or "").strip()
    if not s or not _ECID_RE.match(s) or s.startswith("-"):
        raise ValueError(f"Invalid ECID {raw!r}")
    return s


def _build_stage_tarball(*, extra_rom_path: Path | None = None) -> bytes:
    """Package only known source files for `tools/ten_gb`, `tools/diag`, and 10 GB/diag CLIs."""
    tools_root = Path(TOOLS_DIR)
    buf = io.BytesIO()

    def _filt(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        parts = Path(ti.name).parts
        if "__pycache__" in parts or ".git" in parts or ".pytest_cache" in parts:
            return None
        if ti.isdir():
            return ti
        p_name = Path(ti.name).name
        if p_name.endswith((".pyc", ".pyo", ".o", ".ko", ".tmp", ".bak")):
            return None
        if p_name in _ALLOWED_STAGE_NAMES or Path(p_name).suffix in _ALLOWED_STAGE_EXTS:
            return ti
        return None

    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in (
            "ten_gb",
            "diag",
            "cimp/cimp_10g.py",
            "cimp/cimp_diag.py",
            "cimp/cimp_10g_ui.py",
        ):
            p = tools_root / rel
            if p.exists():
                tf.add(str(p), arcname="tools/" + rel, filter=_filt)
        if extra_rom_path is not None and extra_rom_path.is_file():
            real_rom = extra_rom_path.resolve(strict=True)
            tf.add(str(real_rom), arcname="staged_vbios.rom")
    return buf.getvalue()


@contextmanager
def _defer_parent_signals():
    """Ignore SIGINT/SIGTERM/SIGHUP in parent Python process while child runs (POSIX execve resets child to SIG_DFL).

    Ensures Ctrl-C NEVER causes Python to raise KeyboardInterrupt in the parent TUI and
    SIGKILL a child burner mid-CMD_WRITE (preserving bar0.py's irreversible-row deferral).
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    prev: dict[int, Any] = {}

    terminated = [False]

    def _noop(signum: int, _frame: Any) -> None:
        if signum in (signal.SIGTERM, signal.SIGHUP):
            terminated[0] = True
        return None

    for s in sigs:
        try:
            prev[s] = signal.getsignal(s)
            signal.signal(s, _noop)
        except (ValueError, OSError):
            pass
    try:
        yield terminated
    finally:
        for s, h in prev.items():
            try:
                signal.signal(s, h)
            except (ValueError, OSError):
                pass


def _run_popen_uninterruptible(
    argv: list[str], *, env: dict[str, str] | None = None, term_out: list[bool] | None = None
) -> int:
    """Spawn interactive child with Popen and wait cleanly without ever SIGKILLing on Ctrl-C."""
    with _defer_parent_signals() as term_flag:
        try:
            proc = subprocess.Popen(argv, env=env)
            while True:
                try:
                    return int(proc.wait())
                except KeyboardInterrupt:
                    continue
        finally:
            if term_out is not None and term_flag[0]:
                term_out.append(True)


class TenGBUIState:
    """State and fail-closed action dispatcher for the 6-stage 10 GB Software AIO TUI."""

    def __init__(
        self,
        *,
        cimp_mod=None,
        profile: str = "",
        eff: dict[str, Any] | None = None,
        cards_cfg: dict[str, Any] | None = None,
        session_sshpass: str = "",
        state_dir: str = "",
        target_mode: str = "auto",
        sysfs_root: Path | str = Path("/sys/bus/pci/devices"),
        modules_path: Path | str = Path("/proc/modules"),
        runner: Callable[..., Any] | None = None,
    ) -> None:
        self.cimp = cimp_mod
        self.profile = profile or "default"
        self.eff: dict[str, Any] = dict(eff or {})
        self.cards_cfg: dict[str, Any] = dict(cards_cfg or {})
        self.session_sshpass = session_sshpass
        self.state_dir = state_dir or ""
        self._explicit_state_dir: bool = bool(state_dir and str(state_dir).strip())
        self.sysfs_root = Path(sysfs_root)
        self.modules_path = Path(modules_path)
        self._runner = runner

        has_remote = bool(str(self.eff.get("bench_host") or "").strip())
        if target_mode == "local":
            self.target = "local"
        elif target_mode == "bench":
            self.target = "bench" if has_remote else "local"
        else:
            self.target = "bench" if has_remote else "local"

        self.stage: int = 1
        self.selected_idx: int = 0
        self.selected_key: tuple[str, str] | None = None
        self.rows: list[dict[str, Any]] = []
        self.global_blockers: list[dict[str, str]] = []
        self.host_taint: bool = False
        self.session_intaked_bdfs: set[str] = set()
        self._cold_cycle_needs_reintake: bool = False
        self._terminated_signal: bool = False
        self._was_tty: bool = False
        self._sig_installed: bool = False
        self.driver_ok: bool = False
        self.driver_detail: str = "unchecked"
        self.classification: dict[str, Any] = classify_detected_cards([])
        self.last_refresh_ok: bool = False
        self.last_refresh_error: str = ""
        self.output_lines: list[str] = []
        self.output_title: str = "STATUS & OUTPUT"
        self.status_msg: str = "Ready (Software RIR 10 GB AIO - no Raspberry Pi Pico required)."
        self.status_color: str = "cyan"

        # Planner options (Stage 3)
        self.opt_48g: bool = False
        self.opt_nvlink: bool = False
        self.opt_mig: bool = False
        self.opt_media: bool = False
        self.opt_disable_only: bool = False

        # Strictly bound active plan (cleared on toggle, failed build, or card switch)
        self.active_plan: dict[str, Any] | None = None
        self.last_plan_path: str = ""
        self.last_plan_ecid: str = ""
        self.last_plan_pass: int | None = None

        # Flash options (Stage 5)
        self.rom_path: str = str(self.eff.get("a100_40g_rom") or "").strip()
        self._rom_auto_discovered: bool = False
        self.inforom_enable_ecc: bool = False
        self.inforom_disable_ecc: bool = False
        self.multi_card_index: int | None = None
        self._used_direct_tty: bool = False

    def host_label(self) -> str:
        if self.target == "bench":
            bh = str(self.eff.get("bench_host") or "bench").strip()
            return f"SSH:{bh}"
        return "LOCAL"

    def log(self, msg: str, color: str = "cyan") -> None:
        self.status_msg = msg
        self.status_color = color

    def set_output(self, title: str, text: str) -> None:
        self.output_title = title
        lines = text.splitlines() if text else ["(no output)"]
        self.output_lines = lines[-80:]

    def current_plan_options(self) -> dict[str, bool]:
        return {
            "opt_48g": bool(self.opt_48g),
            "opt_nvlink": bool(self.opt_nvlink),
            "opt_mig": bool(self.opt_mig),
            "opt_media": bool(self.opt_media),
            "opt_disable_only": bool(self.opt_disable_only),
        }

    def invalidate_plan(self, reason: str = "") -> None:
        self.active_plan = None
        self.last_plan_path = ""
        self.last_plan_ecid = ""
        self.last_plan_pass = None
        if reason:
            self.log(reason, "yellow")

    def cycle_inforom_ecc_mode(self) -> str:
        """Cycle Stage 5 InfoROM ECC mode: OFF (--no-ecc) -> ON (--enable-ecc) -> DISABLE (--disable-ecc)."""
        if not self.inforom_enable_ecc and not self.inforom_disable_ecc:
            self.inforom_enable_ecc = True
            self.inforom_disable_ecc = False
            self.log("InfoROM EEN=ON (Pass 2, --enable-ecc).", "cyan")
            return "enable"
        if self.inforom_enable_ecc:
            self.inforom_enable_ecc = False
            self.inforom_disable_ecc = True
            self.log("InfoROM DISABLE (--disable-ecc): WARNING - ECC is ON now, this will turn it OFF!", "yellow")
            return "disable"
        self.inforom_enable_ecc = False
        self.inforom_disable_ecc = False
        self.log("InfoROM EEN=OFF (Pass 1 IMG sync, --no-ecc; refuses if ECC is currently ON).", "cyan")
        return "keep_off"

    def toggle_plan_option(self, attr: str, label: str) -> None:
        cur = bool(getattr(self, attr))
        setattr(self, attr, not cur)
        had_plan = self.active_plan is not None
        self.invalidate_plan()
        note = " (active plan cleared; rebuild plan)" if had_plan else ""
        self.log(f"{label} toggled {'ON' if not cur else 'OFF'}{note}.", "cyan")

    def select_index(self, new_idx: int) -> None:
        if not self.rows:
            self.selected_idx = 0
            self.selected_key = None
            return
        clamped = max(0, min(new_idx, len(self.rows) - 1))
        if clamped != self.selected_idx:
            self.selected_idx = clamped
            self._sync_selected_key()
            self.invalidate_plan()

    def _row_identity_key(self, row: dict[str, Any] | None) -> tuple[str, str] | None:
        if not row:
            return None
        ec = str(row.get("ecid") or "").strip()
        if ec and not row.get("ambiguous"):
            return ("ecid", ec)
        bdf = _canon_bdf(str(row.get("bdf") or ""))
        if bdf and bdf != "-":
            return ("bdf", bdf)
        return None

    def _is_cached_row(self, row: dict[str, Any] | None) -> bool:
        if not row or not row.get("ecid") or row.get("offline"):
            return False
        return _canon_bdf(str(row.get("bdf") or "")) not in self.session_intaked_bdfs

    def _sync_selected_key(self) -> None:
        self.selected_key = self._row_identity_key(self.selected_row())

    def bench_hold_blockers(self) -> list[tuple[str, str]]:
        """Return [(ecid_or_bdf, kind)] for ANY card on the bench with partial_hold or burn_in_progress."""
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for r in self.rows:
            ws = r.get("ws") or {}
            ident = str(r.get("ecid") or r.get("bdf") or "unknown")
            if ident in seen:
                continue
            if ws.get("partial_hold"):
                out.append((ident, "partial_burn_hold"))
                seen.add(ident)
            elif ws.get("burn_in_progress"):
                out.append((ident, "burn_in_progress"))
                seen.add(ident)
        for gb in self.global_blockers:
            gid = str(gb.get("id") or "global")
            if gid not in seen:
                out.append((gid, str(gb.get("kind") or "partial_burn_hold")))
                seen.add(gid)
        return out

    def _acquire_remote_lock(self) -> tuple[int | None, str]:
        if self.target != "bench":
            return None, ""
        if self.cimp is None or not hasattr(self.cimp, "acquire_controller_lock") or not self.profile:
            return None, ""
        try:
            fd = self.cimp.acquire_controller_lock(self.profile)
            return fd, ""
        except (SystemExit, BlockingIOError, OSError, RuntimeError) as exc:
            return None, f"REFUSED: controller bench lock busy or invalid ({exc})"

    @staticmethod
    def _release_lock(fd: int | None) -> None:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def _ssh_cmd_and_env(self, *, interactive: bool = False) -> tuple[list[str], dict[str, str] | None]:
        if self.cimp is None:
            raise RuntimeError("No CiMP config module available for remote SSH execution.")
        if hasattr(self.cimp, "bench_env"):
            if self.session_sshpass and hasattr(self.cimp, "set_session_ssh_password"):
                self.cimp.set_session_ssh_password(self.profile, self.session_sshpass)
            # Exact cimp.bench_env signature: bench_env(profile, eff, cards) -> (gen, env, batch)
            gen, env, batch = self.cimp.bench_env(self.profile, self.eff, self.cards_cfg)
            ssh_cfg = gen["ssh_config"]
            if interactive:
                cmd = ["ssh", "-t", "-F", ssh_cfg, "-o", "StrictHostKeyChecking=yes", "cimp-bench"]
                if self.eff.get("ssh_auth") == "password" and env.get("SSHPASS"):
                    cmd = ["sshpass", "-e"] + cmd
            else:
                cmd = ["ssh", "-F", ssh_cfg] + list(batch) + ["-o", "StrictHostKeyChecking=yes", "cimp-bench"]
                if self.eff.get("ssh_auth") == "password" and env.get("SSHPASS"):
                    cmd = ["sshpass", "-e", "ssh", "-F", ssh_cfg, "-o", "StrictHostKeyChecking=yes", "cimp-bench"]
            return cmd, dict(env)
        if hasattr(self.cimp, "ssh_base"):
            base = list(self.cimp.ssh_base(self.eff))
            if interactive and "-t" not in base:
                base.insert(1, "-t")
            return base, None
        raise RuntimeError("Cannot construct SSH command for bench.")

    def _build_local_argv(self, tool: str, args: list[str]) -> list[str]:
        if tool not in _ALLOWED_TOOLS:
            raise ValueError(f"Disallowed tool {tool!r}")
        if "--non-interactive-confirm" in args:
            raise ValueError("REFUSED: TUI never permits --non-interactive-confirm.")
        if tool == "cimp_10g":
            base = [sys.executable, "-I", str(Path(HERE) / "cimp_10g.py")]
            if self.state_dir:
                base += ["--state-dir", self.state_dir]
            return base + list(args)
        if tool == "cimp_diag":
            return [sys.executable, "-I", str(Path(HERE) / "cimp_diag.py")] + list(args)
        return [sys.executable, "-I", str(Path(HERE) / "cimp.py"), "--profile", self.profile, *args]

    def _remote_python_bin(self) -> str:
        raw = str(self.eff.get("bench_py") or "python3").strip() or "python3"
        return shlex.quote(raw)

    def _build_remote_python_cmd(
        self,
        stage_var: str,
        tool: str,
        args: list[str],
        *,
        allow_sudo_prompt: bool = False,
        rom_stage_placeholder: str = "",
        plan_sha_check: tuple[str, str] | None = None,
    ) -> str:
        if tool not in ("cimp_10g", "cimp_diag"):
            raise ValueError(f"Disallowed remote tool {tool!r}")
        if "--non-interactive-confirm" in args:
            raise ValueError("REFUSED: TUI never permits --non-interactive-confirm.")
        argv = list(args)
        if tool == "cimp_10g" and self._explicit_state_dir and self.state_dir:
            argv = ["--state-dir", self.state_dir] + argv
        py_bin = self._remote_python_bin()

        def _make_py_cmd(sv: str) -> str:
            sc = f'"{sv}/tools/cimp/{tool}.py"' if sv.startswith("$") else shlex.quote(f"{sv}/tools/cimp/{tool}.py")
            qp: list[str] = []
            for a in argv:
                if rom_stage_placeholder and a == rom_stage_placeholder:
                    qp.append(f'"{sv}/staged_vbios.rom"' if sv.startswith("$") else shlex.quote(f"{sv}/staged_vbios.rom"))
                else:
                    qp.append(shlex.quote(a))
            q_str = " ".join(qp)
            return f"{py_bin} -I {sc}" + (f" {q_str}" if q_str else "")

        py_cmd = _make_py_cmd(stage_var)
        sudo_cmd = "sudo " if allow_sudo_prompt else "sudo -n "
        if plan_sha_check and plan_sha_check[0] and plan_sha_check[1]:
            p_path, p_sha = plan_sha_check
            sha_chk = (
                f"{py_bin} -I -c "
                + shlex.quote(
                    "import hashlib,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                    "exp=sys.argv[2]; got=hashlib.sha256(p.read_bytes()).hexdigest(); "
                    "sys.exit(0 if got==exp else 41)"
                )
                + f" {shlex.quote(p_path)} {shlex.quote(p_sha)}"
            )
            err_echo = "echo 'REFUSED: remote plan file changed on disk since Stage 3 generation' >&2; exit 41"
            root_cmd = f"{sha_chk} || {{ {err_echo}; }}; {py_cmd}"
            if stage_var.startswith("$"):
                # Pass outer shell variable as positional $1 so sh -c never double-expands or loses $d.
                sub_cmd = f"{sha_chk} || {{ {err_echo}; }}; {_make_py_cmd('$1')}"
                sudo_part = f'{sudo_cmd}sh -c {shlex.quote(sub_cmd)} _ "{stage_var}"'
            else:
                sudo_part = f"{sudo_cmd}sh -c {shlex.quote(root_cmd)}"
            return f'if [ "$(id -u)" -eq 0 ]; then {root_cmd}; else {sudo_part}; fi'
        return f'if [ "$(id -u)" -eq 0 ]; then {py_cmd}; else {sudo_cmd}{py_cmd}; fi'

    def _maybe_stage_local_rom(self, args: list[str]) -> tuple[list[str], Path | None, str]:
        """If targeting a remote bench and `--rom <path>` exists locally on controller, stage it in tarball."""
        if self.target != "bench" or "--rom" not in args:
            return args, None, ""
        idx = args.index("--rom")
        if idx + 1 >= len(args):
            return args, None, ""
        cand = Path(args[idx + 1])
        if cand.is_file():
            real_cand = cand.resolve(strict=True)
            tok = "__CIMP_STAGED_ROM__"
            new_args = list(args)
            new_args[idx + 1] = tok
            return new_args, real_cand, tok
        return args, None, ""

    def run_captured(
        self, tool: str, args: list[str], *, timeout: int = 180, plan_sha_check: tuple[str, str] | None = None
    ) -> tuple[int, str, str]:
        """Run a non-destructive CLI command and capture stdout/stderr (stdin=DEVNULL, timeout-safe)."""
        run_fn = self._runner if self._runner is not None else subprocess.run
        if self.target == "local" or tool == "cimp_cycle":
            argv = self._build_local_argv(tool, args)
            try:
                proc = run_fn(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
                return int(proc.returncode), str(proc.stdout or ""), str(proc.stderr or "")
            except KeyboardInterrupt:
                return 130, "", "Cancelled by operator (Ctrl-C)."
            except subprocess.TimeoutExpired:
                return 124, "", f"Command timed out after {timeout}s."
            except (OSError, SystemExit) as exc:
                return 1, "", str(exc)

        lock_fd, lock_err = self._acquire_remote_lock()
        if lock_err:
            return 75, "", lock_err
        try:
            ssh_cmd, ssh_env = self._ssh_cmd_and_env(interactive=False)
            eff_args, rom_file, rom_tok = self._maybe_stage_local_rom(args)
            payload = _build_stage_tarball(extra_rom_path=rom_file)
            inner = self._build_remote_python_cmd(
                "$d", tool, eff_args, rom_stage_placeholder=rom_tok, plan_sha_check=plan_sha_check
            )
            remote_sh = (
                "set -e; d=$(mktemp -d /tmp/cimp-10g-stage.XXXXXX); chmod 700 \"$d\"; "
                "trap 'rm -rf \"$d\"' EXIT; tar -xzf - -C \"$d\"; " + inner
            )
            proc = run_fn(
                ssh_cmd + [remote_sh],
                input=payload,
                capture_output=True,
                env=ssh_env,
                timeout=timeout,
                check=False,
            )
            out_s = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, (bytes, bytearray)) else str(proc.stdout or "")
            err_s = proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, (bytes, bytearray)) else str(proc.stderr or "")
            return int(proc.returncode), out_s, err_s
        except KeyboardInterrupt:
            return 130, "", "Cancelled by operator (Ctrl-C)."
        except subprocess.TimeoutExpired:
            return 124, "", f"Remote command timed out after {timeout}s."
        except (Exception, SystemExit) as exc:
            return 1, "", str(exc)
        finally:
            self._release_lock(lock_fd)

    def run_interactive(
        self, scr, tool: str, args: list[str], *, banner: str = "", plan_sha_check: tuple[str, str] | None = None
    ) -> int:
        """Suspend curses and run an interactive TTY command without ever SIGKILLing on Ctrl-C."""
        if "--non-interactive-confirm" in args:
            raise ValueError("REFUSED: TUI never permits --non-interactive-confirm.")

        lock_fd, lock_err = (None, "") if tool == "cimp_cycle" else self._acquire_remote_lock()
        if lock_err:
            self.log(lock_err, "red")
            return 75

        try:
            # Headless unit-test path with injected runner and scr=None
            if scr is None:
                if self.target == "local" or tool == "cimp_cycle":
                    argv = self._build_local_argv(tool, args)
                    if self._runner is not None:
                        proc = self._runner(argv, check=False)
                        return int(proc.returncode)
                    return _run_popen_uninterruptible(argv)
                ssh_cmd, ssh_env = self._ssh_cmd_and_env(interactive=True)
                eff_args, _rom_file, rom_tok = self._maybe_stage_local_rom(args)
                inner = self._build_remote_python_cmd(
                    "/tmp/cimp-10g-stage.TEST", tool, eff_args, allow_sudo_prompt=True,
                    rom_stage_placeholder=rom_tok, plan_sha_check=plan_sha_check,
                )
                if self._runner is not None:
                    proc = self._runner(ssh_cmd + [inner], env=ssh_env, check=False)
                    return int(proc.returncode)
                return _run_popen_uninterruptible(ssh_cmd + [inner], env=ssh_env)

            self._used_direct_tty = True
            curses.def_prog_mode()
            curses.endwin()
            rc = 1
            staged_dir = ""
            run_fn = self._runner if self._runner is not None else subprocess.run
            try:
                sys.stdout.write("\033[2J\033[H")
                if banner:
                    sys.stdout.write(f"=== {banner} ===\n\n")
                sys.stdout.flush()
                term_seen: list[bool] = []
                if self.target == "local" or tool == "cimp_cycle":
                    argv = self._build_local_argv(tool, args)
                    if self._runner is not None:
                        with _defer_parent_signals() as tf:
                            proc = self._runner(argv, check=False)
                            rc = int(proc.returncode)
                            if tf[0]:
                                term_seen.append(True)
                    else:
                        rc = _run_popen_uninterruptible(argv, term_out=term_seen)
                else:
                    ssh_batch, ssh_env = self._ssh_cmd_and_env(interactive=False)
                    eff_args, rom_file, rom_tok = self._maybe_stage_local_rom(args)
                    payload = _build_stage_tarball(extra_rom_path=rom_file)
                    stage_sh = (
                        "set -e; d=$(mktemp -d /tmp/cimp-10g-stage.XXXXXX); chmod 700 \"$d\"; "
                        "tar -xzf - -C \"$d\"; printf '%s\\n' \"$d\""
                    )
                    p_st = run_fn(ssh_batch + [stage_sh], input=payload, capture_output=True, env=ssh_env, timeout=60, check=False)
                    out_st = (
                        p_st.stdout.decode("utf-8", errors="replace")
                        if isinstance(p_st.stdout, (bytes, bytearray))
                        else str(p_st.stdout or "")
                    ).strip().splitlines()
                    cand = out_st[-1].strip() if out_st else ""
                    if int(p_st.returncode) != 0 or not _STAGE_DIR_RE.match(cand):
                        sys.stdout.write(f"REFUSED: failed to stage tools on bench (rc={p_st.returncode}).\n")
                        rc = 1
                    else:
                        staged_dir = cand
                        ssh_tty, ssh_tty_env = self._ssh_cmd_and_env(interactive=True)
                        inner = self._build_remote_python_cmd(
                            staged_dir, tool, eff_args, allow_sudo_prompt=True,
                            rom_stage_placeholder=rom_tok, plan_sha_check=plan_sha_check,
                        )
                        wrapped = f"trap 'rm -rf {shlex.quote(staged_dir)}' EXIT; {inner}"
                        if self._runner is not None:
                            with _defer_parent_signals() as tf:
                                proc = self._runner(ssh_tty + [wrapped], env=ssh_tty_env, check=False)
                                rc = int(proc.returncode)
                                if tf[0]:
                                    term_seen.append(True)
                        else:
                            rc = _run_popen_uninterruptible(ssh_tty + [wrapped], env=ssh_tty_env, term_out=term_seen)
                if term_seen:
                    self._terminated_signal = True
                else:
                    try:
                        sys.stdout.write(f"\n[Command exited rc={rc}] Press Enter to return to CiMP 10GB AIO...")
                        sys.stdout.flush()
                        input()
                    except (EOFError, KeyboardInterrupt, OSError):
                        pass
            finally:
                if staged_dir and _STAGE_DIR_RE.match(staged_dir):
                    try:
                        ssh_batch, ssh_env = self._ssh_cmd_and_env(interactive=False)
                        run_fn(
                            ssh_batch + [f"rm -rf {shlex.quote(staged_dir)}"],
                            capture_output=True,
                            env=ssh_env,
                            timeout=20,
                            check=False,
                        )
                    except Exception:
                        pass
                try:
                    curses.reset_prog_mode()
                    scr.refresh()
                except (curses.error, OSError):
                    self._terminated_signal = True
            return rc
        finally:
            self._release_lock(lock_fd)

    def refresh_state(self) -> bool:
        """Refresh PCI cards, driver state, and workspace/host-global records."""
        prev_key = self.selected_key or self._row_identity_key(self.selected_row())

        if self.target == "local":
            snap = collect_host_10g_snapshot(
                self.state_dir or None,
                sysfs_root=self.sysfs_root,
                modules_path=self.modules_path,
            )
            self.last_refresh_ok = True
            self.last_refresh_error = ""
            self._apply_snapshot(snap, prev_key)
            return True

        lock_fd, lock_err = self._acquire_remote_lock()
        if lock_err:
            self.last_refresh_ok = False
            self.last_refresh_error = lock_err
            self.set_output("BENCH REFRESH ERROR", lock_err)
            self.log(lock_err, "red")
            return False
        try:
            ssh_cmd, ssh_env = self._ssh_cmd_and_env(interactive=False)
            payload = _build_stage_tarball()
            sd_arg = shlex.quote(self.state_dir) if (self._explicit_state_dir and self.state_dir) else "''"
            py_bin = self._remote_python_bin()
            py_one = (
                f'{py_bin} -I -c "import json,sys; sys.path.insert(0, sys.argv[1]); '
                'from cimp.cimp_10g_ui import collect_host_10g_snapshot; '
                'print(json.dumps(collect_host_10g_snapshot(sys.argv[2] or None)))" '
                f'"$d/tools" {sd_arg}'
            )
            # Fail closed on non-root sudo failure (never fall back to mismatched non-root workspace).
            remote_sh = (
                "set -e; d=$(mktemp -d /tmp/cimp-10g-stage.XXXXXX); chmod 700 \"$d\"; "
                "trap 'rm -rf \"$d\"' EXIT; tar -xzf - -C \"$d\"; "
                f'if [ "$(id -u)" -eq 0 ]; then {py_one}; else sudo -n {py_one}; fi'
            )
            run_fn = self._runner if self._runner is not None else subprocess.run
            proc = run_fn(ssh_cmd + [remote_sh], input=payload, capture_output=True, env=ssh_env, timeout=45, check=False)
            out_s = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, (bytes, bytearray)) else str(proc.stdout or "")
            err_s = proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, (bytes, bytearray)) else str(proc.stderr or "")
            if int(proc.returncode) != 0 or not out_s.strip():
                tail = (err_s.strip().splitlines() or [f"rc={proc.returncode}"])[-1][:120]
                raw_py = str(self.eff.get("bench_py") or "").strip()
                py_hint = ""
                if raw_py and (
                    int(proc.returncode) == 127
                    or (raw_py in err_s and ("No such file or directory" in err_s or "not found" in err_s.lower()))
                ):
                    py_hint = " (fix: `cimp config --set bench_py=/usr/bin/python3` or run `cimp pico setup-host`)"
                msg = f"Bench refresh failed on {self.host_label()}: {tail}{py_hint}"
                self.last_refresh_ok = False
                self.last_refresh_error = msg
                self.set_output("BENCH REFRESH ERROR", (err_s or out_s or msg).strip())
                self.log(msg, "red")
                return False
            snap = json.loads(out_s.strip().splitlines()[-1])
            self.last_refresh_ok = True
            self.last_refresh_error = ""
            self._apply_snapshot(snap, prev_key)
            return True
        except (Exception, SystemExit) as exc:
            msg = f"Bench refresh error on {self.host_label()}: {exc}"
            self.last_refresh_ok = False
            self.last_refresh_error = msg
            self.set_output("BENCH REFRESH ERROR", msg)
            self.log(msg, "red")
            return False
        finally:
            self._release_lock(lock_fd)

    def _apply_snapshot(self, snap: dict[str, Any], prev_key: tuple[str, str] | None) -> None:
        self.driver_ok = bool(snap.get("driver_ok"))
        self.driver_detail = str(snap.get("driver_detail") or "unknown")
        self.global_blockers = list(snap.get("global_blockers") or [])
        self.host_taint = bool(snap.get("volatile_probe_taint"))
        if not self.rom_path:
            disc_rom = str(snap.get("discovered_a100_40g_rom") or "").strip()
            if not disc_rom and self.target == "bench":
                disc_rom = find_a100_40g_rom(None)
            if disc_rom:
                ok_r, norm_r = _validate_rom_path(disc_rom)
                if ok_r:
                    self.rom_path = norm_r
                    self._rom_auto_discovered = True
        pci_cards = list(snap.get("pci_cards") or [])
        unr = int(snap.get("unreadable_count") or 0)
        other_nv = list(snap.get("other_nvidia_ids") or ())
        self.classification = classify_detected_cards(pci_cards, unreadable_count=unr, other_nvidia_ids=other_nv)
        ws_cards = list(snap.get("workspace_cards") or [])

        ws_by_bdf: dict[str, list[dict[str, Any]]] = {}
        for wc in ws_cards:
            b = _canon_bdf(str(wc.get("last_bdf") or ""))
            if b:
                ws_by_bdf.setdefault(b, []).append(wc)
        for b in ws_by_bdf:
            ws_by_bdf[b].sort(key=lambda c: str((c.get("latest_intake") or {}).get("utc") or ""), reverse=True)

        rows: list[dict[str, Any]] = []
        used_ecids: set[str] = set()
        for pc in pci_cards:
            bdf = _canon_bdf(pc["bdf"])
            matches = ws_by_bdf.get(bdf, [])
            row = dict(pc)
            row["ambiguous"] = False
            row["ambiguous_note"] = ""
            if len(matches) == 1:
                wc = matches[0]
                wc_fam = "10g" if int(wc.get("sku_id") or 0) in TEN_GB_FAMILY_IDS else ("8g" if int(wc.get("sku_id") or 0) in EIGHT_GB_FAMILY_IDS else "")
                if wc_fam and wc_fam != pc["family"]:
                    row["ws"] = None
                    row["ecid"] = ""
                    row["dsov"] = None
                    row["ambiguous"] = True
                    row["ambiguous_note"] = f"Saved record {wc['ecid']} ({wc_fam}) != live {pc['device_hex']}; run [I] Intake"
                    row["stage"] = "AMBIGUOUS:RUN_INTAKE"
                else:
                    used_ecids.add(wc["ecid"])
                    row["ws"] = wc
                    row["ecid"] = wc["ecid"]
                    row["dsov"] = wc.get("dsov")
                    row["stage"] = "HOLD_IN_PROGRESS" if wc.get("burn_in_progress") else (wc.get("stage") or "")
                    row["sms_now"] = wc.get("sms_now")
                    row["sms_ceiling"] = wc.get("sms_ceiling")
                    row["candidate_48g"] = bool(wc.get("candidate_48g"))
                    row["ecc_locked_11"] = bool(wc.get("ecc_locked_11"))
            elif len(matches) > 1:
                newest = matches[0]
                row["ws"] = None
                row["ecid"] = ""
                row["dsov"] = None
                row["ambiguous"] = True
                row["ambiguous_note"] = f"{len(matches)} saved cards share {bdf} (newest {newest['ecid']}); run [I] Intake"
                row["stage"] = "AMBIGUOUS:RUN_INTAKE"
            else:
                row["ws"] = None
                row["ecid"] = ""
                row["dsov"] = None
                row["stage"] = "NEEDS_INTAKE"
                row["sms_now"] = None
                row["sms_ceiling"] = None
                row["candidate_48g"] = False
                row["ecc_locked_11"] = False
            rows.append(row)

        for wc in ws_cards:
            if wc["ecid"] in used_ecids:
                continue
            sku_id = int(wc.get("sku_id") or 0)
            bdf_raw = str(wc.get("last_bdf") or "")
            if bdf_raw and _BDF_RE.match(bdf_raw):
                base = build_detected_card(bdf_raw, sku_id)
            else:
                base = {
                    "bdf": "-",
                    "device_id": sku_id,
                    "device_hex": f"0x{sku_id:04X}" if sku_id else "-",
                    "sku_name": wc.get("sku_name") or "Saved card",
                    "family": "10g" if sku_id in TEN_GB_FAMILY_IDS else "8g",
                    "converted": sku_id in (0x20F1, 0x20B5, 0x20F5),
                    "pico_required": sku_id == 0x20C2,
                    "rir_supported": sku_id == 0x2082,
                    "unlock_summary": "Saved workspace record (not on PCI bus)",
                }
            base["ws"] = wc
            base["ecid"] = wc["ecid"]
            base["dsov"] = wc.get("dsov")
            base["stage"] = "HOLD_IN_PROGRESS" if wc.get("burn_in_progress") else (wc.get("stage") or "OFFLINE")
            base["sms_now"] = wc.get("sms_now")
            base["sms_ceiling"] = wc.get("sms_ceiling")
            base["candidate_48g"] = bool(wc.get("candidate_48g"))
            base["ecc_locked_11"] = bool(wc.get("ecc_locked_11"))
            base["offline"] = True
            base["ambiguous"] = False
            base["ambiguous_note"] = ""
            rows.append(base)

        self.rows = rows
        if not self.rows:
            self.selected_idx = 0
            self.selected_key = None
            self.invalidate_plan()
            return

        # Restore selection strictly by stable identity (ECID first, then BDF); never silently swap cards.
        matched_idx: int | None = None
        if prev_key is not None:
            k_type, k_val = prev_key
            if k_type == "ecid":
                for idx, r in enumerate(self.rows):
                    if str(r.get("ecid") or "") == k_val:
                        matched_idx = idx
                        break
            elif k_type == "bdf":
                for idx, r in enumerate(self.rows):
                    if _canon_bdf(str(r.get("bdf") or "")) == k_val and not r.get("offline"):
                        matched_idx = idx
                        break
        if matched_idx is not None:
            self.selected_idx = matched_idx
        else:
            self.selected_idx = 0
            if prev_key is not None:
                if self.active_plan is not None:
                    self.invalidate_plan("Selected card changed after refresh; active plan cleared.")
                self.log(
                    f"Previously selected card/slot {prev_key[1]} vanished; selection reset to row 0 (verify before acting).",
                    "yellow",
                )
        self._sync_selected_key()

        sel = self.selected_row()
        if self.active_plan is not None:
            if not sel or sel.get("ambiguous") or str(sel.get("ecid") or "") != self.active_plan.get("ecid"):
                self.invalidate_plan("Active plan no longer matches selected card; cleared.")

    def selected_row(self) -> dict[str, Any] | None:
        if 0 <= self.selected_idx < len(self.rows):
            return self.rows[self.selected_idx]
        return None

    def _require_10g_card(
        self,
        action: str,
        *,
        require_stock_2082: bool = False,
        require_ecid: bool = False,
        require_live: bool = True,
        allow_post_cycle: bool = False,
    ) -> tuple[dict[str, Any] | None, str]:
        row = self.selected_row()
        if not row:
            return None, f"REFUSED ({action}): no card selected; run [I] Intake first."
        if require_live and row.get("offline"):
            return None, f"REFUSED ({action}): selected card {row.get('ecid') or row.get('bdf')} is offline (not on PCI bus)."
        dev_id = int(row.get("device_id") or 0)
        if row.get("family") == "8g" or dev_id in EIGHT_GB_FAMILY_IDS:
            return None, (
                f"REFUSED ({action}): {row['bdf']} is 8 GB family ({row['device_hex']}); "
                "press [8] to switch to 8 GB Pico VFI mode."
            )
        if require_stock_2082 and dev_id != 0x2082:
            return None, (
                f"REFUSED ({action}): requires stock 10 GB CMP 170HX (0x2082), "
                f"got {row['device_hex']} ({row['sku_name']})."
            )
        if require_ecid:
            if row.get("ambiguous"):
                return None, f"REFUSED ({action}): {row.get('ambiguous_note') or 'slot identity ambiguous; run Stage 1 [I] Intake first.'}"
            if not row.get("ecid"):
                return None, f"REFUSED ({action}): card {row['bdf']} has no intake ECID yet; run Stage 1 [I] Intake first."
            if not allow_post_cycle and self._cold_cycle_needs_reintake and self._is_cached_row(row):
                pend_r = (row.get("ws") or {}).get("pending_cold_verify")
                if isinstance(pend_r, dict) and pend_r.get("kind") == "rir":
                    return None, (
                        f"REFUSED ({action}): cold power cycle completed after RIR burn; run Stage 1 [I] Intake "
                        f"(or Stage 2 [I] Re-Intake) to confirm DSOV=0 and card identity at {row['bdf']} first."
                    )
                return None, (
                    f"REFUSED ({action}): cold power cycle completed; run Stage 1 [I] Intake "
                    f"(or Stage 4 [V] Verify Cold after an OTP burn) to confirm live card identity at {row['bdf']} first."
                )
        return row, ""

    def _check_card_gates_clear(self, row: dict[str, Any], action: str) -> str:
        ws = row.get("ws") or {}
        if ws.get("partial_hold") or ws.get("burn_in_progress"):
            return (
                f"REFUSED ({action}): DO NOT COLD-BOOT or flash while partial-burn hold / burn-in-progress "
                f"is active on {row.get('ecid') or row.get('bdf')}. Inspect journal ([H]) first."
            )
        pend = ws.get("pending_cold_verify")
        if pend:
            if isinstance(pend, dict) and pend.get("kind") == "rir":
                return (
                    f"REFUSED ({action}): RIR DSOV unlock cold-boot verification is still pending on "
                    f"{row.get('ecid') or row.get('bdf')}. Cold-cycle ([C]), then run Stage 1 [I] Intake "
                    "(or Stage 2 [I] Re-Intake) first."
                )
            return (
                f"REFUSED ({action}): Pass-1/burn cold-boot verification is still pending on "
                f"{row.get('ecid') or row.get('bdf')}. Run Stage 4 [V] VerifyCold on a cold boot first."
            )
        return ""

    # ---- Stage Actions ----

    def action_intake(self, *, live_peek: bool = False) -> int:
        row = self.selected_row()
        if not row:
            self.log("REFUSED (Intake): no live PCI card selected.", "red")
            return 1
        if row.get("offline"):
            self.log("REFUSED (Intake): selected row is offline (not on PCI bus); select a live PCI slot.", "red")
            return 1
        if row.get("family") == "8g" or int(row.get("device_id") or 0) in EIGHT_GB_FAMILY_IDS:
            self.log(
                f"REFUSED (Intake): {row['bdf']} is 8 GB family ({row['device_hex']}); "
                "press [8] to read via 8 GB Pico mode.",
                "red",
            )
            return 1
        bdf = normalize_bdf(row["bdf"])
        args = ["intake", "--bdf", bdf]
        if live_peek:
            args.append("--live-peek")
        rc, out, err = self.run_captured("cimp_10g", args)
        combined = (out + ("\n" + err if err else "")).strip()
        self.set_output("LIVE PEEK" if live_peek else "DRIVERLESS INTAKE", combined)
        self.selected_key = ("bdf", bdf.lower())
        self.refresh_state()
        if rc == 0:
            self.session_intaked_bdfs.add(_canon_bdf(bdf))
            self.log(f"Intake complete for {bdf}.", "green")
        else:
            first = (err.strip().splitlines() or out.strip().splitlines() or [f"rc={rc}"])[-1][:95]
            self.log(f"Intake rc={rc}: {first}", "red")
        return rc

    def action_probe48g_screen(self) -> int:
        row = self.selected_row()
        if row and (row.get("family") == "8g" or int(row.get("device_id") or 0) in EIGHT_GB_FAMILY_IDS):
            self.log(
                f"REFUSED (48 GiB screen): {row['bdf']} is 8 GB family ({row['device_hex']}); "
                "press [8] to switch to 8 GB Pico VFI mode.",
                "red",
            )
            return 1
        rc, out, err = self.run_captured("cimp_10g", ["probe48g", "screen"])
        combined = (out + ("\n" + err if err else "")).strip()
        self.set_output("48 GiB HBM CANDIDATE SCREEN", combined)
        self.log("48 GiB screen complete." if rc == 0 else f"48 GiB screen failed (rc={rc}).", "green" if rc == 0 else "red")
        return rc

    def action_probe48g_run(self, scr, *, execute: bool = False) -> int:
        row, err = self._require_10g_card("48 GiB probe", require_stock_2082=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        args = ["probe48g", "run", "--bdf", bdf]
        if execute:
            args.append("--execute")
            rc = self.run_interactive(scr, "cimp_10g", args, banner=f"Volatile 48 GiB Stack Probe ({bdf}, ZERO OTP writes)")
            self.refresh_state()
            self.log(
                "Volatile 48 GiB probe finished; cold-reboot before any intake/plan/burn." if rc == 0 else f"Volatile probe rc={rc}.",
                "yellow" if rc == 0 else "red",
            )
            return rc
        rc, out, err_s = self.run_captured("cimp_10g", args)
        self.set_output("48 GiB PROBE DRY-RUN", (out + ("\n" + err_s if err_s else "")).strip())
        self.log("48 GiB probe dry-run complete." if rc == 0 else f"48 GiB probe dry-run rc={rc}.", "green" if rc == 0 else "red")
        return rc

    def action_rir_open_plm(self, scr) -> int:
        row, err = self._require_10g_card("RIR open-plm", require_stock_2082=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        rc = self.run_interactive(scr, "cimp_10g", ["rir", "open-plm", "--bdf", bdf, "--execute"], banner=f"Open BAR0 PLMs via gpu_unlock.ko ({bdf})")
        self.refresh_state()
        self.log("PLMs opened via gpu_unlock.ko." if rc == 0 else f"RIR open-plm failed/refused (rc={rc}).", "green" if rc == 0 else "red")
        return rc

    def action_rir_burn(self, scr, *, execute: bool = False) -> int:
        row, err = self._require_10g_card("RIR DSOV burn", require_stock_2082=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        was_open = row.get("dsov") == 0
        if not execute:
            rc, out, err_s = self.run_captured("cimp_10g", ["rir", "burn", "--bdf", bdf])
            self.set_output("RIR DSOV DRY-RUN", (out + ("\n" + err_s if err_s else "")).strip())
            if rc == 0 and (was_open or "already_open" in out):
                self.log("Card already has DSOV=0 (unlocked); proceed to Stage 3.", "green")
            else:
                self.log("RIR dry-run complete." if rc == 0 else f"RIR dry-run refused/failed (rc={rc}).", "green" if rc == 0 else "red")
            return rc
        if was_open:
            self.log("Card already has DSOV=0 (unlocked); no RIR burn needed. Proceed to Stage 3.", "green")
            return 0
        rc = self.run_interactive(
            scr,
            "cimp_10g",
            ["rir", "burn", "--bdf", bdf, "--auto-open-plm", "--yes-burn"],
            banner=f"Software RIR DSOV Burn on {bdf} (NO Pico needed)",
        )
        self.refresh_state()
        if rc == 0:
            self.log("RIR DSOV burned: perform a full S5/AC cold power cycle, then re-intake.", "green")
        elif self.bench_hold_blockers():
            self.log(f"DO NOT COLD-BOOT! RIR burn stopped with active hold/in-progress (rc={rc}). Inspect journal ([H]).", "red")
        else:
            self.log(f"RIR burn exited rc={rc}.", "red")
        return rc

    def action_tpc_matrix(self, scr) -> int:
        row, err = self._require_10g_card("TPC matrix", require_ecid=True, require_live=False)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        ecid = _validate_ecid(row["ecid"])
        rc = self.run_interactive(scr, "cimp_10g", ["tpc-matrix", "--ecid", ecid], banner=f"Interactive 8x8 GPC x TPC Matrix ({ecid})")
        self.invalidate_plan()
        self.refresh_state()
        self.log("TPC exclusion matrix closed (rebuild plan in Stage 3)." if rc == 0 else f"TPC matrix exited rc={rc}.", "green" if rc == 0 else "yellow")
        return rc

    def action_plan(self, pass_num: int) -> int:
        if pass_num not in (1, 2):
            self.log(f"Invalid pass {pass_num}", "red")
            return 1
        # Always clear any prior plan BEFORE attempting a rebuild so a refused rebuild never leaves a stale plan armed.
        self.invalidate_plan()
        row, err = self._require_10g_card(f"Pass-{pass_num} plan", require_ecid=True, require_live=False)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        gate_err = self._check_card_gates_clear(row, f"Pass-{pass_num} plan")
        if gate_err:
            self.log(gate_err, "red")
            return 1
        ecid = _validate_ecid(row["ecid"])
        opts_snapshot = self.current_plan_options()
        is_disable_only = (pass_num == 1) and bool(self.opt_disable_only)
        plan_title_prefix = "DISABLE-ONLY" if is_disable_only else f"PASS {pass_num}"
        plan_log_prefix = "Disable-Only" if is_disable_only else f"Pass-{pass_num}"
        if is_disable_only:
            # R20-4: Omit --pass 1 (which forces A100 rebrand) and enable flags for pure disable-only split plans.
            args = ["plan", "--ecid", ecid, "--disable-only", "--json"]
        else:
            args = ["plan", "--ecid", ecid, "--pass", str(pass_num), "--json"]
            if pass_num == 1:
                if self.opt_48g:
                    args.append("--48g")
                if self.opt_nvlink:
                    args.append("--nvlink")
                if self.opt_mig:
                    args.append("--mig")
                if self.opt_media:
                    args += ["--nvdec", "--nvjpg-ofa"]
        rc, out, err_s = self.run_captured("cimp_10g", args)
        if rc != 0:
            combined = (out + ("\n" + err_s if err_s else "")).strip()
            self.set_output(f"{plan_title_prefix} PLAN REFUSED", combined)
            first = (err_s.strip().splitlines() or out.strip().splitlines() or [f"rc={rc}"])[-1][:95]
            self.log(f"{plan_log_prefix} plan refused/failed (rc={rc}): {first}", "red")
            return rc
        try:
            pl = json.loads(out.strip())
        except ValueError:
            # Fallback if unit test returned non-JSON stub text
            self.set_output(f"{plan_title_prefix} STRICT-ORDER PLAN", out.strip())
            self.log("Plan returned non-JSON output; active plan not armed.", "red")
            return 1
        col_problems = (pl.get("column") or {}).get("problems") or []
        plan_path = str(pl.get("plan_path") or "").strip()
        plan_sha = str(pl.get("plan_sha256") or "").strip()
        if not plan_sha and plan_path and self.target == "local" and Path(plan_path).is_file():
            plan_sha = sha256_bytes(Path(plan_path).read_bytes())
        ff = pl.get("ff") or {}
        summ = ff.get("summary") or {}
        col = pl.get("column") or {}
        eff_plan_kind = str(pl.get("pass_kind") or ("disable_only" if is_disable_only else f"pass_{pass_num}"))
        lines = [
            f"10GB Plan ({ecid}, {eff_plan_kind}): {plan_path}",
            f"  SMs: {summ.get('sm_before')} -> {summ.get('sm_after')} | FBP: {summ.get('fbp_before')} -> {summ.get('fbp_after')} | DEVIDA: {summ.get('devida_before')} -> {summ.get('devida_after')}",
            f"  FF records: {len(ff.get('records') or [])} | Column pending: {col.get('pending_count', 0)} (ecc_locked_11={col.get('ecc_locked_11')})",
            f"  Options: 48g={opts_snapshot['opt_48g']} nvlink={opts_snapshot['opt_nvlink']} mig={opts_snapshot['opt_mig']} media={opts_snapshot['opt_media']} dis_only={opts_snapshot['opt_disable_only']}",
        ]
        for r in ff.get("records") or []:
            lines.append(f"    [FF:{r.get('burn_phase', 'pre_column')}] row 0x{int(r['row']):03X} word=0x{int(r['record']):08X} {','.join(r.get('fields') or [])}")
        for op in col.get("ops") or []:
            if not op.get("already_satisfied"):
                lines.append(f"    [COL] row {op['row']} delta=0x{int(op['delta']):08X} {','.join(op.get('fields') or [])}")
        self.set_output(f"{plan_title_prefix} STRICT-ORDER PLAN", "\n".join(lines))
        if col_problems or not plan_path:
            self.log("Plan has column guard problems or missing path; not armed.", "red")
            return 1
        self.active_plan = {
            "path": plan_path,
            "sha256": plan_sha,
            "ecid": str(pl.get("ecid") or ecid),
            "bdf": str(row.get("bdf") or ""),
            "pass_num": pass_num,
            "disable_only": is_disable_only,
            "plan_kind": eff_plan_kind,
            "options": opts_snapshot,
            "ff_count": len(ff.get("records") or []),
            "col_pending": int(col.get("pending_count", 0)),
            "target_devida": str(summ.get("devida_after") or ""),
            "target_fbp": str(summ.get("fbp_after") or ""),
        }
        self.last_plan_path = plan_path
        self.last_plan_ecid = self.active_plan["ecid"]
        self.last_plan_pass = pass_num
        self.refresh_state()
        self.log(f"{plan_log_prefix} plan verified & armed ({self.active_plan['ff_count']} FF, {self.active_plan['col_pending']} col). Press [Enter] for Stage 4.", "green")
        return 0

    def _validate_active_plan_for_row(self, row: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        ap = self.active_plan
        if not ap:
            return None, "REFUSED: no verified active plan matches the current screen; build Pass 1 or Pass 2 in Stage 3 first."
        if ap.get("ecid") != row.get("ecid"):
            return None, f"REFUSED: active plan is for {ap.get('ecid')}, not selected card {row.get('ecid')}; rebuild in Stage 3."
        if ap.get("pass_num") == 1 and ap.get("options") != self.current_plan_options():
            return None, "REFUSED: Stage 3 option toggles changed since this plan was built; rebuild in Stage 3 first."
        if self.target == "local":
            pp = Path(ap["path"])
            if not pp.is_file():
                return None, f"REFUSED: active plan file missing ({pp}); rebuild in Stage 3."
            if ap.get("sha256") and sha256_bytes(pp.read_bytes()) != ap["sha256"]:
                return None, "REFUSED: active plan file changed on disk since generation; rebuild in Stage 3."
        else:
            lp = ((row.get("ws") or {}).get("latest_plan") or {})
            if (
                ap.get("sha256")
                and lp.get("path") == ap.get("path")
                and lp.get("sha256")
                and lp["sha256"] != ap["sha256"]
            ):
                return None, "REFUSED: remote active plan file changed on bench since generation; rebuild in Stage 3."
        return ap, ""

    def action_burn(self, scr, *, execute: bool = False) -> int:
        row, err = self._require_10g_card("10 GB OTP burn", require_ecid=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        gate_err = self._check_card_gates_clear(row, "10 GB OTP burn")
        if gate_err:
            self.log(gate_err, "red")
            return 1
        ap, p_err = self._validate_active_plan_for_row(row)
        if p_err:
            self.log(p_err, "red")
            return 1
        assert ap is not None
        bdf = normalize_bdf(row["bdf"])
        args = ["burn", "--bdf", bdf, "--plan", ap["path"]]
        sha_chk = (ap["path"], ap["sha256"]) if (self.target == "bench" and ap.get("sha256")) else None
        if not execute:
            rc, out, err_s = self.run_captured("cimp_10g", args, plan_sha_check=sha_chk)
            self.set_output("10 GB BURN DRY-RUN (LIVE 512-ROW REBUILD)", (out + ("\n" + err_s if err_s else "")).strip())
            if rc == 41:
                self.invalidate_plan()
                self.log("REFUSED (rc=41): remote plan file changed on bench since Stage 3 generation; active plan disarmed (rebuild in Stage 3).", "red")
            else:
                self.log("Burn dry-run PASS (0 rows written)." if rc == 0 else f"Burn dry-run REFUSED/FAILED (rc={rc}).", "green" if rc == 0 else "red")
            return rc
        opts = ap.get("options") or {}
        plan_tag = "Disable-Only" if (ap.get("disable_only") or ap.get("plan_kind") == "disable_only") else f"Pass {ap['pass_num']}"
        opt_summary = (
            f"{plan_tag} ({ap['plan_kind']}) | FF={ap['ff_count']} Col={ap['col_pending']} | "
            f"FBP->{ap['target_fbp']} DEVID->{ap['target_devida']} | "
            f"48g={opts.get('opt_48g')} nvlink={opts.get('opt_nvlink')} mig={opts.get('opt_mig')} "
            f"media={opts.get('opt_media')} dis_only={opts.get('opt_disable_only')} | "
            f"sha256={ap.get('sha256', '')[:16]}"
        )
        rc = self.run_interactive(
            scr,
            "cimp_10g",
            args + ["--yes-burn"],
            banner=f"Irreversible 10 GB OTP Burn on {bdf} ({row['ecid']})\n{opt_summary}",
            plan_sha_check=sha_chk,
        )
        self.refresh_state()
        if rc == 0:
            self.log("Burn finished: run [C] Cold Power Cycle, then [V] Cold-Boot Verify.", "green")
        elif rc == 41:
            self.invalidate_plan()
            self.log("REFUSED (rc=41): remote plan file changed on bench since Stage 3 generation; active plan disarmed (rebuild in Stage 3).", "red")
        elif self.bench_hold_blockers():
            self.log(
                f"DO NOT COLD-BOOT! Burn stopped with active hold/in-progress marker (rc={rc}). "
                "Inspect hardware journal ([H]) before any power cycle.",
                "red",
            )
        else:
            self.log(f"Burn exited rc={rc} (check output before any power cycle).", "red")
        return rc

    def action_verify_cold(self) -> int:
        row, err = self._require_10g_card("Cold-boot verify", require_ecid=True, allow_post_cycle=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        ws = row.get("ws") or {}
        pend = ws.get("pending_cold_verify") or {}
        if isinstance(pend, dict) and pend.get("kind") == "rir":
            self.log(
                "REFUSED: pending gate is an RIR unlock (not an OTP burn plan). "
                "Cold-cycle ([C]), then run Stage 1 [I] Intake (or Stage 2 [I] Re-Intake).",
                "red",
            )
            return 1
        pend_det = pend.get("details") if isinstance(pend, dict) and isinstance(pend.get("details"), dict) else {}
        pend_plan_path = str(
            pend_det.get("plan_path")
            or (pend.get("plan_path") if isinstance(pend, dict) else "")
            or ""
        ).strip()
        plan_path = (
            pend_plan_path
            or (self.active_plan["path"] if (self.active_plan and self.active_plan.get("ecid") == row.get("ecid")) else "")
            or str((ws.get("latest_plan") or {}).get("path") or "")
        )
        if not plan_path:
            self.log("REFUSED: no plan path found to verify against.", "red")
            return 1
        rc, out, err_s = self.run_captured("cimp_10g", ["verify-cold", "--bdf", bdf, "--plan", plan_path])
        self.set_output("COLD-BOOT VERIFY RECEIPT", (out + ("\n" + err_s if err_s else "")).strip())
        self.refresh_state()
        combined_vc = out + "\n" + err_s
        if rc == 0:
            self.session_intaked_bdfs.add(_canon_bdf(bdf))
        if rc == 0 and ("Pass-1 receipt was NOT minted" in combined_vc or "gate NOT cleared" in combined_vc):
            self.log("Cold-boot verify ran with WARNING: Pass-1 receipt NOT minted / gate not cleared (check output).", "yellow")
        else:
            self.log("Cold-boot verify PASSED!" if rc == 0 else f"Cold-boot verify FAILED/REFUSED (rc={rc}).", "green" if rc == 0 else "red")
        return rc

    def action_cold_cycle(self, scr) -> int:
        if not self.last_refresh_ok:
            msg = (
                f"REFUSED: DO NOT COLD-BOOT! Last host/bench refresh failed ({self.last_refresh_error or 'not refreshed yet'}). "
                "Refresh state (Stage 1 [I] Intake or Stage 6 [I] Refresh) to verify no hold or burn-in-progress marker is active before cycling."
            )
            self.set_output("COLD CYCLE REFUSED (STALE STATE)", msg)
            self.log(msg, "red")
            return 1
        blockers = self.bench_hold_blockers()
        if blockers:
            desc = ", ".join(f"{e} ({k})" for e, k in blockers)
            msg = (
                f"REFUSED: DO NOT COLD-BOOT! Active hold / burn-in-progress on: {desc}. "
                "Inspect the hardware journal and resolve with Stage 4 [H] before any power cycle."
            )
            self.set_output("DO NOT COLD-BOOT (HOLD ACTIVE)", msg)
            self.log(msg, "red")
            return 1
        power_mode = str(self.eff.get("power") or "").strip().lower()
        if self.target == "bench" and power_mode in ("ipmi", "wol"):
            rc = self.run_interactive(scr, "cimp_cycle", ["cycle"], banner=f"Verified Cold Power Cycle ({self.host_label()}, {power_mode})")
            if rc == 0:
                self.session_intaked_bdfs.clear()
                self._cold_cycle_needs_reintake = True
                self.invalidate_plan()
            self.refresh_state()
            self.log("Cold power cycle completed." if rc == 0 else f"Cold power cycle refused/exited rc={rc}.", "green" if rc == 0 else "red")
            return rc
        if self.target == "bench":
            bh = str(self.eff.get("bench_host") or "remote-bench").strip()
            bu = str(self.eff.get("bench_user") or "root").strip()
            self.session_intaked_bdfs.clear()
            self._cold_cycle_needs_reintake = True
            self.invalidate_plan()
            self.set_output(
                f"REMOTE BENCH MANUAL COLD CYCLE ({bh})",
                "\n".join([
                    f"Target is REMOTE BENCH {bh} (power={power_mode or 'manual'}).",
                    "DO NOT power off THIS controller machine!",
                    "",
                    f"To complete an S5/AC cold power cycle on remote bench {bh} so newly burned fuses latch:",
                    f"  1. Power off ONLY remote bench {bh} (e.g. `ssh {bu}@{bh} sudo poweroff`,",
                    "     or use the bench's physical power button, PSU switch, or out-of-band IPMI).",
                    "  2. Wait >= 45s (for full AC discharge, switch off the bench PSU or unplug AC).",
                    f"  3. Boot remote bench {bh} back into driverless mode.",
                    "  4. Back here in CiMP, run Stage 1 [I] Intake (after RIR or VBIOS flash)",
                    "     or Stage 4 [V] VerifyCold (after OTP burn).",
                ]),
            )
            self.log(f"Manual cold cycle required on REMOTE bench {bh} (do NOT power off this controller).", "yellow")
            return 0
        self.set_output(
            "LOCAL COLD POWER CYCLE INSTRUCTIONS",
            "\n".join([
                "Running locally on the host holding the GPU(s).",
                "CiMP never reboots the local host automatically.",
                "",
                "To complete an S5/AC cold power cycle so newly burned fuses latch:",
                "  1. Quit CiMP ([Q]).",
                "  2. Power off the machine completely (`sudo poweroff`) and wait >= 45s.",
                "     (For full AC discharge, switch off PSU / unplug AC or IPMI chassis power cycle.)",
                "  3. Boot back into driverless mode and run `./cimp start` again.",
                "  4. Run Stage 1 [I] Intake (after RIR or VBIOS flash) or Stage 4 [V] VerifyCold (after OTP burn).",
            ]),
        )
        self.log("Local host: follow S5/AC cold power-off instructions shown in panel.", "yellow")
        return 0

    def action_clear_hold(self, scr, *, execute: bool = False, reason: str = "") -> int:
        row, err = self._require_10g_card("Clear hold", require_ecid=True, require_live=False)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        ecid = _validate_ecid(row["ecid"])
        if not execute:
            rc, out, err_s = self.run_captured("cimp_10g", ["clear-hold", "--ecid", ecid])
            self.set_output("ECID HOLD STATUS", (out + ("\n" + err_s if err_s else "")).strip())
            self.log("Hold status inspected." if rc == 0 else "Active hold present (inspect journal carefully).", "yellow")
            return rc
        clean_reason = (reason or "").strip()
        if len(clean_reason) < 4:
            self.log("REFUSED (Clear hold): a specific audit reason (>= 4 chars) is required.", "red")
            return 1
        rc = self.run_interactive(
            scr,
            "cimp_10g",
            ["clear-hold", "--ecid", ecid, "--yes-clear-hold", "--reason", clean_reason],
            banner=f"Clear Partial-Burn Hold for {ecid}",
        )
        self.refresh_state()
        self.log("Hold cleared; run fresh [I] Intake before planning." if rc == 0 else f"Clear hold exited rc={rc}.", "green" if rc == 0 else "red")
        return rc

    def action_a100_preflight(self) -> int:
        row, err = self._require_10g_card("A100 preflight")
        if err:
            self.log(err, "red")
            return 1
        ok_r, rom_or_err = _validate_rom_path(self.rom_path)
        if not ok_r:
            self.log(f"Set HPE A100-40GB ROM path first ([R]): {rom_or_err}", "yellow")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        rc, out, err_s = self.run_captured("cimp_10g", ["a100", "preflight", "--bdf", bdf, "--rom", rom_or_err, "--profile", "a100-40g"])
        self.set_output("A100-40GB PREFLIGHT", (out + ("\n" + err_s if err_s else "")).strip())
        self.log("A100 preflight READY." if rc == 0 else f"A100 preflight issues found (rc={rc}).", "green" if rc == 0 else "red")
        return rc

    def action_a100_bridge(self, scr, *, mode: str = "inspect") -> int:
        row, err = self._require_10g_card("PCIe bridge check")
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        bdf = normalize_bdf(row["bdf"])
        if mode == "inspect":
            rc, out, err_s = self.run_captured("cimp_10g", ["a100", "bridge", "--bdf", bdf])
            self.set_output("PCIE BRIDGE READINESS", (out + ("\n" + err_s if err_s else "")).strip())
            self.log("PCIe bridge READY." if rc == 0 else f"PCIe bridge needs repair (rc={rc}).", "green" if rc == 0 else "yellow")
            return rc
        if mode == "repair":
            rc = self.run_interactive(scr, "cimp_10g", ["a100", "bridge", "--bdf", bdf, "--repair", "--yes"], banner=f"Clamp/Repair PCIe Bridge for Flash ({bdf})")
            self.log("PCIe bridge repaired." if rc == 0 else f"PCIe bridge repair failed/refused (rc={rc}).", "green" if rc == 0 else "red")
            return rc
        rc = self.run_interactive(scr, "cimp_10g", ["a100", "bridge", "--bdf", bdf, "--restore-lnkctl2", "auto", "--yes"], banner=f"Restore PCIe Bridge LnkCtl2 ({bdf})")
        self.log("PCIe bridge LnkCtl2 restored." if rc == 0 else f"PCIe bridge restore failed/refused (rc={rc}).", "green" if rc == 0 else "red")
        return rc

    def action_a100_flash(self, scr, *, execute: bool = False, adapter_index: int | None = None) -> int:
        row, err = self._require_10g_card("A100-40GB VBIOS flash", require_ecid=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        gate_err = self._check_card_gates_clear(row, "A100-40GB VBIOS flash")
        if gate_err:
            self.log(gate_err, "red")
            return 1
        ok_r, rom_or_err = _validate_rom_path(self.rom_path)
        if not ok_r:
            self.log(f"Set HPE A100-40GB ROM path first ([R]): {rom_or_err}", "yellow")
            return 1
        bdf = normalize_bdf(row["bdf"])
        args = ["a100", "flash", "--bdf", bdf, "--rom", rom_or_err, "--profile", "a100-40g"]
        idx_val = adapter_index if adapter_index is not None else self.multi_card_index
        if len(self.classification.get("cards") or []) > 1:
            if idx_val is None or idx_val < 0:
                self.log("REFUSED (A100 flash): multiple GA100 cards seated; provide explicit nvflashk --index N.", "red")
                return 1
            args += ["--allow-multi-card", "--index", str(idx_val)]
        rp_obj = Path(rom_or_err)
        if rp_obj.is_file():
            rp_real = rp_obj.resolve(strict=True)
            rom_sha16 = sha256_bytes(rp_real.read_bytes())[:16]
            rom_label = f"{rp_obj.name} -> {rp_real.name}" if rp_obj.is_symlink() else rp_real.name
            rom_desc = f"{rom_label} sha256={rom_sha16}"
        else:
            rom_desc = f"{rp_obj.name} (bench-local)"
        if not execute:
            rc, out, err_s = self.run_captured("cimp_10g", args)
            self.set_output(f"A100 VBIOS FLASH DRY-RUN ({rom_desc})", (out + ("\n" + err_s if err_s else "")).strip())
            self.log(
                f"A100 VBIOS flash dry-run OK ({rom_desc})." if rc == 0 else f"A100 flash dry-run REFUSED (rc={rc}).",
                "green" if rc == 0 else "red",
            )
            return rc
        rc = self.run_interactive(
            scr,
            "cimp_10g",
            args + ["--execute"],
            banner=f"Cross-Flash HPE A100-PCIE-40GB VBIOS onto {bdf} ({row['ecid']})\nROM: {rom_desc}",
        )
        self.refresh_state()
        if rc == 0:
            self.log("A100 VBIOS flashed: perform an S5/AC cold power cycle, run Stage 1 [I] Intake, then Stage 5 [I]/[K] InfoROM (EEN OFF).", "green")
        else:
            self.log(f"A100 VBIOS flash failed/refused (rc={rc}).", "red")
        return rc

    def action_a100_inforom(self, scr, *, execute: bool = False) -> int:
        row, err = self._require_10g_card("A100 InfoROM provisioning", require_ecid=True)
        if err:
            self.log(err, "red")
            return 1
        assert row is not None
        gate_err = self._check_card_gates_clear(row, "A100 InfoROM provisioning")
        if gate_err:
            self.log(gate_err, "red")
            return 1
        bdf = normalize_bdf(row["bdf"])
        args = ["a100", "inforom", "--bdf", bdf, "--match-img-ids"]
        if self.inforom_enable_ecc:
            args.append("--enable-ecc")
            banner_txt = f"Provision A100 InfoROM on {bdf} (EEN=ON, --enable-ecc)"
        elif self.inforom_disable_ecc:
            args.append("--disable-ecc")
            banner_txt = (
                f"WARNING: ECC is ON now, this will turn it OFF!\n"
                f"Provision A100 InfoROM on {bdf} (--disable-ecc; type `DISABLE ECC {bdf}` to confirm)"
            )
        else:
            args.append("--no-ecc")
            banner_txt = f"Provision A100 InfoROM on {bdf} (Pass-1 IMG sync, --no-ecc; refuses if ECC is currently ON)"
        if not execute:
            rc, out, err_s = self.run_captured("cimp_10g", args)
            combined_dry = (out + ("\n" + err_s if err_s else "")).strip()
            self.set_output("INFOROM PROVISIONING DRY-RUN", combined_dry)
            if rc == 0 and "ECC is ON now, this will turn it OFF" in combined_dry:
                self.log("InfoROM dry-run WARNING: ECC is ON now, this will turn it OFF ([E] -> DISABLE to confirm).", "yellow")
            else:
                self.log("InfoROM dry-run OK." if rc == 0 else f"InfoROM dry-run REFUSED (rc={rc}).", "green" if rc == 0 else "red")
            return rc
        prev_ifr = (row.get("ws") or {}).get("last_inforom") or {}
        prev_ifr_tok = str(prev_ifr.get("run_id") or prev_ifr.get("utc") or "")
        rc = self.run_interactive(
            scr,
            "cimp_10g",
            args + ["--execute"],
            banner=banner_txt,
        )
        self.refresh_state()
        if rc == 0:
            new_row = self.selected_row() or {}
            new_ifr = (new_row.get("ws") or {}).get("last_inforom") or {}
            new_ifr_tok = str(new_ifr.get("run_id") or new_ifr.get("utc") or "")
            if new_ifr_tok and new_ifr_tok != prev_ifr_tok:
                if new_ifr.get("flashed"):
                    self.log("InfoROM updated (flashed): perform a full S5/AC cold power cycle so changes take effect.", "green")
                else:
                    self.log("InfoROM already up to date (no write needed).", "cyan")
            else:
                self.log("InfoROM command finished (check terminal output; if flashed=True, perform an S5/AC cold power cycle).", "green")
        else:
            self.log(f"InfoROM provisioning failed/refused (rc={rc}).", "red")
        return rc

    def action_diag(self, subcmd: str) -> int:
        row = self.selected_row()
        if not row or not row.get("bdf") or row.get("offline"):
            self.log("REFUSED (diag): select a live PCI card first.", "red")
            return 1
        bdf = normalize_bdf(row["bdf"])
        timeout_s = 600
        auto_ecc_notice = ""
        if subcmd == "qualify":
            # Do NOT pass --snapshot with DSOV=0 intake (cimp_diag._load_snapshot rejects DSOV=0);
            # qualify automatically validates SM count against the card's cold-verify record.
            args = ["qualify", "--bdf", bdf]
            ws_q = row.get("ws") or {}
            can_auto_allow_ecc_dis = (
                bool(row.get("ecid"))
                and not row.get("ambiguous")
                and not row.get("offline")
                and bool(ws_q.get("verified_ecc_locked_11"))
                and not ws_q.get("partial_hold")
                and not ws_q.get("burn_in_progress")
                and not ws_q.get("pending_cold_verify")
                and not ws_q.get("volatile_probe_taint")
                and not self.host_taint
            )
            if can_auto_allow_ecc_dis:
                args.append("--allow-ecc-disabled")
                why_ecc = str(ws_q.get("verified_ecc_locked_reason") or "verified (1,1) ECC-locked die")
                auto_ecc_notice = f"[AUTO-ECC] Passed --allow-ecc-disabled ({why_ecc})."
            min_gen = self.eff.get("diag_min_pcie_gen")
            min_w = self.eff.get("diag_min_pcie_width")
            settle = self.eff.get("diag_idle_settle_s")
            if isinstance(min_gen, int) and 1 <= min_gen <= 4:
                args += ["--min-pcie-gen", str(min_gen)]
            if isinstance(min_w, int) and min_w in (1, 4, 8, 16):
                args += ["--min-pcie-width", str(min_w)]
            if isinstance(settle, int) and 0 <= settle <= 3600:
                args += ["--idle-settle", str(settle)]
                timeout_s = max(900, settle + 300)
            else:
                timeout_s = 900
            if self.state_dir and (self.target == "local" or self._explicit_state_dir):
                args += ["--state-dir", self.state_dir]
        elif subcmd == "sm-check":
            args = ["sm-check", "--bdf", bdf]
            if self.state_dir and (self.target == "local" or self._explicit_state_dir):
                args += ["--state-dir", self.state_dir]
        elif subcmd == "vram-stress":
            args = ["vram-stress", "--bdf", bdf, "--passes", "1"]
            if self.state_dir and (self.target == "local" or self._explicit_state_dir):
                args += ["--state-dir", self.state_dir]
        elif subcmd == "blackbox":
            args = ["blackbox", "--bdf", bdf]
        else:
            self.log(f"Unknown diag command {subcmd!r}", "red")
            return 1
        rc, out, err_s = self.run_captured("cimp_diag", args, timeout=timeout_s)
        combined_diag = (out + ("\n" + err_s if err_s else "")).strip()
        if auto_ecc_notice:
            combined_diag = auto_ecc_notice + ("\n" + combined_diag if combined_diag else "")
        self.set_output(f"DIAG: {subcmd.upper()} ({bdf})", combined_diag)
        self.refresh_state()
        ecc_tail = " (--allow-ecc-disabled: verified ECC-locked die)" if auto_ecc_notice else ""
        self.log(f"Diag {subcmd} PASSED{ecc_tail}." if rc == 0 else f"Diag {subcmd} FAILED/REFUSED (rc={rc}){ecc_tail}.", "green" if rc == 0 else "red")
        return rc


# ---- Curses Drawing Helpers ----

def _safe_add(scr, y: int, x: int, text: str, attr: int = 0, max_w: int | None = None) -> None:
    h, w = scr.getmaxyx()
    if y < 0 or y >= h or x < 0 or x >= w:
        return
    lim = w - x - (1 if y == h - 1 else 0)
    if max_w is not None:
        lim = min(lim, max_w)
    if lim <= 0:
        return
    try:
        scr.addnstr(y, x, text, lim, attr)
    except curses.error:
        pass


def _init_colors() -> dict[str, int]:
    out = {
        "cyan": curses.A_BOLD,
        "green": curses.A_BOLD,
        "yellow": curses.A_BOLD,
        "red": curses.A_BOLD,
        "dim": curses.A_DIM,
        "title": curses.A_BOLD,
        "bar": curses.A_REVERSE,
        "stage_act": curses.A_REVERSE | curses.A_BOLD,
    }
    if curses.has_colors():
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_CYAN, bg)
        curses.init_pair(2, curses.COLOR_GREEN, bg)
        curses.init_pair(3, curses.COLOR_YELLOW, bg)
        curses.init_pair(4, curses.COLOR_RED, bg)
        curses.init_pair(5, curses.COLOR_WHITE, bg)
        curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_BLUE)
        out["cyan"] = curses.color_pair(1) | curses.A_BOLD
        out["green"] = curses.color_pair(2) | curses.A_BOLD
        out["yellow"] = curses.color_pair(3) | curses.A_BOLD
        out["red"] = curses.color_pair(4) | curses.A_BOLD
        out["dim"] = curses.color_pair(5) | curses.A_DIM
        out["title"] = curses.color_pair(5) | curses.A_BOLD
        out["bar"] = curses.color_pair(6) | curses.A_BOLD
        out["stage_act"] = curses.color_pair(7) | curses.A_BOLD
    return out


_ACTIVE_TERMINATED: bool = False


def _is_real_curses_window(scr) -> bool:
    return getattr(type(scr), "__module__", "") == "_curses"


def _stdin_is_live_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except (OSError, ValueError):
        return False


def _is_tty_hangup_error(exc: BaseException, scr=None, st: "TenGBUIState | None" = None, *, was_tty: bool = False) -> bool:
    """True ONLY when exc represents a dead TTY/PTY (EIO/ENXIO or _stdin_hung_up()), never ENOENT/EACCES/ENOSPC."""
    if _stdin_hung_up(scr=scr, st=st, was_tty=was_tty):
        return True
    if isinstance(exc, OSError):
        return getattr(exc, "errno", None) in (errno.EIO, errno.ENXIO)
    return False


def _prompt_line(
    scr,
    col: dict[str, int],
    title: str,
    prompt: str,
    default: str = "",
    *,
    st: TenGBUIState | None = None,
) -> str | None:
    try:
        h, w = scr.getmaxyx()
        bw = min(w - 6, max(54, len(prompt) + 12))
        bh = 7
        y0 = max(1, (h - bh) // 2)
        x0 = max(2, (w - bw) // 2)
        win = curses.newwin(bh, bw, y0, x0)
        win.keypad(True)
        if hasattr(win, "timeout"):
            win.timeout(250)
    except curses.error:
        if st is not None:
            st._terminated_signal = True
        return None
    except OSError as exc:
        if not _is_tty_hangup_error(exc, scr, st):
            raise
        if st is not None:
            st._terminated_signal = True
        return None
    buf = list(default)
    real_win = _is_real_curses_window(win) or _is_real_curses_window(scr)
    fast_err = 0
    while True:
        if _stdin_hung_up(scr=win, st=st):
            if st is not None:
                st._terminated_signal = True
            return None
        try:
            win.erase()
            win.box()
            _safe_add(win, 1, 2, title, col["cyan"], bw - 4)
            _safe_add(win, 2, 2, prompt, 0, bw - 4)
            shown = "".join(buf)[-(bw - 8):]
            _safe_add(win, 4, 2, "> " + shown, col["title"], bw - 4)
            _safe_add(win, 5, 2, "Enter=confirm | Esc=cancel", col["dim"], bw - 4)
            win.refresh()
            t0 = time.monotonic()
            ch = win.getch()
            dt = time.monotonic() - t0
        except curses.error:
            if st is not None:
                st._terminated_signal = True
            return None
        except OSError as exc:
            if not _is_tty_hangup_error(exc, win, st):
                raise
            if st is not None:
                st._terminated_signal = True
            return None
        except KeyboardInterrupt:
            return None
        if _stdin_hung_up(scr=win, st=st):
            if st is not None:
                st._terminated_signal = True
            return None
        if ch == -1:
            if getattr(win, "_eof_on_minus1", False) or getattr(scr, "_eof_on_minus1", False):
                if st is not None:
                    st._terminated_signal = True
                return None
            if real_win or (st is not None and getattr(st, "_was_tty", False)):
                if dt < 0.05:
                    fast_err += 1
                    if fast_err >= 8:
                        if st is not None:
                            st._terminated_signal = True
                        return None
                else:
                    fast_err = 0
                continue
            fast_err += 1
            if fast_err >= 16:
                return None
            continue
        fast_err = 0
        if ch == curses.KEY_RESIZE:
            continue
        if ch in (27, 3):
            return None
        if ch in (10, 13, curses.KEY_ENTER):
            return "".join(buf).strip()
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            if buf:
                buf.pop()
        elif 32 <= ch <= 126:
            buf.append(chr(ch))


def _draw_help_overlay(scr, st: TenGBUIState, col: dict[str, int]) -> None:
    real_scr = _is_real_curses_window(scr)
    fast_err = 0
    while True:
        if _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return
        try:
            scr.erase()
            h, w = scr.getmaxyx()
            _safe_add(scr, 1, 2, f"CiMP 10 GB Software AIO Help - Stage {st.stage}: {STAGES_10G[st.stage - 1][1]}", col["cyan"], w - 4)
            y = 3
            for k, desc in HELP_10G.get(st.stage, []):
                if y >= h - 3:
                    break
                _safe_add(scr, y, 3, f"{k:<16} {desc}", 0, w - 5)
                y += 1
            y += 1
            if y < h - 3:
                _safe_add(scr, y, 3, "Global keys: [1-6] Jump stage | [!] Doctor | [Bksp] Back | [8] Switch to 8 GB Pico TUI | [Q] Quit", col["yellow"], w - 5)
            _safe_add(scr, h - 2, 2, "Press any key to close help.", col["dim"], w - 4)
            scr.refresh()
            t0 = time.monotonic()
            ch = scr.getch()
            dt = time.monotonic() - t0
        except curses.error:
            st._terminated_signal = True
            return
        except OSError as exc:
            if not _is_tty_hangup_error(exc, scr, st):
                raise
            st._terminated_signal = True
            return
        except KeyboardInterrupt:
            return
        if _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return
        if ch == -1:
            if getattr(scr, "_eof_on_minus1", False):
                st._terminated_signal = True
                return
            if real_scr or getattr(st, "_was_tty", False):
                if dt < 0.05:
                    fast_err += 1
                    if fast_err >= 8:
                        st._terminated_signal = True
                        return
                else:
                    fast_err = 0
                continue
            return
        if ch == curses.KEY_RESIZE:
            fast_err = 0
            continue
        return


def _render_doctor_canvas(scr, st: TenGBUIState, col: dict[str, int], res: dict) -> None:
    """Render read-only Doctor ('What's wrong?') overlay in 10 GB TUI with full wrapping."""
    import cimp_doctor as cdoc  # noqa: E402
    h, w = scr.getmaxyx()
    scr.erase()
    hdr = " CiMP DOCTOR (What's Wrong? - Read-Only) | [R] Re-run [!]/[Q]/[Esc] Close "
    _safe_add(scr, 0, 0, hdr.ljust(w), col["bar"], w)
    sub_hdr = "Profile: %s  |  10 GB Stage: %d  |  Elapsed: %.1fs  |  Read-only" % (
        res.get("profile") or st.profile, int(res.get("stage") or st.stage), float(res.get("elapsed_s") or 0.0)
    )
    inner_w = max(10, w - 4)
    _safe_add(scr, 1, 2, sub_hdr, col["cyan"], inner_w)
    layout = cdoc.build_doctor_tui_rows(res, h, w)
    y = 2
    for st_tag, badge, lbl, det_seg, is_cont in layout["check_rows"]:
        if y >= h - 2:
            break
        attr = col["green"] if st_tag == "OK" else (col["red"] if st_tag == "PROBLEM" else col["yellow"])
        det_x = 2 + len(badge) + 1 + len(lbl) + 1
        det_w = max(8, w - det_x - 1)
        if not is_cont:
            _safe_add(scr, y, 2, badge, attr, len(badge))
            _safe_add(scr, y, 2 + len(badge) + 1, lbl, col["title"], len(lbl))
        _safe_add(scr, y, det_x, det_seg, 0, det_w)
        y += 1
    footer_need = 1 + len(layout["next_lines"]) + len(layout["run_lines"])
    if y + 1 + footer_need <= h - 1:
        y += 1
    if y < h - 1:
        _safe_add(scr, y, 2, "-" * inner_w, col["dim"], inner_w)
        y += 1
    n_attr = col["red"] if res.get("exit_code") == 1 else col["green"]
    for ln in layout["next_lines"]:
        if y >= h - 1:
            break
        _safe_add(scr, y, 2, ln, n_attr, inner_w)
        y += 1
    for ln in layout["run_lines"]:
        if y >= h - 1:
            break
        _safe_add(scr, y, 2, ln, col["cyan"], inner_w)
        y += 1
    _safe_add(scr, h - 1, 0, " [R] Re-run Doctor  [!]/[Q]/[Esc] Close (read-only; no config/hardware changed) ".ljust(w), col["bar"], w)
    scr.refresh()


def _draw_doctor_overlay(scr, st: TenGBUIState, col: dict[str, int]) -> None:
    """Interactive [!] Doctor ('What's wrong?') overlay available from every 10 GB stage (leaves [H] Hold untouched)."""
    import cimp_doctor as cdoc  # noqa: E402
    cimp_m = st.cimp
    if cimp_m is None:
        import cimp as cimp_m  # noqa: E402
    prof = st.profile or (cimp_m.pick_profile(None) if hasattr(cimp_m, "pick_profile") else None) or "default"
    real_scr = _is_real_curses_window(scr)
    fast_err = 0
    res = cdoc.run_doctor(cimp_m, prof, stage=st.stage)
    while True:
        if _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return
        try:
            _render_doctor_canvas(scr, st, col, res)
            t0 = time.monotonic()
            ch = scr.getch()
            dt = time.monotonic() - t0
        except curses.error:
            st._terminated_signal = True
            return
        except OSError as exc:
            if not _is_tty_hangup_error(exc, scr, st):
                raise
            st._terminated_signal = True
            return
        except KeyboardInterrupt:
            return
        if _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return
        if ch == -1:
            if getattr(scr, "_eof_on_minus1", False):
                st._terminated_signal = True
                return
            if real_scr or getattr(st, "_was_tty", False):
                if dt < 0.05:
                    fast_err += 1
                    if fast_err >= 8:
                        st._terminated_signal = True
                        return
                else:
                    fast_err = 0
                continue
            return
        if ch == curses.KEY_RESIZE:
            fast_err = 0
            continue
        if ch in (ord("!"), ord("q"), ord("Q"), 27, 3, 10, 13, curses.KEY_ENTER):
            return
        if ch in (ord("r"), ord("R")):
            fast_err = 0
            res = cdoc.run_doctor(cimp_m, prof, stage=st.stage)


def _next_guidance(st: TenGBUIState) -> tuple[str, str]:
    if not st.last_refresh_ok:
        return f"Refresh failed ({st.last_refresh_error[:70]}); fix SSH/permissions and press [I] Refresh.", "red"
    blockers = st.bench_hold_blockers()
    if blockers:
        desc = ", ".join(f"{e} ({k})" for e, k in blockers[:2])
        return f"DO NOT COLD-BOOT: active hold/in-progress on {desc}! Inspect journal (Stage 4 [H]) first.", "red"
    row = st.selected_row()
    if not row:
        return "No GA100 cards found yet. Check PCI / SSH and press [I] Refresh (or [8] for 8 GB mode).", "yellow"
    if row.get("family") == "8g":
        return f"Selected {row['bdf']} is 8 GB ({row['device_hex']}): press [8] for 8 GB Pico VFI mode.", "red"
    if row.get("ambiguous"):
        return f"{row.get('ambiguous_note') or 'Slot identity ambiguous'}; press [I] Driverless Intake first.", "yellow"
    ws = row.get("ws") or {}
    pend = ws.get("pending_cold_verify")
    if pend:
        if isinstance(pend, dict) and pend.get("kind") == "rir":
            return "RIR COLD CYCLE OWED: perform S5/AC cold cycle ([C]) then Stage 1 [I] Intake (or Stage 2 [I]) so DSOV=0 latches.", "yellow"
        return "COLD VERIFY OWED: perform S5/AC cold cycle ([C]) then Stage 4 [V] VerifyCold before flashing.", "yellow"
    stale_after_flash = _is_intake_stale_after_vbios_flash(ws)
    if st.stage == 1:
        if not row.get("ecid"):
            return "Press [I] Driverless Intake (or [P] LivePeek if nvidia is loaded) to dump 512+8 fuse rows.", "cyan"
        if stale_after_flash:
            return "VBIOS FLASHED: after cold cycle, press [I] Intake before Stage 5 [I]/[K] InfoROM and Stage 3 [2] Pass 2.", "yellow"
        if st._is_cached_row(row):
            return "CACHED record (unverified this session): press [I] Intake (or Stage 4 [V] VerifyCold after a cold cycle).", "yellow"
        if row.get("dsov") == 1 and row.get("device_id") == 0x2082:
            return "DSOV=1 (locked): press [Enter] for Stage 2 Software RIR Unlock (NO Pico required).", "green"
        if row.get("stage") == "PASS1_VERIFIED_NEEDS_FLASH":
            return "Pass 1 verified: press [5] for Stage 5 HPE A100-PCIE-40GB VBIOS Flash.", "green"
        return "DSOV=0 (open): press [Enter] to skip RIR and go straight to Stage 3 TPC & Plan.", "green"
    if st.stage == 2:
        if st._is_cached_row(row):
            return "CACHED record (unverified this session): press [I] Intake (or Stage 4 [V] VerifyCold after a cold cycle).", "yellow"
        if row.get("dsov") == 0:
            return "DSOV=0 already unlocked! Press [Enter] for Stage 3: TPC Matrix & Strict-Order Plan.", "green"
        return "Run [D] DryRun, then [B] BurnRIR (software RIR, NO Pico), then [C] ColdCycle + Stage 1 [I] Intake.", "cyan"
    if st.stage == 3:
        if stale_after_flash:
            return "STALE INTAKE after VBIOS flash: press Stage 1 [I] Intake on the cold boot before building [2] Pass 2.", "yellow"
        if st.active_plan and st.active_plan.get("ecid") == row.get("ecid"):
            return "Plan verified & matches toggles! Press [Enter] for Stage 4: Dry-Run & Burn OTP.", "green"
        if st.opt_disable_only:
            return "Disable-Only ON: press [1] to build a --disable-only split plan (or [X] to turn off).", "cyan"
        return "Optionally edit [M] 8x8 TPC Matrix, then build [1] Pass 1 (FF+DEVID) or [2] Pass 2 (Cols).", "cyan"
    if st.stage == 4:
        return "Run [D] DryRun first, then [B] BurnOTP (interactive TTY confirm), [C] ColdCycle, [V] VerifyCold.", "cyan"
    if st.stage == 5:
        if stale_after_flash:
            return "VBIOS flashed: cold-cycle ([C]), run Stage 1 [I] Intake, then [I]/[K] InfoROM (EEN OFF) before Pass 2.", "yellow"
        if not st.rom_path:
            return "Press [R] to set HPE A100-PCIE-40GB ROM path (92.00.90.00.08), then [P] Preflight.", "yellow"
        return "Run [P] Preflight + [G] Bridge, then [D] DryFlash -> [F] Flash -> [C] ColdCycle -> Stage 1 [I] Intake -> [I]/[K] InfoROM.", "cyan"
    return "Run [U] Full Qualification (or [S] SMCheck / [V] VRAMStress / [B] Blackbox) with nvidia loaded.", "cyan"


def _draw_10g_ui(scr, st: TenGBUIState, col: dict[str, int]) -> None:
    scr.erase()
    h, w = scr.getmaxyx()
    row = st.selected_row()
    bdf_lbl = row["bdf"] if row else "none"
    sku_lbl = row["device_hex"] if row else "-"

    left_hdr = f" CiMP 10GB AIO | {st.host_label()} | {bdf_lbl} ({sku_lbl}) | NO PICO (Software RIR)"
    right_hdr = "Phase 3 Unified TUI "
    pad = max(1, w - len(left_hdr) - len(right_hdr))
    _safe_add(scr, 0, 0, left_hdr + (" " * pad) + right_hdr, col["bar"], w)

    short_names = {1: "Int", 2: "RIR", 3: "Plan", 4: "Burn", 5: "A100", 6: "Diag"}
    compact = w < 98
    x = 1
    for num, name in STAGES_10G:
        tok = f"[{num}:{short_names[num] if compact else name}]"
        attr = col["stage_act"] if st.stage == num else col["dim"]
        _safe_add(scr, 1, x, tok, attr)
        x += len(tok) + (0 if compact else 1)
        if num < len(STAGES_10G):
            _safe_add(scr, 1, x, ">", col["dim"])
            x += 1 if compact else 2
    _safe_add(scr, 2, 0, "-" * max(0, w - 1), col["dim"])

    top = 3
    bot = max(top + 4, h - 4)
    wide = w >= 104
    split = int(w * 0.54) if wide else w
    lw = max(24, split - 3)

    y = top
    if st.stage == 1:
        _safe_add(scr, y, 2, "STAGE 1: AUTO-DETECT & 10 GB INTAKE", col["cyan"], lw)
        y += 1
        drv_col = col["green"] if st.driver_ok else col["yellow"]
        _safe_add(scr, y, 2, f"Driver: {st.driver_detail}", drv_col, lw)
        y += 1
        cls_col = col["green"] if st.classification["mode"] == "10g" else (col["yellow"] if st.classification["mode"] == "mixed" else col["dim"])
        _safe_add(scr, y, 2, st.classification["summary"], cls_col, lw)
        y += 2
        _safe_add(scr, y, 2, "Detected & Workspace GA100 Cards ([Up/Dn] select):", col["title"], lw)
        y += 1
        if not st.rows:
            _safe_add(scr, y, 4, "(no GA100 cards found; check SSH/PCI or press [8] 8GB Mode)", col["dim"], lw - 2)
            y += 1
        else:
            for idx, r in enumerate(st.rows):
                if y > bot - 2:
                    break
                mark = ">" if idx == st.selected_idx else " "
                dsov_s = "-" if r.get("dsov") is None else f"DSOV={r['dsov']}"
                sm_s = f"{r['sms_now']}->{r['sms_ceiling']}SM" if r.get("sms_now") is not None else "no-intake"
                pico_s = "PICO!" if r.get("pico_required") else ("NO-PICO" if r.get("family") == "10g" else "8G-A100")
                line = f"{mark} {r['bdf']} {r['device_hex']} {pico_s:<7} {dsov_s:<6} {sm_s:<10} {r.get('stage', '')}"
                attr = curses.A_REVERSE if idx == st.selected_idx else (col["red"] if r.get("family") == "8g" else 0)
                _safe_add(scr, y, 2, line, attr, lw)
                y += 1
                if idx == st.selected_idx and y <= bot - 1:
                    _is_c = st._is_cached_row(r)
                    _cached = " [cached: run [I] to verify seated card]" if _is_c else ""
                    sub = r.get("ambiguous_note") or f"ECID: {r.get('ecid') or '(run [I] Intake)'}{_cached} | {r['unlock_summary']}"
                    _safe_add(scr, y, 5, sub, col["yellow"] if (r.get("ambiguous") or _is_c) else col["dim"], lw - 3)
                    y += 1

    elif st.stage == 2:
        _safe_add(scr, y, 2, "STAGE 2: SOFTWARE RIR DSOV UNLOCK (NO PICO)", col["cyan"], lw)
        y += 1
        _safe_add(scr, y, 2, "10 GB (0x2082) unlocks DSOV via gpu_unlock.ko + RIR row 0 (0x00950015).", col["dim"], lw)
        y += 2
        if row:
            _safe_add(scr, y, 2, f"Card:   {row['bdf']}  {row['device_hex']} ({row['sku_name']})", col["title"], lw)
            y += 1
            dsov = row.get("dsov")
            if st._is_cached_row(row):
                d_txt = f"{dsov} (CACHED - run [I] Intake to verify seated card before planning/burning)"
                d_col = col["yellow"]
            elif dsov == 0:
                d_txt = "0 (UNLOCKED - ready for Stage 3)"
                d_col = col["green"]
            elif dsov == 1:
                d_txt = "1 (LOCKED - needs RIR)"
                d_col = col["yellow"]
            else:
                d_txt = "unknown (run [I])"
                d_col = col["yellow"]
            _safe_add(scr, y, 2, f"DSOV:   {d_txt}", d_col, lw)
            y += 1
            if row.get("family") == "8g":
                _safe_add(scr, y + 1, 2, "REFUSED: 8 GB (0x20C2) RIR is spent! Press [8] for Pico VFI.", col["red"] | curses.A_REVERSE, lw)
                y += 2
            else:
                y += 1
                _safe_add(scr, y, 2, "1. [O] Open BAR0 PLMs via gpu_unlock.ko (prompts OPENPLM)", 0, lw)
                y += 1
                _safe_add(scr, y, 2, "2. [D] Dry-Run RIR check  |  [B] Burn RIR DSOV (TTY confirm)", 0, lw)
                y += 1
                _safe_add(scr, y, 2, "3. [C] Full S5/AC Cold Power Cycle -> [I] Re-Intake (DSOV=0)", 0, lw)
                y += 1

    elif st.stage == 3:
        _safe_add(scr, y, 2, "STAGE 3: 8x8 TPC MATRIX & STRICT-ORDER PLAN", col["cyan"], lw)
        y += 1
        if row:
            ws = row.get("ws") or {}
            _safe_add(scr, y, 2, f"Card:   {row['bdf']}  ECID: {row.get('ecid') or '(run Stage 1 [I])'}", col["title"], lw)
            y += 1
            _safe_add(scr, y, 2, f"SMs:    {row.get('sms_now')} -> {row.get('sms_ceiling')}  ECC(1,1)={row.get('ecc_locked_11')}  48G-cand={row.get('candidate_48g')}", 0, lw)
            y += 1
            mg = ws.get("manual_exclude_gpcs") or []
            mt = ws.get("manual_exclude_tpcs") or []
            _safe_add(scr, y, 2, f"Excl:   GPCs={mg}  TPCs={mt}  ([M] open curses matrix)", col["yellow"] if (mg or mt) else col["dim"], lw)
            y += 2
            _safe_add(scr, y, 2, "Pass-1 Option Toggles (changing any toggle clears active plan):", col["title"], lw)
            y += 1
            _safe_add(scr, y, 4, f"[F] 48 GiB (--48g):       {'ON' if st.opt_48g else 'OFF'} (clean FBP_DEF=0x000 only)", 0, lw - 2)
            y += 1
            _safe_add(scr, y, 4, f"[N] NVLink (--nvlink):    {'ON' if st.opt_nvlink else 'OFF'}", 0, lw - 2)
            y += 1
            _safe_add(scr, y, 4, f"[G] MIG (--mig):          {'ON' if st.opt_mig else 'OFF'}", 0, lw - 2)
            y += 1
            _safe_add(scr, y, 4, f"[E] Media (NVDEC/JPG):    {'ON' if st.opt_media else 'OFF'}", 0, lw - 2)
            y += 1
            _safe_add(scr, y, 4, f"[X] Disable-Only split:   {'ON (key [1] builds --disable-only)' if st.opt_disable_only else 'OFF'}", 0, lw - 2)
            y += 2
            build_lbl = (
                "Build: [1] Disable-Only Plan (--disable-only, 0 cols)  [2] Pass 2 (Cols)"
                if st.opt_disable_only
                else "Build: [1] Pass 1 (FF + DEVID=0x20F1, 0 cols)  [2] Pass 2 (Cols)"
            )
            _safe_add(scr, y, 2, build_lbl, col["green"], lw)
            y += 1

    elif st.stage == 4:
        _safe_add(scr, y, 2, "STAGE 4: BURN OTP & COLD-BOOT VERIFY", col["cyan"], lw)
        y += 1
        if row:
            ws = row.get("ws") or {}
            _safe_add(scr, y, 2, f"Card:    {row['bdf']}  ECID: {row.get('ecid') or '-'}", col["title"], lw)
            y += 1
            ap = st.active_plan
            if ap and ap.get("ecid") == row.get("ecid"):
                p_lbl = "Disable-Only" if (ap.get("disable_only") or ap.get("plan_kind") == "disable_only") else f"Pass {ap['pass_num']}"
                _safe_add(scr, y, 2, f"Plan:    {p_lbl} ({ap['ff_count']} FF, {ap['col_pending']} col) sha={ap.get('sha256', '')[:12]}", col["green"], lw)
            else:
                _safe_add(scr, y, 2, "Plan:    (none armed - build in Stage 3)", col["yellow"], lw)
            y += 1
            p1_ok = bool(ws.get("pass1_receipt"))
            hold_s = "YES" if ws.get("partial_hold") else "NO"
            bip_s = "YES" if ws.get("burn_in_progress") else "NO"
            pend_s = "YES" if ws.get("pending_cold_verify") else "NO"
            g_col = col["red"] if (ws.get("partial_hold") or ws.get("burn_in_progress")) else 0
            tnt_s = "  TAINT!" if st.host_taint else ""
            ec_s = "  EXCL-CORRUPT!" if ws.get("exclusions_corrupt") else ""
            _safe_add(scr, y, 2, f"Gates:   Pass1={p1_ok}  VerifyOwed={pend_s}  Hold={hold_s}  InProg={bip_s}{tnt_s}{ec_s}", g_col, lw)
            y += 2
            _safe_add(scr, y, 2, "1. [D] Dry-Run Burn (live 512-row rebuild + sim check)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "2. [B] Execute OTP Burn (shows plan options; TTY confirm)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "3. [C] Full S5/AC Cold Cycle (refused if Hold/InProg active)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "4. [V] Cold-Boot Verify (clears gate + mints Pass-1 receipt)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "   [H] Inspect / Clear Partial-Burn Hold", col["dim"], lw)
            y += 1

    elif st.stage == 5:
        _safe_add(scr, y, 2, "STAGE 5: HPE A100-PCIE-40GB VBIOS & INFOROM", col["cyan"], lw)
        y += 1
        if row:
            _safe_add(scr, y, 2, f"Card:    {row['bdf']}  PCI={row['device_hex']} ({row['sku_name']})", col["title"], lw)
            y += 1
            rom_disp = f"{st.rom_path} (auto)" if (st.rom_path and st._rom_auto_discovered) else (st.rom_path or "(unset - press [R] to set 92.00.90.00.08 ROM)")
            _safe_add(scr, y, 2, f"ROM:     {rom_disp}", col["green"] if st.rom_path else col["yellow"], lw)
            y += 1
            ws5 = row.get("ws") or {}
            card_een_on = ((ws5.get("last_inforom") or {}).get("een_enabled_after") is True)
            if st.inforom_enable_ecc:
                ifr_line = "InfoROM: EEN=ON (Pass 2, --enable-ecc) ([E] cycle)"
                ifr_col = 0
            elif st.inforom_disable_ecc:
                ifr_line = "InfoROM: DISABLE (--disable-ecc) - ECC is ON now, this will turn it OFF ([E] cycle)"
                ifr_col = col["red"]
            elif card_een_on:
                ifr_line = "InfoROM: OFF (--no-ecc; ECC is ON now, [K] refuses unless [E] ON or DISABLE)"
                ifr_col = col["yellow"]
            else:
                ifr_line = "InfoROM: EEN=OFF (Pass 1 IMG sync, --no-ecc) ([E] cycle)"
                ifr_col = 0
            _safe_add(scr, y, 2, ifr_line, ifr_col, lw)
            y += 2
            _safe_add(scr, y, 2, "1. [P] Preflight (PCIR, MMIO64, bridge, nvflashk BDF)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "2. [G] Bridge Inspect  |  [W] Repair  |  [L] Restore LnkCtl2", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "3. [D] Flash Dry-Run   |  [F] Flash VBIOS (TTY confirm)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "4. [I] InfoROM Dry-Run |  [K] Provision InfoROM (TTY confirm)", 0, lw)
            y += 1

    elif st.stage == 6:
        _safe_add(scr, y, 2, "STAGE 6: POST-CONVERSION QUALIFICATION (DIAG)", col["cyan"], lw)
        y += 1
        if row:
            _safe_add(scr, y, 2, f"Card:   {row['bdf']}  {row['device_hex']} ({row['sku_name']})", col["title"], lw)
            y += 1
            _safe_add(scr, y, 2, f"Driver: {st.driver_detail} (SM/VRAM/Qualify require nvidia loaded)", col["green"] if not st.driver_ok else col["yellow"], lw)
            y += 2
            _safe_add(scr, y, 2, "[U] Full Qualify (SM/BF16, idle leakage, PCIe, AER, VRAM)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "[S] SM Silicon Check (per-SM IMC/SMEM/FP64/BF16 WMMA)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "[V] VRAM/CE Stress (full VRAM patterns + H2D/D2H CE)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "[B] Blackbox InfoROM Decode (BBX/EEN/ECC/RPR/IMG)", 0, lw)
            y += 1
            _safe_add(scr, y, 2, "[I] Refresh Host & Workspace State", col["dim"], lw)
            y += 1

    if wide:
        for vy in range(top, bot + 1):
            _safe_add(scr, vy, split, "|", col["dim"])
        rx, rw = split + 2, w - split - 3
        ry = top
    else:
        rx, rw = 2, w - 4
        ry = max(y + 1, (top + bot) // 2)
    _safe_add(scr, ry, rx, st.output_title, col["title"], rw)
    ry += 1
    max_out = max(0, bot - ry + 1)
    shown = st.output_lines[-max_out:] if max_out else []
    for ln in shown:
        if ry > bot:
            break
        _safe_add(scr, ry, rx, ln, 0, rw)
        ry += 1

    nxt_txt, nxt_col = _next_guidance(st)
    _safe_add(scr, h - 3, 2, "NEXT:   " + nxt_txt, col.get(nxt_col, 0), w - 3)
    _safe_add(scr, h - 2, 2, "STATUS: " + st.status_msg, col.get(st.status_color, 0), w - 3)
    hk = HOTKEYS_10G.get(st.stage, "[1-6]Stage [8]8GBMode [?]Help [Q]Quit")
    _safe_add(scr, h - 1, 0, (" " + hk).ljust(max(0, w - 1)), curses.A_REVERSE, w - 1)
    scr.refresh()


def _stdin_hung_up(scr=None, st: TenGBUIState | None = None, *, was_tty: bool = False) -> bool:
    """Return True on SIGHUP/SIGTERM or if stdin FD reports POLLHUP/POLLERR/POLLNVAL or TTY EIO."""
    if st is not None and getattr(st, "_terminated_signal", False):
        return True
    real_scr = _is_real_curses_window(scr) if scr is not None else False
    st_was_tty = bool(st is not None and getattr(st, "_was_tty", False))
    check_tty = bool(was_tty or st_was_tty or real_scr)
    if check_tty and _ACTIVE_TERMINATED:
        return True
    if not check_tty:
        return False
    try:
        fd = sys.stdin.fileno()
    except Exception:
        return check_tty
    if fd < 0:
        return check_tty
    try:
        p = select.poll()
        p.register(fd, select.POLLHUP | select.POLLERR | select.POLLNVAL)
        ev = p.poll(0)
        if ev and (ev[0][1] & (select.POLLHUP | select.POLLERR | select.POLLNVAL)):
            return True
    except Exception:
        return check_tty
    if check_tty:
        try:
            if not os.isatty(fd):
                return True
            termios.tcgetattr(fd)
        except (OSError, termios.error, ValueError):
            return True
    return False


def _curses_10g_main(scr, st: TenGBUIState) -> Any:
    global _ACTIVE_TERMINATED
    real_scr = _is_real_curses_window(scr)
    if real_scr and _stdin_is_live_tty():
        st._was_tty = True
    prev_hup = None
    prev_term = None
    prev_active = _ACTIVE_TERMINATED
    if not getattr(st, "_terminated_signal", False):
        _ACTIVE_TERMINATED = False
    install_here = (real_scr or getattr(st, "_was_tty", False)) and not getattr(st, "_sig_installed", False)
    if install_here:
        def _on_term(_signum: int, _frame: Any) -> None:
            global _ACTIVE_TERMINATED
            _ACTIVE_TERMINATED = True
            st._terminated_signal = True

        try:
            prev_hup = signal.signal(signal.SIGHUP, _on_term)
            prev_term = signal.signal(signal.SIGTERM, _on_term)
        except (ValueError, OSError):
            pass
    try:
        return _curses_10g_loop(scr, st, real_scr)
    except curses.error:
        if _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return 0
        raise
    except OSError as exc:
        if _is_tty_hangup_error(exc, scr, st):
            st._terminated_signal = True
            return 0
        raise
    finally:
        if install_here:
            if prev_hup is not None:
                try:
                    signal.signal(signal.SIGHUP, prev_hup)
                except (ValueError, OSError):
                    pass
            if prev_term is not None:
                try:
                    signal.signal(signal.SIGTERM, prev_term)
                except (ValueError, OSError):
                    pass
        if not getattr(st, "_sig_installed", False):
            _ACTIVE_TERMINATED = prev_active


def _curses_10g_loop(scr, st: TenGBUIState, real_scr: bool) -> Any:
    try:
        curses.curs_set(0)
    except (curses.error, OSError):
        pass
    scr.keypad(True)
    # Reset any timeout left on the shared stdscr by the 8 GB curses loop (cimp_ui sets 1000ms).
    if hasattr(scr, "timeout"):
        scr.timeout(250)
    col = _init_colors()
    st.refresh_state()

    fast_err = 0
    while True:
        if st._terminated_signal or _stdin_hung_up(scr=scr, st=st):
            st._terminated_signal = True
            return 0
        try:
            _draw_10g_ui(scr, st, col)
            t0 = time.monotonic()
            ch = scr.getch()
            dt = time.monotonic() - t0
        except KeyboardInterrupt:
            st.log("Ctrl-C pressed; press [Q] to exit safely.", "yellow")
            continue
        except curses.error:
            st._terminated_signal = True
            return 0
        except OSError as exc:
            if not _is_tty_hangup_error(exc, scr, st):
                raise
            st._terminated_signal = True
            return 0
        if st._terminated_signal:
            return 0
        if ch == 3:
            st.log("Ctrl-C pressed; press [Q] to exit safely.", "yellow")
            continue
        if ch == -1:
            if _stdin_hung_up(scr=scr, st=st) or getattr(scr, "_eof_on_minus1", False):
                st._terminated_signal = True
                return 0
            if real_scr or getattr(st, "_was_tty", False):
                if dt < 0.05:
                    fast_err += 1
                    if fast_err >= 8:
                        st._terminated_signal = True
                        return 0
                else:
                    fast_err = 0
            continue
        fast_err = 0
        if ch == curses.KEY_RESIZE:
            continue
        if ch in (ord("q"), ord("Q")):
            return 0
        if ch == ord("?"):
            _draw_help_overlay(scr, st, col)
            continue
        if ch == ord("!"):
            _draw_doctor_overlay(scr, st, col)
            if st._terminated_signal or _stdin_hung_up(scr=scr, st=st):
                break
            continue
        if ch == ord("8"):
            return SWITCH_TO_8G
        if ch in (curses.KEY_BACKSPACE, 127, 8, curses.KEY_LEFT) and st.stage > 1:
            st.stage -= 1
            continue
        if ord("1") <= ch <= ord("6") and not (st.stage == 3 and ch in (ord("1"), ord("2"))):
            st.stage = ch - ord("0")
            continue

        if st.stage == 1:
            if ch in (curses.KEY_UP, ord("k")):
                st.select_index(st.selected_idx - 1)
            elif ch in (curses.KEY_DOWN, ord("j")):
                st.select_index(st.selected_idx + 1)
            elif ch in (ord("i"), ord("I")):
                st.log("Running driverless 512+8-row intake...", "cyan")
                _draw_10g_ui(scr, st, col)
                st.action_intake(live_peek=False)
            elif ch in (ord("p"), ord("P")):
                st.log("Running /dev/gpcprobe live peek...", "cyan")
                _draw_10g_ui(scr, st, col)
                st.action_intake(live_peek=True)
            elif ch in (ord("s"), ord("S")):
                st.action_probe48g_screen()
            elif ch in (ord("v"), ord("V")):
                ans = _prompt_line(scr, col, "48 GiB Volatile Probe", "Type DRY for dry-run or EXEC for live volatile probe (0 OTP writes)", "DRY", st=st)
                if ans is not None:
                    st.action_probe48g_run(scr, execute=(ans.upper() == "EXEC"))
            elif ch in (10, 13, curses.KEY_ENTER):
                row = st.selected_row()
                if row and row.get("family") == "8g":
                    st.log("Selected card is 8 GB (0x20C2/0x20B5); press [8] for 8 GB Pico VFI mode.", "red")
                elif row and row.get("ambiguous"):
                    st.log("Slot identity ambiguous; run [I] Intake first.", "yellow")
                elif row and row.get("dsov") == 0 and not st._is_cached_row(row):
                    st.stage = 3
                else:
                    st.stage = 2

        elif st.stage == 2:
            if ch in (ord("o"), ord("O")):
                ans = _prompt_line(scr, col, "Open BAR0 PLMs (gpu_unlock.ko)", "Type OPENPLM to load/unload gpu_unlock.ko on stock 0x2082", "", st=st)
                if ans == "OPENPLM":
                    st.action_rir_open_plm(scr)
                else:
                    st.log("Open PLM cancelled.", "yellow")
            elif ch in (ord("d"), ord("D")):
                st.action_rir_burn(scr, execute=False)
            elif ch in (ord("b"), ord("B")):
                st.action_rir_burn(scr, execute=True)
            elif ch in (ord("c"), ord("C")):
                st.action_cold_cycle(scr)
            elif ch in (ord("i"), ord("I")):
                st.action_intake(live_peek=False)
            elif ch in (10, 13, curses.KEY_ENTER):
                st.stage = 3

        elif st.stage == 3:
            if ch in (ord("m"), ord("M")):
                st.action_tpc_matrix(scr)
            elif ch == ord("1"):
                st.action_plan(1)
            elif ch == ord("2"):
                st.action_plan(2)
            elif ch in (ord("f"), ord("F")):
                st.toggle_plan_option("opt_48g", "--48g")
            elif ch in (ord("n"), ord("N")):
                st.toggle_plan_option("opt_nvlink", "--nvlink")
            elif ch in (ord("g"), ord("G")):
                st.toggle_plan_option("opt_mig", "--mig")
            elif ch in (ord("e"), ord("E")):
                st.toggle_plan_option("opt_media", "--nvdec/--nvjpg-ofa")
            elif ch in (ord("x"), ord("X")):
                st.toggle_plan_option("opt_disable_only", "--disable-only")
            elif ch in (10, 13, curses.KEY_ENTER):
                st.stage = 4

        elif st.stage == 4:
            if ch in (ord("d"), ord("D")):
                st.action_burn(scr, execute=False)
            elif ch in (ord("b"), ord("B")):
                st.action_burn(scr, execute=True)
            elif ch in (ord("c"), ord("C")):
                st.action_cold_cycle(scr)
            elif ch in (ord("v"), ord("V")):
                st.action_verify_cold()
            elif ch in (ord("h"), ord("H")):
                ans = _prompt_line(scr, col, "ECID Partial-Burn Hold", "Type SHOW to inspect or CLEAR to run interactive clear-hold", "SHOW", st=st)
                if ans is not None:
                    if ans.upper() == "CLEAR":
                        rsn = _prompt_line(scr, col, "Clear-Hold Audit Reason", "Enter specific justification after inspecting journal (>= 4 chars)", "", st=st)
                        if rsn is not None:
                            st.action_clear_hold(scr, execute=True, reason=rsn)
                    else:
                        st.action_clear_hold(scr, execute=False)
            elif ch in (10, 13, curses.KEY_ENTER):
                st.stage = 5

        elif st.stage == 5:
            if ch in (ord("r"), ord("R")):
                ans = _prompt_line(scr, col, "HPE A100-PCIE-40GB ROM Path", "Path to signed 92.00.90.00.08 ROM", st.rom_path, st=st)
                if ans is not None:
                    ok_r, val = _validate_rom_path(ans)
                    if ok_r:
                        st.rom_path = val
                        st._rom_auto_discovered = False
                        st.log(f"ROM set: {val}", "green")
                    else:
                        st.log(f"Invalid ROM path: {val}", "red")
            elif ch in (ord("e"), ord("E")):
                st.cycle_inforom_ecc_mode()
            elif ch in (ord("p"), ord("P")):
                st.action_a100_preflight()
            elif ch in (ord("g"), ord("G")):
                st.action_a100_bridge(scr, mode="inspect")
            elif ch in (ord("w"), ord("W")):
                ans = _prompt_line(scr, col, "Clamp/Repair PCIe Bridge", "Type REPAIR to write upstream bridge registers for nvflashk", "", st=st)
                if ans == "REPAIR":
                    st.action_a100_bridge(scr, mode="repair")
                else:
                    st.log("Bridge repair cancelled.", "yellow")
            elif ch in (ord("l"), ord("L")):
                ans = _prompt_line(scr, col, "Restore PCIe Bridge LnkCtl2", "Type RESTORE to restore saved upstream LnkCtl2 speed", "", st=st)
                if ans == "RESTORE":
                    st.action_a100_bridge(scr, mode="restore")
                else:
                    st.log("Bridge restore cancelled.", "yellow")
            elif ch in (ord("d"), ord("D")):
                idx_d = None
                if len(st.classification.get("cards") or []) > 1:
                    raw_d = _prompt_line(scr, col, "Multi-Card Dry-Run Index", "Multiple GA100s seated: enter verified nvflashk --index N", "", st=st)
                    if raw_d is None:
                        st.log("Multi-card dry-run cancelled.", "yellow")
                        continue
                    try:
                        idx_d = int(raw_d)
                    except ValueError:
                        st.log(f"Invalid adapter index {raw_d!r}.", "red")
                        continue
                st.action_a100_flash(scr, execute=False, adapter_index=idx_d)
            elif ch in (ord("f"), ord("F")):
                idx_override = None
                if len(st.classification.get("cards") or []) > 1:
                    raw_idx = _prompt_line(scr, col, "Multi-Card Flash Index", "Multiple GA100s seated: enter verified nvflashk --index N", "", st=st)
                    if raw_idx is None:
                        st.log("Multi-card flash cancelled.", "yellow")
                        continue
                    try:
                        idx_override = int(raw_idx)
                    except ValueError:
                        st.log(f"Invalid adapter index {raw_idx!r}.", "red")
                        continue
                st.action_a100_flash(scr, execute=True, adapter_index=idx_override)
            elif ch in (ord("i"), ord("I")):
                st.action_a100_inforom(scr, execute=False)
            elif ch in (ord("k"), ord("K")):
                st.action_a100_inforom(scr, execute=True)
            elif ch in (10, 13, curses.KEY_ENTER):
                st.stage = 6

        elif st.stage == 6:
            if ch in (ord("u"), ord("U")):
                st.log("Running full `cimp diag qualify` (may take 30-90s+)...", "cyan")
                _draw_10g_ui(scr, st, col)
                st.action_diag("qualify")
            elif ch in (ord("s"), ord("S")):
                st.action_diag("sm-check")
            elif ch in (ord("v"), ord("V")):
                st.action_diag("vram-stress")
            elif ch in (ord("b"), ord("B")):
                st.action_diag("blackbox")
            elif ch in (ord("i"), ord("I")):
                st.refresh_state()
                if st.last_refresh_ok:
                    st.log("Refreshed host & workspace state.", "green")


def print_10g_summary(st: TenGBUIState) -> int:
    """Headless non-interactive summary for `./cimp start --mode 10g --summary`."""
    ok = st.refresh_state()
    if not ok:
        print(f"ERROR: {st.last_refresh_error}", file=sys.stderr)
        return 1
    print(f"CiMP 10 GB Software AIO Summary ({st.host_label()}, NO Pico required)")
    print(f"Driver:   {st.driver_detail}")
    print(f"Detected: {st.classification['summary']}")
    if not st.rows:
        print("Cards:    (none detected on PCI bus or saved in workspace)")
    else:
        print("Cards:")
        for r in st.rows:
            dsov_s = "-" if r.get("dsov") is None else f"DSOV={r['dsov']}"
            ec = r.get("ecid") or ("AMBIGUOUS" if r.get("ambiguous") else "no-intake")
            print(f"  {r['bdf']}  {r['device_hex']} ({r['sku_name']})  {dsov_s}  ECID={ec}  -> {r['unlock_summary']}")
    blockers = st.bench_hold_blockers()
    if blockers:
        print("WARNING:  DO NOT COLD-BOOT! Active hold / burn-in-progress: " + ", ".join(f"{e} ({k})" for e, k in blockers))
    print("Workflow: [1:Intake] > [2:RIR Unlock] > [3:TPC & Plan] > [4:Burn OTP] > [5:A100 Flash] > [6:Verify & Diag]")
    return 0


def run_10g_tui(
    *,
    cimp_mod=None,
    profile: str = "",
    eff: dict[str, Any] | None = None,
    cards_cfg: dict[str, Any] | None = None,
    session_sshpass: str = "",
    state_dir: str = "",
    target_mode: str = "auto",
    summary: bool = False,
    start_stage: int = 1,
    sysfs_root: Path | str = Path("/sys/bus/pci/devices"),
    modules_path: Path | str = Path("/proc/modules"),
) -> Any:
    st = TenGBUIState(
        cimp_mod=cimp_mod,
        profile=profile,
        eff=eff,
        cards_cfg=cards_cfg,
        session_sshpass=session_sshpass,
        state_dir=state_dir,
        target_mode=target_mode,
        sysfs_root=sysfs_root,
        modules_path=modules_path,
    )
    st.stage = max(1, min(6, int(start_stage or 1)))
    if summary or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return print_10g_summary(st)
    os.environ.setdefault("ESCDELAY", "25")
    prev_hup = None
    prev_term = None

    global _ACTIVE_TERMINATED
    _ACTIVE_TERMINATED = False
    st._terminated_signal = False
    st._was_tty = _stdin_is_live_tty()

    def _on_term(_signum: int, _frame: Any) -> None:
        global _ACTIVE_TERMINATED
        _ACTIVE_TERMINATED = True
        st._terminated_signal = True

    try:
        prev_hup = signal.signal(signal.SIGHUP, _on_term)
        prev_term = signal.signal(signal.SIGTERM, _on_term)
        st._sig_installed = True
    except (ValueError, OSError):
        pass

    stdscr = None
    curses_init_err: curses.error | None = None
    try:
        stdscr = curses.initscr()
        try:
            curses.noecho()
            curses.cbreak()
            stdscr.keypad(True)
        except (curses.error, OSError):
            pass
        try:
            curses.start_color()
        except (curses.error, OSError):
            pass
        return _curses_10g_main(stdscr, st)
    except curses.error as exc:
        if _stdin_hung_up(scr=stdscr, st=st):
            st._terminated_signal = True
            return 0
        if stdscr is None:
            curses_init_err = exc
        else:
            raise
    except OSError as exc:
        if _is_tty_hangup_error(exc, stdscr, st):
            st._terminated_signal = True
            return 0
        raise
    finally:
        if stdscr is not None:
            for fn in (
                lambda: stdscr.keypad(False),
                curses.echo,
                curses.nocbreak,
                curses.endwin,
            ):
                try:
                    fn()
                except (curses.error, OSError):
                    pass
        st._sig_installed = False
        _ACTIVE_TERMINATED = False
        if prev_hup is not None:
            try:
                signal.signal(signal.SIGHUP, prev_hup)
            except (ValueError, OSError):
                pass
        if prev_term is not None:
            try:
                signal.signal(signal.SIGTERM, prev_term)
            except (ValueError, OSError):
                pass
    if curses_init_err is not None:
        print(
            "ERROR: curses failed to initialize (%s). Set TERM=xterm-256color, or use ./cimp start --summary."
            % curses_init_err,
            file=sys.stderr,
        )
        return 1
