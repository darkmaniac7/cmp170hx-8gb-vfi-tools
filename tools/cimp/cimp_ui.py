"""CiMP AIO single-screen terminal UI (`cimp start` / `cimp ui`). Standard library only (curses + ANSI).

Guided 7-stage console built on top of the SHA-256 pinned burner core (Green core groups plus opt-in MIG/media):
  1. Welcome & bench health check + live cold card read (`vfi_snap.py --rows`)
  2. Card X-Ray & interactive checkbox fuse selector (Green core ON + opt-in MIG/media OFF; Red locked)
  3. Plan lock, Python/Node cross-check, bench sync & Pre-Hunt verification brief (zero die IDs)
  4. Live Goldilocks auto-hunt dashboard (0x55/0x57/0x44/0x00 & DSOV compass, opt-in live temp, fan cue)
  5. Goldilocks HOLD re-verification, clean-tree/SHA check, dry-run arm-check & Pre-Burn verification brief
  6. Pretty interactive terminal burn screen (direct TTY `cimp burn run --step`, human GO per row)
  7. Cold power cycle (normal boot, boot_id-confirmed) & post-burn cold verification receipt

Safety invariants:
  - Never bypasses tools/burn/vfi_burn.py, ffcheck.py, fuseplan_export.js or vfi_snap.py.
  - Extended green groups (sys_pipe, nvdec, nvjpg_ofa) start OFF by default and require live snapshot registers
    plus explicit --allow-group opt-in; Red fuse groups are decoded read-only and cannot be burned here.
  - Hunts always run with NO_ON_HOLD=1 in their own session (stdin=DEVNULL); hitting Goldilocks holds
    and transitions to Stage 5, never auto-burns.
  - arm-check consumes the held window (Stage 6 stays locked until a boot_id-confirmed cold cycle + fresh hold).
  - Stage 6 hands the real TTY directly to `cimp burn run --step` (never pipes GO, never --yes).
  - Never prints die IDs (rows 8-15) or passwords.
"""
from __future__ import annotations

import argparse
import calendar
import curses
import errno
from datetime import datetime, timezone
import getpass
import glob
import hashlib
import inspect
import io
import json
import math
import os
import re
import select
import shutil
import socket
import signal
import subprocess
import sys
import tempfile
import termios
import textwrap
import time
from contextlib import contextmanager, redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)
BURN_DIR = os.path.join(TOOLS, "burn")
MEM_DIR = os.path.join(TOOLS, "mem")
HUNTER_DIR = os.path.join(TOOLS, "hunter")

for _d in (HERE, TOOLS, BURN_DIR, MEM_DIR, HUNTER_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import badblk_plan as bp  # noqa: E402
import hbm_topo as ht  # noqa: E402
import mem_runner as mr  # noqa: E402
import cimp_a100 as ca  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_media as cm  # noqa: E402
import cimp_pico as cpico  # noqa: E402
import cimp_update as cupd  # noqa: E402
import threading
import cimp_plan as cp  # noqa: E402
import ffcheck as fc  # noqa: E402
import ffmacro as fm  # noqa: E402
import adaptive_sampler as AS  # noqa: E402
import goldilocks_hunt as gh  # noqa: E402
import vfi_burn as vb  # noqa: E402

STAGES = (
    (1, "Welcome"),
    (2, "Fuses"),
    (3, "Brief"),
    (4, "Auto-Hunt"),
    (5, "Hold Gate"),
    (6, "Burn"),
    (7, "Verify"),
)

ADAPTIVE_SUBMODES = ("trough", "turbo", "fast3d", "slow", "overlap")

HUNT_MODES = (
    {
        "key": "adaptive",
        "label": "Adaptive Trough+Turbo (nvvdd ADC + Slow + Push3)",
        "desc": "Auto nvvdd trough calibration + Thompson/Push3 + Shot-2 warm-start.",
        "shot_cap": 350,
        "args": ["adaptive", "--mode", "trough", "--min-v", "338", "--max-v", "406", "--budget", "350"],
    },
    {
        "key": "slow",
        "label": "Slow Single-Dip (375 mV, s1=-47..-63, fast=0)",
        "desc": "Single-dip slow-slew scan (fast=0); gentle on card and VRM.",
        "shot_cap": 120,
        "args": ["slow", "--v", "375", "--s1-from", "-47", "--s1-to", "-63", "--s1-step", "4", "--reps", "3",
                 "--pw", "198", "--vr", "750"],
    },
    {
        "key": "train",
        "label": "Community Train (400..350 mV, 3x198 us)",
        "desc": "Manual 3-pulse shallow-to-deep ladder.",
        "shot_cap": 120,
        "args": ["train", "--from", "400", "--to", "350", "--reps", "4", "--pw", "198", "--vr", "750"],
    },
    {
        "key": "init",
        "label": "Init-Phase Scan (s1 -47..-97, fast=1)",
        "desc": "Manual init-phase release-edge scan (s1 -47..-97).",
        "shot_cap": 120,
        "args": ["init", "--reps", "3"],
    },
    {
        "key": "overlap",
        "label": "Push3 Overlap (381 mV, s1=-177, rise 0..17)",
        "desc": "Manual push3 release-edge overlap scan.",
        "shot_cap": 120,
        "args": ["overlap", "--v", "381", "--s1", "-177", "--rises=0,3,7,11,17", "--reps", "3"],
    },
    {
        "key": "watch",
        "label": "Watch Active Run (Read-Only Dashboard)",
        "desc": "Monitor existing runner logs without launching.",
        "shot_cap": 0,
        "args": [],
    },
)

OFFWAIT_POSTBURN_FLOOR_S = 45
OFFWAIT_CEILING_S = 600


# ------------------------------------------------------------------ general UI & formatting helpers

def _sanitize_single_line(text: str) -> str:
    """Collapse newlines/tabs into single spaces so multi-line errors never bleed across curses panes."""
    return re.sub(r"[\r\n\t]+", " ", str(text or "")).strip()


def _effective_offwait(eff: dict | None) -> int:
    """Return effective cycle.sh off-wait seconds (enforcing the 45s floor; >600s exceeds cycle.sh ceiling)."""
    try:
        raw = int((eff or {}).get("offwait") or OFFWAIT_POSTBURN_FLOOR_S)
    except (TypeError, ValueError):
        raw = OFFWAIT_POSTBURN_FLOOR_S
    return max(OFFWAIT_POSTBURN_FLOOR_S, raw)


def _offwait_info(eff: dict | None) -> tuple[int, bool, str]:
    """Return (effective_seconds, exceeds_ceiling, display_note) matching cycle.sh 45..600s bounds."""
    eff_off = _effective_offwait(eff)
    if eff_off > OFFWAIT_CEILING_S:
        return (
            eff_off,
            True,
            "WARNING: offwait=%ds exceeds cycle.sh %ds ceiling (cycle.sh will exit 2; fix via cimp config)"
            % (eff_off, OFFWAIT_CEILING_S),
        )
    return (
        eff_off,
        False,
        "%ds (45..%ds; 45s post-burn floor)" % (eff_off, OFFWAIT_CEILING_S),
    )


def _is_clean_partial_burn_rc(rc: int | None) -> bool:
    """True ONLY when the burn preceding PARTIAL exited cleanly (rc in 0, 2, 6)."""
    return isinstance(rc, int) and not isinstance(rc, bool) and rc in (vb.RC_OK, vb.RC_ABORTED, vb.RC_PARTIAL)


_CORRUPT_BURNSTATE_MSG = (
    "REFUSED: burnstate file is unreadable/corrupt; Stage 7 [C] cold-cycles the bench and "
    "salvages/sets verify_required (never delete bench-burnstate.json by hand)"
)


def _burn_rc_requires_verify(rc: int) -> bool:
    return bool(cp.burn_rc_requires_verify(rc))


def _call_with_supported_kwargs(fn, *args, **kwargs):
    """Call fn(*args, **filtered_kwargs), dropping kwargs not accepted by fn when fn lacks **kwargs."""
    if not kwargs:
        return fn(*args)
    target = getattr(fn, "side_effect", None)
    check_fn = target if callable(target) else (None if getattr(fn, "_mock_name", None) else fn)
    if check_fn is not None:
        try:
            sig = inspect.signature(check_fn)
            has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            if not has_kw:
                kwargs = {k: v for k, v in kwargs.items() if k in sig.parameters}
        except (TypeError, ValueError):
            pass
    return fn(*args, **kwargs)


def _is_raw_corrupt_vr(vr: dict | None) -> bool:
    """True only for raw unreadable burnstate sentinel {"corrupt": True} (NOT corrupt-recovered {"rc": "unknown", "corrupt": True})."""
    return isinstance(vr, dict) and bool(vr.get("corrupt")) and "rc" not in vr


class _NoConflictError(Exception):
    """Sentinel fallback when cp.BenchIdentityConflictError is not defined."""


def _conflict_exc_types(cimp_mod=None) -> tuple[type[BaseException], ...]:
    types: list[type[BaseException]] = []
    for mod in (cp, cimp_mod):
        cls = getattr(mod, "BenchIdentityConflictError", None) if mod is not None else None
        if isinstance(cls, type) and issubclass(cls, BaseException) and cls not in types:
            types.append(cls)
    return tuple(types) if types else (_NoConflictError,)


def _conflict_info_from_obj(obj, profile: str = "") -> dict | None:
    """Extract normalized bench identity conflict metadata from an exception or sentinel dict."""
    if obj is None:
        return None
    if isinstance(obj, BaseException):
        msg = str(getattr(obj, "message", "") or str(obj) or "conflicting bench profiles").strip()
        raw_profs = getattr(obj, "profiles", None) or getattr(obj, "conflict_profiles", None) or []
        raw_files = getattr(obj, "files", None) or getattr(obj, "conflict_files", None) or getattr(obj, "paths", None) or []
        raw_confs = getattr(obj, "conflicts", None) or ([msg] if msg else [])
        rebind = str(getattr(obj, "rebind_cmd", "") or "").strip()
    elif isinstance(obj, dict) and (obj.get("conflict") or str(obj.get("armed_boot_id") or "").strip() == "__conflict__"):
        raw_confs = list(obj.get("conflicts") or [])
        msg = str(obj.get("conflict") or ("; ".join(str(x) for x in raw_confs) if raw_confs else "") or "conflicting bench profiles").strip()
        raw_profs = obj.get("profiles") or obj.get("conflict_profiles") or []
        raw_files = obj.get("files") or obj.get("conflict_files") or obj.get("paths") or []
        rebind = str(obj.get("rebind_cmd") or "").strip()
    else:
        return None
    profs: list[str] = []
    for p in (raw_profs if isinstance(raw_profs, (list, tuple, set)) else [raw_profs]):
        s = str(p or "").strip()
        if s and s not in profs:
            profs.append(s)
    files: list[str] = []
    for f in (raw_files if isinstance(raw_files, (list, tuple, set)) else [raw_files]):
        s = str(f or "").strip()
        if s and s not in files:
            files.append(s)
    # Also extract profile/file hints mentioned in conflict text when structured lists are sparse
    for ctxt in (raw_confs if isinstance(raw_confs, (list, tuple)) else [msg]):
        cs = str(ctxt or "")
        # Quoted names only ("profile 'spare'"): an unquoted match would read prose such as "one profile per bench".
        for m in re.finditer(r"profile\s+['\"]([A-Za-z0-9._-]+)['\"]", cs):
            pn = m.group(1).strip()
            if pn and pn not in profs:
                profs.append(pn)
        for m in re.finditer(r"(/[^\s,;'\")]+(?:bench-burnstate\.json|config\.json|-burnstate\.json))", cs):
            fp = m.group(1).strip()
            if fp and fp not in files:
                files.append(fp)
    if profile and profile not in profs:
        profs.insert(0, profile)
    if not rebind:
        rebind = "./cimp burnstate rebind --profile %s" % (profile or "default")
    return {
        "msg": msg,
        "profiles": profs,
        "files": files,
        "conflicts": [str(x) for x in raw_confs if str(x or "").strip()] or ([msg] if msg else []),
        "rebind_cmd": rebind,
    }


def _one_profile_exit_cmds(msg: str) -> list[str]:
    """Owner commands printed in a one-profile-per-bench conflict (rebind cannot merge two profiles of one bench)."""
    txt = str(msg or "")
    if "one profile per physical bench" not in txt:
        return []
    out: list[str] = []
    for m in re.finditer(r"`(\./cimp --profile [^`]+ config [^`]+)`", txt):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def _is_conflict_sentinel(obj: dict | None) -> bool:
    """True when burnstate returned a bench identity conflict sentinel."""
    return isinstance(obj, dict) and (bool(obj.get("conflict")) or str(obj.get("armed_boot_id") or "").strip() == "__conflict__")


def _is_bad_sentinel_bid(bid: str) -> bool:
    return (bid or "").strip() in ("__corrupt__", "__conflict__", "__unsupported_format__")


def _profile_plans_dir(cimp_mod, profile: str) -> str:
    """Unified snapshot/plan save directory matching CLI (<profile_dir>/plans/)."""
    pbase = ""
    if hasattr(cimp_mod, "profile_dir"):
        pbase = cimp_mod.profile_dir(profile) or ""
    if not pbase and hasattr(cimp_mod, "work_dir"):
        pbase = cimp_mod.work_dir(profile) or ""
    if not pbase:
        pbase = os.path.dirname(cimp_mod.config_path())
    return os.path.join(pbase, "plans")


def _canonical_snapshot_sha256(snap_path: str) -> str:
    """Compute canonical JSON SHA-256 of a snapshot file so whitespace edits cannot spoof a fresh capture."""
    if not snap_path or not os.path.isfile(snap_path):
        return ""
    if hasattr(cp, "canonical_snapshot_sha256"):
        try:
            res = cp.canonical_snapshot_sha256(snap_path)
            if isinstance(res, str) and res.strip():
                return res.strip().lower()
        except (OSError, ValueError):
            pass
    try:
        with open(snap_path, encoding="utf-8") as fh:
            obj = json.load(fh)
        canon = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canon).hexdigest().lower()
    except (OSError, ValueError, TypeError):
        return ""


def _bench_temp_driver_tainted(cimp_mod, profile: str, eff: dict, cards: dict, boot_id: str, session_sshpass: str = "") -> bool:
    """Return True when bench /run/cimp-temp-driver-tainted.boot_id matches the current boot_id."""
    bid = str(boot_id or "").strip()
    if not bid or not eff or not eff.get("bench_host"):
        return False
    try:
        if session_sshpass and hasattr(cimp_mod, "set_session_ssh_password"):
            cimp_mod.set_session_ssh_password(profile, session_sshpass)
        _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
        cmd = ["ssh", "-o", "ConnectTimeout=4"] + list(batch) + [
            "cimp-bench",
            "cat /run/cimp-temp-driver-tainted.boot_id 2>/dev/null || true",
        ]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=8)
        if p.returncode == 0:
            tbid = (p.stdout or "").strip()
            return bool(tbid and tbid == bid)
    except Exception:
        pass
    return False


def _snapshot_dirty_reconfig_override(snap_path: str) -> list[str]:
    """Return non-zero per_gpc.reconfig_override entries (e.g. 0xff left by nvidia.ko --temp-driver)."""
    if not snap_path or not os.path.isfile(snap_path):
        return []
    try:
        with open(snap_path, encoding="utf-8") as fh:
            obj = json.load(fh)
        pg = obj.get("per_gpc") if isinstance(obj, dict) else None
        ro = pg.get("reconfig_override") if isinstance(pg, dict) else None
        if not isinstance(ro, list):
            return []
        dirty = []
        for v in ro:
            try:
                iv = int(str(v), 0)
            except (ValueError, TypeError):
                continue
            if iv != 0:
                dirty.append(str(v))
        return dirty
    except (OSError, ValueError, TypeError):
        return []


def _snapshot_die_id_sha256(snap_path: str, info: dict | None = None) -> str:
    """Return lowercase SHA-256 of snapshot die-ID rows (rows 8..15), never exposing raw die IDs."""
    if isinstance(info, dict):
        v = str(info.get("die_id_sha256") or "").strip().lower()
        if v:
            return v
        summ = info.get("summary")
        if isinstance(summ, dict):
            v = str(summ.get("die_id_sha256") or "").strip().lower()
            if v:
                return v
    if snap_path and hasattr(cp, "snapshot_die_id_sha256"):
        try:
            v = str(cp.snapshot_die_id_sha256(snap_path) or "").strip().lower()
            if v:
                return v
        except (OSError, ValueError, TypeError):
            pass
    if snap_path and os.path.isfile(snap_path):
        try:
            with open(snap_path, encoding="utf-8") as fh:
                obj = json.load(fh)
            rows = obj.get("rows")
            if isinstance(rows, list) and len(rows) >= 16:
                die_words = [int(str(x), 0) & 0xFFFFFFFF for x in rows[8:16]]
                if any(die_words):
                    raw = ",".join("%08x" % w for w in die_words).encode("ascii")
                    return hashlib.sha256(raw).hexdigest().lower()
        except (OSError, ValueError, TypeError):
            pass
    return ""


def _vr_verify_meta(bs: dict | None, vr: dict | None) -> tuple[int | None, str, int | None]:
    """Return per-entry (last_verify_rc, last_verify_boot_id, last_verify_dsov) without cross-entry bleed."""
    if not isinstance(vr, dict):
        return None, "", None
    bs_d = bs if isinstance(bs, dict) else {}
    if hasattr(cp, "_resolve_vr_verify_meta"):
        lvr, lv_bid, lv_dsov = cp._resolve_vr_verify_meta(bs_d, vr)
        return (
            lvr if (isinstance(lvr, int) and not isinstance(lvr, bool)) else None,
            str(lv_bid or "").strip(),
            lv_dsov if (isinstance(lv_dsov, int) and not isinstance(lv_dsov, bool)) else None,
        )
    if "last_verify_rc" in vr or "last_verify_boot_id" in vr or "last_verify_dsov" in vr:
        ent_rc = vr.get("last_verify_rc")
        ent_bid = str(vr.get("last_verify_boot_id") or "").strip()
        ent_dsov = vr.get("last_verify_dsov")
        return (
            ent_rc if (isinstance(ent_rc, int) and not isinstance(ent_rc, bool)) else None,
            ent_bid,
            ent_dsov if (isinstance(ent_dsov, int) and not isinstance(ent_dsov, bool)) else None,
        )
    vr_list = cp._extract_vr_list(bs_d) if hasattr(cp, "_extract_vr_list") else []
    if len(vr_list) != 1:
        return None, "", None
    vr_card = str(vr.get("card") or "").strip()
    top_card = str(bs_d.get("last_verify_card") or "").strip()
    if top_card and vr_card != top_card:
        return None, "", None
    top_psha = str(bs_d.get("last_verify_plan_sha256") or "").strip().lower()
    vr_psha = str(vr.get("plan_sha256") or "").strip().lower()
    if top_psha and vr_psha and top_psha != vr_psha:
        return None, "", None
    top_ssha = str(bs_d.get("last_verify_snapshot_sha256") or "").strip().lower()
    vr_ssha = str(vr.get("snapshot_sha256") or "").strip().lower()
    if top_ssha and vr_ssha and top_ssha != vr_ssha:
        return None, "", None
    top_rc = bs_d.get("last_verify_rc")
    top_bid = str(bs_d.get("last_verify_boot_id") or "").strip()
    top_dsov = bs_d.get("last_verify_dsov")
    return (
        top_rc if (isinstance(top_rc, int) and not isinstance(top_rc, bool)) else None,
        top_bid,
        top_dsov if (isinstance(top_dsov, int) and not isinstance(top_dsov, bool)) else None,
    )


@contextmanager
def _bench_locked(
    cimp_mod, profile: str, cfg: dict | None = None, *, non_blocking: bool = True, live_macs=None,
):
    """Hold cp.bench_locked() (or controller lock fallback) across every burnstate RMW (non-blocking by default in TUI)."""
    if hasattr(cp, "bench_locked"):
        kw = {"cfg": cfg, "non_blocking": non_blocking}
        if live_macs:
            kw["live_macs"] = live_macs
        try:
            with _call_with_supported_kwargs(cp.bench_locked, cimp_mod, profile, **kw):
                yield
        except (BlockingIOError, OSError) as e:
            if isinstance(e, BlockingIOError) or getattr(e, "errno", None) in (errno.EWOULDBLOCK, errno.EAGAIN):
                raise SystemExit("REFUSED: controller bench lock busy (another cimp hunt or burn is active).") from e
            raise
        return
    lock_fd = cimp_mod.acquire_controller_lock(profile)
    try:
        yield
    finally:
        os.close(lock_fd)


def _parse_utc_ts(raw) -> float:
    """Parse numeric epoch or UTC ISO-8601 timestamp (Z or offset) to epoch seconds; 0.0 if invalid."""
    if raw is None or raw == "":
        return 0.0
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        return val if val > 0.0 else 0.0
    s = str(raw).strip()
    if not s:
        return 0.0
    try:
        iso = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, float(dt.timestamp()))
    except (ValueError, TypeError, OverflowError):
        pass
    try:
        return max(0.0, float(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))))
    except (ValueError, TypeError):
        return 0.0


def _summarize_capture_error(err_txt: str, max_len: int = 96) -> str:
    """Pick the meaningful error line from a multi-line capture/verify error without ending in a dangling colon."""
    lines = [_sanitize_single_line(ln) for ln in str(err_txt or "").splitlines()]
    lines = [ln for ln in lines if ln]
    if not lines:
        return ""
    for ln in lines:
        if "REFUSED:" in ln:
            return ln[:max_len].rstrip(" :")
    for ln in lines:
        low = ln.lower()
        if "dsov=" in low or "dsov!=" in low or "mismatch:" in low or "error:" in low:
            return ln[:max_len].rstrip(" :")
    first = lines[0]
    if first.endswith(":") and len(lines) > 1:
        combined = "%s %s" % (first, lines[1])
        return combined[:max_len].rstrip(" :")
    return first[:max_len].rstrip(" :")


def _load_burnstate_safe(
    cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *, live_macs=None,
) -> dict:
    kw = {"cfg": cfg} if cfg is not None else {}
    if live_macs:
        kw["live_macs"] = live_macs
    try:
        return _call_with_supported_kwargs(cb.load_burnstate, cimp_mod, profile, card_label, **kw)
    except _conflict_exc_types(cimp_mod) as e:
        info = _conflict_info_from_obj(e, profile=profile) or {"msg": str(e), "profiles": [profile], "files": [], "conflicts": [str(e)], "rebind_cmd": "./cimp burnstate rebind --profile %s" % profile}
        return {
            "armed_boot_id": "__conflict__",
            "reason": "bench identity conflict",
            "conflict": info["msg"],
            "conflicts": info["conflicts"],
            "profiles": info["profiles"],
            "files": info["files"],
            "rebind_cmd": info["rebind_cmd"],
        }


def _record_cold_cycle_safe(
    cimp_mod, profile: str, cycled_boot_id: str, card_label: str = "", cfg: dict | None = None, *,
    cycled_live_macs=None,
    clear_partial_pending_entries: bool = False,
) -> str:
    kw = {}
    if card_label:
        kw["card_label"] = card_label
    if cfg is not None:
        kw["cfg"] = cfg
    if cycled_live_macs:
        kw["cycled_live_macs"] = cycled_live_macs
    if clear_partial_pending_entries:
        kw["clear_partial_pending_entries"] = True
    return _call_with_supported_kwargs(cb.record_cold_cycle, cimp_mod, profile, cycled_boot_id, **kw)


def _clear_verify_required_safe(
    cimp_mod, profile: str, card_label: str, verify_rc: int,
    plan_sha256: str = "", snapshot_sha256: str = "", after_boot_id: str = "",
    cfg: dict | None = None, *, live_macs=None,
    die_id_sha256: str = "", snapshot_path: str = "", after_snapshot_path: str = "",
) -> bool:
    kw = {
        "plan_sha256": plan_sha256,
        "snapshot_sha256": snapshot_sha256,
        "after_boot_id": after_boot_id,
        "cfg": cfg,
    }
    if live_macs:
        kw["live_macs"] = live_macs
    if die_id_sha256:
        kw["die_id_sha256"] = die_id_sha256
    if snapshot_path:
        kw["snapshot_path"] = snapshot_path
    if after_snapshot_path:
        kw["after_snapshot_path"] = after_snapshot_path
    return bool(_call_with_supported_kwargs(
        cp.clear_verify_required, cimp_mod, profile, card_label, verify_rc, **kw,
    ))


def _wrap_text(text: str, width: int, max_lines: int = 2) -> list[str]:
    """Wrap text cleanly at word boundaries to at most max_lines lines of width chars."""
    w = max(12, int(width))
    s = _sanitize_single_line(text)
    if not s:
        return []
    lines = textwrap.wrap(s, width=w, break_long_words=True, break_on_hyphens=False)
    if not lines:
        return [s[:w]]
    if len(lines) <= max_lines:
        return lines
    out = lines[:max_lines]
    if len(out[-1]) > w - 3:
        out[-1] = out[-1][: max(1, w - 3)] + "..."
    else:
        out[-1] = out[-1] + "..."
    return out


def _display_path(path: str) -> str:
    """Display full path clearly for the local operator, shortening $HOME prefix to ~."""
    if not path:
        return "-"
    home = os.path.expanduser("~")
    if home and path == home:
        return "~"
    if home and path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


def _last_burn_path(cimp_mod, profile: str) -> str:
    return os.path.join(cimp_mod.profile_dir(profile), "ui-last-burn.json")


def _parse_partial_counts(lines: list[str]) -> tuple[int, int] | None:
    """(on the card, planned) from the burner's PARTIAL line; column writes count too, as they do in BURN <n>."""
    for ln in lines or ():
        m = re.search(r"\bPARTIAL:\s*(\d+)\s+of\s+(\d+)\b(?: records, (\d+) of (\d+) column writes)?", str(ln))
        if m:
            return int(m.group(1)) + int(m.group(3) or 0), int(m.group(2)) + int(m.group(4) or 0)
    return None


def _first_verify_reason(lines: list[str]) -> str:
    for prefix in ("REFUSED:", "MISMATCH:", "FAULT:", "ERROR:", "PARTIAL:"):
        for ln in lines or ():
            s = _sanitize_single_line(ln)
            if prefix in s:
                return s
    fallback_warn = ""
    for ln in reversed(lines or ()):
        s = _sanitize_single_line(ln)
        if not s:
            continue
        if s.startswith("WARNING:"):
            if not fallback_warn:
                fallback_warn = s
            continue
        return s
    return fallback_warn


def _explain_hunt_exit(rc: int, detail: str) -> str:
    low = (detail or "").lower()
    if rc == 0:
        return "Plan done, no hold -> try [2] Train or adjust band/plan."
    if rc == 4:
        return "Hold reached -> check compass / Stage 5 Hold Gate."
    if rc == 16 or "temp gate" in low or "tmin" in low or "gate timeout" in low:
        return "Temp gate timeout (rc=16) -> adjust fan or temp band."
    if "plan sha" in low:
        return "The plan on the bench is not the one locked here -> [Bksp] to Stage 3 [S] to sync it, then [G] again."
    if rc == 5 or "identity" in low or "mismatch" in low:
        return "Identity mismatch (another card, or its fuses changed) -> [Bksp] to Stage 1 [R] Re-read cold snapshot, then Stage 2/3."
    if "never came up" in low:
        return "The bench did not come back on -> if its power light is off, press its power button; wait a minute, then [G]."
    if "no pico serial port" in low:
        return "The bench does not see the Pico -> reseat its USB cable at the bench, then [G] again."
    if "no pci device" in low or "stop:no_device" in low or "stop:gpu_count=0" in low or ("host guard" in low and "found 0" in low):
        return "The bench does not see the card -> bench off, reseat the card and its power plugs, then [G] again."
    if any(x in low for x in ("nvidia module is loaded", "not the glitch boot", "stop:driver_loaded", "stop:cmdline", "stop:bound=nvidia")):
        return "The bench is not in glitch mode (NVIDIA driver?) -> [7], then [C] for a clean boot, then [4] and [G] again."
    if "no locked plan" in low:
        return "This card has no locked plan yet -> [Bksp] to Stage 3 [S], then [G] again."
    if "connection to the bench was lost" in low:
        return "Leave the power on: the link to the bench was lost, the card may be HELD -> check cable/Wi-Fi, then [V] and [R]."
    if "held or armed card state" in low:
        return "Leave the power on: the card on the bench is held or armed -> [V], then [R] shows its state."
    if "stop file" in low or "stopped by" in low:
        return "Stopped cleanly via STOP file."
    if "poison" in low or "latch" in low:
        return "Safety stop (poison/latch) -> review shots & try shallower depth."
    if rc == 2:
        return "Plan/config refused (rc=2) -> check --hunt-plan, card config & Stage 3 [S]."
    if rc == 3:
        return "Hunt stopped (rc=3) -> inspect shots & run.log."
    return "Hunt exited rc=%d -> inspect cimp-ui-launcher.out / run.log." % rc


def _diff_card_identity_safe(card_cfg: dict, info: dict | None, snap_path: str) -> list[str]:
    """Return plain-English change lines for profile card identity fields (gpc, smc, die_dump)."""
    if hasattr(cp, "diff_card_identity"):
        try:
            raw = cp.diff_card_identity(card_cfg, info, snap_path)
            if isinstance(raw, dict):
                return ["%s: %s -> %s" % (k, v[0], v[1]) for k, v in raw.items()
                        if isinstance(v, (list, tuple)) and len(v) >= 2]
            if isinstance(raw, (list, tuple)):
                out: list[str] = []
                for item in raw:
                    if isinstance(item, str) and item.strip():
                        out.append(item.strip())
                    elif isinstance(item, (list, tuple)) and len(item) >= 3:
                        out.append("%s: %s -> %s" % (item[0], item[1], item[2]))
                return out
        except Exception:
            pass
    if not card_cfg or not info:
        return []
    s = info.get("summary") or {}
    snap_sm_now, snap_sm_ceiling = s.get("snap_sm_now"), s.get("snap_sm_ceiling")
    new_vals = {
        "gpc": str(s.get("gpc_disable") or ""),
        # Never propose an smc from the fuse recount: only the printed counts can match the bench gate.
        "smc": ("SM now=%d ceiling=%d" % (snap_sm_now, snap_sm_ceiling)
                if isinstance(snap_sm_now, int) and isinstance(snap_sm_ceiling, int) else ""),
        "die_dump": os.path.basename(os.path.abspath(snap_path)) if snap_path else "",
    }
    diffs: list[str] = []
    for key in ("gpc", "smc", "die_dump"):
        old_v = str(card_cfg.get(key) or "").strip()
        new_v = new_vals[key].strip()
        if old_v and new_v and old_v.lower() != new_v.lower():
            diffs.append("%s: %s -> %s" % (key, old_v, new_v))
    return diffs


def _backup_existing_plan_safe(plan_path: str, new_bytes: bytes) -> str:
    """Back up an existing plan file (mode 0600) before overwriting it with different bytes."""
    if not plan_path or not os.path.isfile(plan_path):
        return ""
    try:
        with open(plan_path, "rb") as fh:
            if fh.read() == new_bytes:
                return ""
    except OSError:
        return ""
    if hasattr(cp, "backup_existing_plan"):
        try:
            res = cp.backup_existing_plan(plan_path)
            if isinstance(res, str):
                return res
        except Exception:
            pass
    bak = "%s.bak-%s" % (plan_path, time.strftime("%Y%m%dT%H%M%S"))
    try:
        with open(plan_path, "rb") as fh:
            old_data = fh.read()
        cp._write_private_bytes(bak, old_data, mode=0o600)
        return bak
    except OSError:
        return ""


_ACTIVE_TERMINATED: bool = False
_KEY_HANGUP: int = -9998


def _is_real_curses_window(scr) -> bool:
    """True for real ncurses windows (live TTY/PTY); False for lightweight test stub screens."""
    return getattr(type(scr), "__module__", "") == "_curses" or hasattr(scr, "subwin")


def _stdin_is_live_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except (OSError, ValueError):
        return False


def _is_native_curses_window(scr) -> bool:
    """True ONLY for real C _curses.window objects (never pure-Python test stubs with .subwin())."""
    return getattr(type(scr), "__module__", "") == "_curses"


def _tty_gone(scr=None, st: "UIState | None" = None, *, was_tty: bool = False) -> bool:
    """Return True when SIGHUP/SIGTERM arrived or the interactive TTY/PTY has hung up."""
    if st is not None and getattr(st, "_terminated_signal", False):
        return True
    if scr is not None and getattr(scr, "_eof_on_minus1", False):
        return True
    native_scr = _is_native_curses_window(scr) if scr is not None else False
    st_was_tty = bool(st is not None and getattr(st, "_was_tty", False))
    check_tty = bool(was_tty or st_was_tty or native_scr)
    if check_tty and _ACTIVE_TERMINATED:
        return True
    if not check_tty:
        return False
    try:
        fd = sys.stdin.fileno()
    except (OSError, ValueError, AttributeError):
        return True
    if fd < 0:
        return True
    try:
        p = select.poll()
        p.register(fd, select.POLLHUP | select.POLLERR | select.POLLNVAL)
        ev = p.poll(0)
        if ev and (ev[0][1] & (select.POLLHUP | select.POLLERR | select.POLLNVAL)):
            return True
    except (OSError, ValueError):
        return True
    try:
        if not os.isatty(fd):
            return True
        termios.tcgetattr(fd)
    except (OSError, termios.error, ValueError):
        return True
    return False


def _is_tty_hangup_error(exc: BaseException, scr=None, st: "UIState | None" = None, *, was_tty: bool = False) -> bool:
    """True ONLY when exc represents a dead TTY/PTY (EIO/ENXIO or _tty_gone()), never ENOENT/EACCES/ENOSPC."""
    if _tty_gone(scr, st, was_tty=was_tty):
        return True
    if isinstance(exc, OSError):
        return getattr(exc, "errno", None) in (errno.EIO, errno.ENXIO)
    return False


def _mark_tty_terminated(st: "UIState | None" = None) -> None:
    global _ACTIVE_TERMINATED
    _ACTIVE_TERMINATED = True
    if st is not None:
        try:
            st._terminated_signal = True
        except Exception:
            pass


def _read_curses_key(
    scr,
    st: "UIState | None" = None,
    *,
    use_paste_guard: bool = False,
    fast_err_state: list[int] | None = None,
) -> int:
    """Read one curses key and return _KEY_HANGUP on SIGHUP/SIGTERM, EIO/ENXIO/curses.error, or dead PTY."""
    if _tty_gone(scr, st):
        _mark_tty_terminated(st)
        return _KEY_HANGUP
    t0 = time.monotonic()
    try:
        ch = _read_key_no_paste(scr) if use_paste_guard else scr.getch()
    except curses.error:
        _mark_tty_terminated(st)
        return _KEY_HANGUP
    except OSError as exc:
        if _is_tty_hangup_error(exc, scr, st):
            _mark_tty_terminated(st)
            return _KEY_HANGUP
        raise
    dt = time.monotonic() - t0
    if _tty_gone(scr, st):
        _mark_tty_terminated(st)
        return _KEY_HANGUP
    if ch == -1:
        real_or_tty = _is_native_curses_window(scr) or bool(st is not None and getattr(st, "_was_tty", False))
        if fast_err_state is not None and real_or_tty:
            if dt < 0.05:
                fast_err_state[0] += 1
                if fast_err_state[0] >= 8:
                    _mark_tty_terminated(st)
                    return _KEY_HANGUP
            else:
                fast_err_state[0] = 0
        return -1
    if fast_err_state is not None:
        fast_err_state[0] = 0
    return ch


def _read_proc_starttime(pid: int) -> int | None:
    """Read /proc/<pid>/stat field 22 (starttime in clock ticks after closing ')' of comm)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    try:
        with open("/proc/%d/stat" % pid, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    rp = raw.rfind(")")
    if rp < 0:
        return None
    fields = raw[rp + 1:].split()
    if len(fields) <= 19:
        return None
    if fields[0] in ("Z", "X"):
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def _read_local_boot_id() -> str:
    """Read local /proc/sys/kernel/random/boot_id. Returns empty string on failure."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


# ------------------------------------------------------------------ bench probe helpers

def _bench_ssh_env(cimp_mod, profile: str, eff: dict, cards: dict, session_sshpass: str = ""):
    if session_sshpass:
        cimp_mod.set_session_ssh_password(profile, session_sshpass)
    return cimp_mod.bench_env(profile, eff, cards)


def read_bench_boot_id(cimp_mod, profile: str, eff: dict, cards: dict, session_sshpass: str = "") -> str:
    """Read /proc/sys/kernel/random/boot_id from the bench over strict ssh. Returns empty string on failure."""
    try:
        _gen, env, batch = _bench_ssh_env(cimp_mod, profile, eff, cards, session_sshpass)
    except SystemExit:
        return ""
    return cb.read_bench_boot_id(env, batch)


def probe_bench_locks_free(cimp_mod, profile: str, eff: dict, cards: dict, session_sshpass: str = "") -> tuple[bool, str]:
    """Verify SSH reachability, free burn/Pico locks, and absence of 10 GB holds/in-progress markers."""
    try:
        _gen, env, batch = _bench_ssh_env(cimp_mod, profile, eff, cards, session_sshpass)
    except SystemExit as e:
        return False, str(e)
    cmd = cimp_mod._build_cycle_hold_probe_cmd(burn_rc=10, pico_rc=11)
    try:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=6"] + batch + ["cimp-bench", cmd],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12,
        )
    except (subprocess.TimeoutExpired, OSError) as e:
        return False, "bench SSH probe failed: %s" % e
    if p.returncode == 0:
        return True, "bench locks free"
    if p.returncode == 10:
        return False, "bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)"
    if p.returncode == 11:
        return False, "bench Pico lock busy (/run/lock/vfi-pico.lock held; rc=11)"
    if p.returncode == 42:
        return False, (
            "DO NOT COLD-BOOT! Active 10 GB partial-burn hold (/var/lib/cimp/holds) on bench (rc=42); "
            "inspect the hardware journal and resolve with `cimp 10g clear-hold` before any power cycle"
        )
    if p.returncode == 43:
        return False, (
            "DO NOT COLD-BOOT! Active 10 GB burn-in-progress marker (/var/lib/cimp/in_progress) on bench (rc=43); "
            "inspect the hardware journal and resolve with `cimp 10g clear-hold` before any power cycle"
        )
    if p.returncode == 44:
        return False, (
            "DO NOT COLD-BOOT! Bench /var/lib/cimp hold/in_progress directory is unreadable (rc=44); "
            "fix permissions or run as root before cold-cycling"
        )
    if p.returncode == 45:
        sudo_err = ((p.stderr or "").strip().splitlines() or ["sudo -n failed"])[-1][:120]
        return False, (
            "DO NOT COLD-BOOT! Non-root bench SSH user lacks passwordless sudo -n to check /var/lib/cimp holds "
            "(rc=45: %s)" % sudo_err
        )
    if p.returncode == 255:
        err_ln = ((p.stderr or "").strip().splitlines() or ["connection failed"])[-1][:60]
        return False, "bench SSH unreachable (rc=255: %s)" % err_ln
    return False, "bench lock probe error (rc=%d)" % p.returncode


def check_remote_plan_shas(cimp_mod, profile: str, eff: dict, cards: dict, card_cfg: dict,
                           plan_path: str, snap_path: str, plan_sha: str, snap_sha: str,
                           session_sshpass: str = "") -> tuple[bool, str]:
    """Check remote plan_remote/plan_files match local plan and snapshot SHA-256 sums."""
    rdir = card_cfg.get("plan_remote", "")
    if not rdir or not plan_path or not snap_path or not plan_sha or not snap_sha:
        return True, "no remote plan files configured"
    pname = os.path.basename(plan_path)
    sname = os.path.basename(snap_path)
    q = cimp_mod.shell_q
    try:
        _gen, env, batch = _bench_ssh_env(cimp_mod, profile, eff, cards, session_sshpass)
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=6"] + batch + ["cimp-bench", "cd %s && sha256sum %s %s" % (q(rdir), q(pname), q(sname))],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
    except (SystemExit, subprocess.TimeoutExpired, OSError) as e:
        return False, "remote plan SHA check failed: %s" % e
    if p.returncode != 0:
        return False, "remote plan files missing in %s (press [Backspace] to Stage 3, then press [S] to sync plan to bench)" % rdir
    got = cb._parse_sha256sum(p.stdout)
    if got.get(pname) != plan_sha or got.get(sname) != snap_sha:
        return False, "remote plan/snapshot SHA mismatch in %s (press [Backspace] to Stage 3, then press [S] to sync plan to bench)" % rdir
    return True, "remote plan SHAs match"


# ------------------------------------------------------------------ compass & hold detection helpers

def _latest_boot_log_text(run_dir: str) -> tuple[str, float]:
    """Return (text, mtime) of the newest boot-NN.log inside run_dir, or ('', 0.0)."""
    if not run_dir or not os.path.isdir(run_dir):
        return "", 0.0
    boots = sorted(glob.glob(os.path.join(run_dir, "boot-[0-9][0-9].log")))
    if not boots:
        return "", 0.0
    p = boots[-1]
    try:
        st = os.stat(p)
        with open(p, errors="replace") as fh:
            return fh.read(), st.st_mtime
    except OSError:
        return "", 0.0


def _resolve_boot_log_for_snap(watch_snap: dict, run_dir: str = "") -> tuple[str, float]:
    """Return (boot_text, mtime) from run_dir or from on-disk watch_snap boot paths."""
    if run_dir:
        return _latest_boot_log_text(run_dir)
    boots = (watch_snap or {}).get("boots") or []
    for b in reversed(boots):
        bp = str(b.get("path") or "")
        if bp and os.path.isfile(bp):
            try:
                st_info = os.stat(bp)
                with open(bp, errors="replace") as fh:
                    return fh.read(), st_info.st_mtime
            except OSError:
                pass
    return "", 0.0


def _is_stall_hold_shot(shot: dict | None, boot_text: str = "") -> bool:
    if boot_text and re.search(r"^>>> STALL DSOV0 HELD\b", boot_text, re.M):
        return True
    if not shot:
        return False
    if shot.get("stall"):
        return True
    if "STALL" in str(shot.get("hold") or "").upper():
        return True
    return False


def classify_compass_bucket(
    watch_snap: dict, run_dir: str = "", session_start_t: float = 0.0
) -> tuple[str, str, str]:
    """Return (bucket_key, badge_text, frame_summary) for the 0x55/0x57/0x44/0x00 + DSOV compass."""
    phase_name, _phase_words = watch_snap.get("phase", ("IDLE", ""))
    shots = watch_snap.get("shots") or []
    last = shots[-1] if shots else None
    frame_s = "DSOV=-  CRC=-  PLM=-"
    if last and last.get("frame"):
        fr = (list(last["frame"]) + ["-"] * 3)[:3]
        frame_s = "DSOV=%s  CRC=%s  PLM=%s" % tuple(fr)
    boot_text, _boot_mtime = _resolve_boot_log_for_snap(watch_snap, run_dir)
    if phase_name == "HOLD":
        if _is_stall_hold_shot(last, boot_text):
            return "stall_hold", "STALL HOLD (GFW stalled; read-only, do not burn)", frame_s
        if is_goldilocks_hold(watch_snap, run_dir=run_dir, session_start_t=session_start_t):
            return "goldilocks", "GOLDILOCKS HIT (DSOV=0 + CRC=0x55 + PLM=0xffffffff)", frame_s
        crc_is_44 = False
        if last:
            if last.get("key") == "CRC44":
                crc_is_44 = True
            elif last.get("frame") and len(last["frame"]) >= 2 and str(last["frame"][1]).lower() == "0x44":
                crc_is_44 = True
            elif "crc=0x44" in str(last.get("step") or "").lower():
                crc_is_44 = True
        if crc_is_44:
            return "crc44", "HOLD: CRC 0x44 (NOT A WRITE WINDOW)", frame_s
        if is_goldilocks_hold(watch_snap, run_dir=run_dir, session_start_t=0.0):
            return "stale_hold", "HOLD (earlier/other run, not verified)", frame_s
        words = (last.get("words") if last else "") or _phase_words or "unknown hold"
        return "hold", "HOLD: %s (not a write window)" % words[:34], frame_s
    if not last:
        return "idle", "WAITING FOR FIRST SHOT", frame_s
    k = last.get("key") or "other"
    if k == "GOLDILOCKS" and not _is_stall_hold_shot(last, boot_text):
        if is_goldilocks_hold(watch_snap, run_dir=run_dir, session_start_t=session_start_t):
            return "goldilocks", "GOLDILOCKS HIT (DSOV=0 + CRC=0x55 + PLM=0xffffffff)", frame_s
        return "other", "GOLDILOCKS SHOT (NOT HELD)", frame_s
    if k in ("light", "lightPLM"):
        return "init", "0x55 INIT DISTURBANCE (SENT=0)", frame_s
    if k == "crcfault":
        return "crc57", "0x57/0x75 BLOCK CRC FAULT (NEAR EDGE)", frame_s
    if k == "CRC44":
        return "crc44", "0x44 BLOCKS SKIPPED (NOT WRITEABLE)", frame_s
    if k == "dsov0":
        return "dsov0", "DSOV=0 PARTIAL FRAME", frame_s
    if k in ("lost", "poison", "over"):
        return "over", "0x00 / LINK LOSS OR POISON (TOO DEEP)", frame_s
    if k == "under":
        return "under", "0x55 UNDER (NO EFFECT)", frame_s
    return "other", (last.get("words") or k).upper()[:46], frame_s


def format_compass_strip(bucket: str) -> str:
    """One-line visual compass strip highlighting the current 0x55/0x57/0x44/0x00/DSOV zone."""
    nodes = (
        ("under", "0x55:UNDER"),
        ("init", "0x55/S0:INIT"),
        ("crc57", "0x57:BLK"),
        ("crc44", "0x44:SKIP"),
        ("over", "0x00:OVER"),
        ("goldilocks", "DSOV=0:GOLDILOCKS"),
    )
    parts = []
    for key, lbl in nodes:
        parts.append((">>%s<<" % lbl) if key == bucket else ("[%s]" % lbl))
    return " -> ".join(parts)


def is_goldilocks_hold(watch_snap: dict, run_dir: str = "", session_start_t: float = 0.0) -> bool:
    """True ONLY for a real bootrun rc-0 Goldilocks hold in this session (never STALL DSOV0, CRC 0x44, or stale runs)."""
    if watch_snap.get("phase", ("", ""))[0] != "HOLD":
        return False
    if run_dir:
        boot_text, mtime = _latest_boot_log_text(run_dir)
        if not boot_text:
            return False
        if session_start_t and mtime < session_start_t:
            return False
        if re.search(r"^>>> STALL DSOV0 HELD\b", boot_text, re.M):
            return False
        return re.search(r"^>>> GOLDILOCKS HELD\b", boot_text, re.M) is not None
    boot_text, mtime = _resolve_boot_log_for_snap(watch_snap, "")
    if boot_text:
        if session_start_t and mtime < session_start_t:
            return False
        if re.search(r"^>>> STALL DSOV0 HELD\b", boot_text, re.M):
            return False
        return re.search(r"^>>> GOLDILOCKS HELD\b", boot_text, re.M) is not None
    if session_start_t:
        return False
    # Pure in-memory Watch snapshot check (no run_dir/boot log on disk and no session_start_t gate):
    shots = watch_snap.get("shots") or []
    if shots:
        last = shots[-1]
        if _is_stall_hold_shot(last):
            return False
        return last.get("key") == "GOLDILOCKS"
    ta = watch_snap.get("tally") or {}
    return bool(ta.get("GOLDILOCKS", 0))


def _brief_title(stage: str, card: str = "", brief: dict | None = None) -> str:
    safe_stage = re.sub(r"[^A-Za-z0-9._-]+", "-", stage or "preburn").strip("-") or "preburn"
    safe_card = re.sub(r"[^A-Za-z0-9_]+", "", card or ((brief or {}).get("card") or ""))
    return "CIMP %s%s VERIFICATION BRIEF" % ((safe_card.upper() + " ") if safe_card else "", safe_stage.upper())


def _brief_hash(brief: dict | None, card: str = "", eff: dict | None = None) -> str:
    if not brief:
        return ""
    title = _brief_title("preburn", card=card, brief=brief)
    txt = cp.format_brief_text(brief, title=title, eff=eff)
    return hashlib.sha256(txt.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ UI state model

class UIState:
    """Testable state container for all 7 stages of the single-screen CiMP AIO console."""

    def __init__(self, cimp_mod, profile: str, card_label: str = "", snap_path: str = "",
                 plan_path: str = "", hunt_plan: str = "", start_stage: int = 1,
                 session_sshpass: str = "", demo_mode: bool = False, demo_controller=None):
        self.cimp = cimp_mod
        self.profile = profile
        self.demo_mode: bool = bool(demo_mode)
        self.demo_controller = demo_controller
        self.session_sshpass = session_sshpass or ""
        if self.session_sshpass:
            cimp_mod.set_session_ssh_password(profile, self.session_sshpass)
        self.session_start_t = time.time()
        self._last_cycle_t: float = 0.0
        self._cleared_runs: set[str] = set()
        self._last_known_boot_id: str = ""
        self.eff, self.src, self.cards = cimp_mod.resolve(profile)
        self._explicit_card_label: bool = bool(card_label and str(card_label).strip())
        _sole_card = next(iter(self.cards.keys())) if (isinstance(self.cards, dict) and len(self.cards) == 1) else ""
        _cfg_card = (self.eff.get("card") or "").strip()
        self._card_label_is_fallback: bool = not bool(self._explicit_card_label or _cfg_card or _sole_card)
        self.card_label = (card_label or _cfg_card or _sole_card or "card").strip()
        self.last_capture_tainted: bool = False
        self.card_cfg = dict(self.cards.get(self.card_label, {}))

        self.stage = max(1, min(7, int(start_stage or 1)))
        self.done_stages: set[int] = set()
        self.status_msg = "Welcome to CiMP AIO. Press [T] to test bench or [R]/[L] to load your card snapshot."
        self.activity: list[str] = []

        # Stage 1: bench checks + snapshot
        self._explicit_snap_init: bool = bool(snap_path)
        self.bench_checks: list[tuple[str, str]] = []
        self.bench_ok: bool | None = None
        self.detected_cls: dict | None = None
        self.switch_to_10g: bool = False
        self._terminated_signal: bool = False
        self._was_tty: bool = False
        self._sig_installed: bool = False
        self.snap_path: str = snap_path or self._default_snap_path()
        self.info: dict | None = None
        self.ext_fuses: list[dict] = []

        # Stage 2: checkboxes (core green ON by default; opt-in extended green OFF by default; red locked until ENABLE RED)
        self.groups: dict[str, bool] = {g: (g in cp.PROVEN_GROUPS) for g in cp.ALL_BURNABLE_GROUPS}
        self.red_unlocked: bool = False
        self.preburn_fail_detail: str = ""
        self.a100_recovery_state: dict | None = None
        self.media_test_result: dict | None = None
        self.media_test_receipt_path: str = ""
        self.media_test_receipt_sha256: str = ""
        self.media_test_groups: list[str] = []
        self.media_test_offer_pending: bool = False
        self.devid_target: int | None = None
        self.include_devidb: bool = True
        self.media_keep_off: dict[str, int] = {}
        self.media_sweep_path: str = ""
        self.fuse_cursor: int = 0
        self.preview: dict | None = None

        # Stage 3: locked plan + pre-hunt verification brief
        self._explicit_plan_init: bool = bool(plan_path and str(plan_path).strip())
        self.plan_path: str = plan_path or self._default_plan_path()
        self.plan_sha: str = self.card_cfg.get("plan_sha256", "")
        self.snap_sha: str = self.card_cfg.get("snapshot_sha256", "")
        self.plan_synced: bool = False
        self.plan_relock_required: bool = False
        self.prehunt_brief: dict | None = None
        self.prehunt_paths: tuple[str, str] | None = None
        self.brief_scroll: int = 0

        # Stage 4: hunt launcher & live dashboard
        self.hunt_mode_idx: int = 0
        self.adaptive_submode: str = "trough"
        self.adaptive_allow_overlap: bool = True
        self.adaptive_min_v: int = 338
        self.adaptive_max_v: int = 406
        self.adaptive_poison_streak: int = 4
        self.adaptive_fast_shot: bool = True
        self.adaptive_on_poison_continue: bool = True
        self.prompt_telemetry_on_launch: bool = False
        self.adv_cursor: int = 0
        self.pico_board: str = "pico2_w"
        self.pico_auto_bootsel: bool = False
        self.pico_local: bool = False
        self.pico_custom_uf2: str = ""
        self.pico_status: dict | None = None
        self.pico_error: str = ""
        self.build_info: dict = cupd.local_build_info()
        self.update_info: dict | None = None
        self.update_check_done: bool = False
        self.update_check_running: bool = False
        self.update_prompt_shown: bool = False
        self.update_applied: bool = False
        self.hunt_plan_custom: str = hunt_plan or ""
        self.hunt_plan_error: str = ""
        self.hunt_plan_shot_cap: int = 350
        # Probe lead off by default during hunts: it shifts crash thresholds 30-70 mV
        self.trace_probe_on: bool = False
        self.live_temp_enabled: bool = False  # opt-in like `cimp watch --live-temp`
        self.live_temp_hold_optin: bool = False
        self.hunt_proc: subprocess.Popen | None = None
        self.hunt_log_dir: str = ""
        self.hunt_stop_file: str = ""
        self.last_hunt_rc: int | None = None
        self.last_hunt_summary: str = ""
        self._hunt_exit_reported: bool = False
        self.detached_hunt_run_dir: str = ""
        self.detached_hunt_pid: int | None = None
        self._detached_hunt_starttime: int | None = None
        self._detached_hunt_boot_id: str = ""
        self._adopted_hunt_run_dir: str = ""
        self._adopted_hunt_t: float = 0.0
        self.detached_stop_hint: str = ""
        self.watch = None
        self.watch_snap: dict = {}
        self._last_watched_run: str = ""
        self.goldilocks_seen: bool = False
        self._auto_advanced_hold: bool = False

        # Stage 5: pre-burn gates + verification brief
        self.ctrl_status: dict | None = None
        self.ctrl_status_t: float = 0.0
        self.tree_clean: bool | None = None
        self.preburn_local_ok: bool = False
        self.repo_head: str = cb._git_head(REPO)
        self.tool_shas: dict[str, str] = {}
        self.arm_check_ok: bool | None = None
        self.window_consumed: bool = False
        self.window_consumed_by: str = ""   # "arm-check" or "burn": names the cause in refusals
        self.require_cold_cycle: bool = False
        self.preburn_brief: dict | None = None
        self.preburn_paths: tuple[str, str] | None = None
        self.ai_confirmed: bool = False
        self.ai_confirmed_sha: str = ""

        # Stage 6 & 7: burn & cold verify receipts
        self.burn_rc: int | None = None
        self.burn_note: str = ""
        self.burn_boot_id: str = ""
        self.verify_required: dict | None = None
        self.suspect: dict | None = None
        self.verify_persist_failed: bool = False
        self.verify_clear_refused: bool = False
        self.verify_clear_refused_reason: str = ""
        self.last_burn_rc_for_verify: int | None = None
        self.last_burn_is_legacy_unknown: bool = False
        self.verify_no_burn: bool = False  # last [V]: no burn on record and none of the plan's rows on the card
        self.last_verify_rc: int | None = None
        self.last_verified_burn_boot_id: str = ""
        self._acked_suspect_boot_ids: set[str] = set()
        self.suspect_acked: bool = False
        self.last_clean_refusal_rc: int | None = None
        self.pending_burn_lock_hint: str = ""
        self.bench_conflict_kind: str = ""
        self.bench_conflict_msg: str = ""
        self.bench_conflict_profiles: list[str] = []
        self.bench_conflict_files: list[str] = []
        self.bench_conflict_rebind_cmd: str = ""
        self._bench_conflict_live: bool = False
        self._last_live_macs: list[str] = []
        self.snap_fresh_capture: bool = False
        self.snap_captured_boot_id: str = ""
        self.snap_captured_ts: str = ""
        self.retired_snapshot_reason: str = ""
        self.plan_already_completed: bool = False
        self.last_cycle_cleared_arm_check: bool = False
        self._used_direct_tty: bool = False
        self.persisted_burn_rc: int | None = None
        self.persisted_verify_rc: int | None = None
        self.persisted_burn_note: str = ""
        self.persisted_burn_card: str = ""
        self.media_functional_owed: dict | None = None
        self.cold_cycled: bool = False
        self.cycle_boot_id: str = ""
        self.verify_rc: int | None = None
        self.verify_output: list[str] = []
        self.after_snap_path: str = ""
        self.after_info: dict | None = None

        # Interactive HBM Memory Repair & Triage overlay (read-only until explicit kit export; never touches bench)
        self.hbm_log_files: list[str] = []
        self.hbm_diag_files: list[str] = []
        self.hbm_addrs: list[str] = []
        self.hbm_vram_gib: float = 64.0
        self._hbm_vram_manual: bool = False
        self._hbm_vram_source: str = "default 64 GiB"
        self.hbm_is_physical: bool = False
        self.hbm_report: dict | None = None
        self.hbm_report_lines: list[str] = []
        self.hbm_report_from_receipt: bool = False
        self.hbm_baseline_report: dict | None = None
        self.hbm_baseline_path: str = ""
        self.hbm_comparison: dict | None = None
        self.hbm_comparison_error: str = ""
        self.hbm_error: str = ""
        self.hbm_export_info: dict | None = None
        self.hbm_show_snippet: bool = False
        self.hbm_show_topo: bool = False
        self.hbm_topo_report: dict | None = None
        self.hbm_topo_lines: list[str] = []
        self.hbm_ifttt: dict | None = None
        self.hbm_last_receipt_path: str = ""
        self.hbm_scroll: int = 0

        # Restore persisted burnstate gate across restarts (fail closed on conflict/corrupt/armed/verify_required markers)
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if _is_conflict_sentinel(bs):
            self._record_bench_conflict(bs)
            armed_init = ""
            vr_init = None
            sp_init = None
            cycled_init = ""
        else:
            self._clear_bench_conflict()
            armed_init = str(bs.get("armed_boot_id") or "").strip()
            vr_init = self._get_verify_required()
            if isinstance(vr_init, dict) and not _is_raw_corrupt_vr(vr_init):
                vr_rc = vr_init.get("rc")
                if isinstance(vr_rc, int) and not isinstance(vr_rc, bool):
                    self.last_burn_rc_for_verify = vr_rc
                elif vr_rc == "unknown" and not vr_init.get("corrupt"):
                    self.last_burn_is_legacy_unknown = True
                vr_bid_init = str(vr_init.get("burn_boot_id") or "").strip()
                if vr_bid_init:
                    self.last_verified_burn_boot_id = vr_bid_init
            bs_lvr = bs.get("last_verify_rc")
            if isinstance(bs_lvr, int) and not isinstance(bs_lvr, bool):
                self.last_verify_rc = bs_lvr
            sp_init = self._get_suspect()
            if isinstance(sp_init, dict) and not sp_init.get("corrupt"):
                sp_rc = sp_init.get("burn_rc") if sp_init.get("burn_rc") is not None else sp_init.get("rc")
                if self.last_burn_rc_for_verify is None and isinstance(sp_rc, int) and not isinstance(sp_rc, bool):
                    self.last_burn_rc_for_verify = sp_rc
                elif sp_rc == "unknown" and not sp_init.get("corrupt"):
                    self.last_burn_is_legacy_unknown = True
                sp_bid_init = str(sp_init.get("burn_boot_id") or "").strip()
                if sp_bid_init and not self.last_verified_burn_boot_id:
                    self.last_verified_burn_boot_id = sp_bid_init
            cycled_init = str(bs.get("cycled_boot_id") or bs.get("last_cold_cycle_boot_id") or "").strip()
        if armed_init:
            self.burn_boot_id = armed_init
            self.require_cold_cycle = True
            if bs.get("reason") == "arm-check":
                self.window_consumed = True
                self.window_consumed_by = "arm-check"
        else:
            cyc_ts = bs.get("last_cold_cycle_ts") or (bs.get("ts") if cycled_init else "")
            parsed_cyc_t = _parse_utc_ts(cyc_ts)
            if parsed_cyc_t > 0.0:
                self._last_cycle_t = parsed_cyc_t
            if (
                cycled_init
                and isinstance(vr_init, dict)
                and not _is_raw_corrupt_vr(vr_init)
                and not _is_conflict_sentinel(vr_init)
                and cycled_init != str(vr_init.get("burn_boot_id") or "").strip()
            ):
                self.cold_cycled = True
                self.cycle_boot_id = cycled_init

        # Restore persisted last burn summary (display reminder only; separate from burnstate safety gate)
        self._load_last_burn()
        sc_warn = cp.sidecar_sync_warning(bs)
        if sc_warn:
            self.log("WARNING: %s" % sc_warn)

        # Validate custom --hunt-plan upfront so typos fail visibly instead of silently in launcher .out
        if self.hunt_plan_custom:
            ok_hp, err_hp = self.validate_hunt_plan()
            if not ok_hp:
                self.log("ERROR: %s" % err_hp)

        # Sync Stage 2 core fuse groups ONLY from an existing plan (never auto-enable extended opt-in groups)
        if self.plan_path:
            _exp_plan = os.path.abspath(os.path.expanduser(self.plan_path))
            if os.path.isfile(_exp_plan):
                self.plan_path = _exp_plan
                try:
                    _pobj, _psha, _ = fc.load_json_sha(self.plan_path)
                    _pl = fc.load_plan(_pobj)
                    _pl_groups = _pl.get("groups") or []
                    if _pl_groups:
                        self.groups = {
                            g: ((g in _pl_groups) if g in cp.PROVEN_GROUPS else False)
                            for g in cp.ALL_BURNABLE_GROUPS
                        }
                        if any(g in cp.EXTENDED_GROUPS for g in _pl_groups):
                            self.log(
                                "NOTE: existing plan includes opt-in extended group(s); extended checkboxes start OFF "
                                "and require explicit Stage 2 opt-in."
                            )
                    if not self.plan_sha:
                        self.plan_sha = _psha
                    elif self.plan_sha != _psha:
                        self.log("WARNING: plan file SHA differs from profile plan_sha256; re-lock in Stage 3.")
                except (OSError, ValueError):
                    pass

        self._init_watch()
        self.detect_detached_hunt()
        self._refresh_bench_conflict()

        plan_done_pre = self._is_burnstate_plan_completed(bs)
        if plan_done_pre and not self._explicit_snap_init and self.snap_path and os.path.isfile(self.snap_path):
            # Only auto-load if this default snapshot is a proven fresh cold capture taken AFTER verification completed
            last_ver_t = _parse_utc_ts(bs.get("last_verified_at") or "") if isinstance(bs, dict) else 0.0
            try:
                cand_ssha = fc.sha256_file(self.snap_path)
            except OSError:
                cand_ssha = ""
            ok_fc, _fc_bid, fc_ts = self._match_fresh_cold_capture(self.snap_path, cand_ssha) if cand_ssha else (False, "", "")
            if ok_fc and last_ver_t > 0.0 and _parse_utc_ts(fc_ts) > last_ver_t:
                plan_done_pre = False

        if plan_done_pre and not self._explicit_snap_init:
            self.plan_already_completed = True
            self.snap_path = ""
            self.snap_sha = ""
            self.info = None
            self.ext_fuses = []
            self.done_stages.discard(1)
            self.done_stages.discard(2)
            self.done_stages.discard(3)
            self._clear_last_burn_record()
            self.log("Plan already verified COMPLETE on silicon; run Stage 1 [R] for a fresh cold capture before any new hunt.")
        else:
            self._in_init = True
            try:
                if self.snap_path and os.path.isfile(self.snap_path):
                    self.load_snapshot(self.snap_path)
            finally:
                self._in_init = False

            if self._is_burnstate_plan_completed(bs):
                self.plan_already_completed = True
                self.done_stages.discard(3)
                self._clear_last_burn_record()
                self.log("Plan already verified COMPLETE on silicon; run Stage 1 [R] for a fresh cold capture before any new hunt.")

    @property
    def cfg(self) -> dict:
        return self.eff

    @property
    def snapshot_path(self) -> str:
        return self.snap_path

    def profile_unconfigured(self) -> bool:
        """True when no bench host is configured in profile or environment."""
        return not str(self.eff.get("bench_host") or "").strip()

    def _load_last_burn(self) -> None:
        self.persisted_burn_note = ""
        self.persisted_burn_rc = None
        self.persisted_verify_rc = None
        self.persisted_burn_card = ""
        p = _last_burn_path(self.cimp, self.profile)
        if not os.path.isfile(p):
            return
        try:
            with open(p, encoding="utf-8") as fh:
                obj = json.load(fh)
            if not isinstance(obj, dict):
                return
            if obj.get("kind") != "burn":
                return
            card = str(obj.get("card") or "").strip()
            if not card or card != self.card_label:
                return
            note = str(obj.get("note") or "").strip()
            if not note:
                return
            rc_raw = obj.get("rc")
            vrc_raw = obj.get("verify_rc")
            self.persisted_burn_note = note
            self.persisted_burn_rc = int(rc_raw) if isinstance(rc_raw, int) and not isinstance(rc_raw, bool) else None
            self.persisted_verify_rc = int(vrc_raw) if isinstance(vrc_raw, int) and not isinstance(vrc_raw, bool) else None
            self.persisted_burn_card = card
        except (OSError, ValueError, TypeError):
            pass

    def _save_last_burn(self, note: str = "", rc: int | None = None, kind: str = "burn",
                        verify_rc: int | None = None) -> None:
        if kind != "burn":
            return
        use_note = (note or self.burn_note or "").strip()
        if rc is None:
            use_rc = self._effective_last_burn_rc() if verify_rc is not None else self.burn_rc
        else:
            use_rc = rc
        if not use_note:
            return
        self.persisted_burn_note = use_note
        self.persisted_burn_rc = use_rc
        if verify_rc is not None:
            self.persisted_verify_rc = int(verify_rc)
        self.persisted_burn_card = self.card_label
        payload = {
            "card": self.card_label,
            "kind": "burn",
            "rc": use_rc,
            "note": use_note,
            "ts": int(time.time()),
        }
        if verify_rc is not None:
            payload["verify_rc"] = int(verify_rc)
        try:
            p = _last_burn_path(self.cimp, self.profile)
            cp._write_private_bytes(p, (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        except OSError:
            pass

    def _clear_last_burn_record(self) -> None:
        """Clear stale burn_note and persisted ui-last-burn.json entry for the current card."""
        self.burn_note = ""
        self.persisted_burn_note = ""
        self.persisted_burn_rc = None
        self.persisted_verify_rc = None
        self.persisted_burn_card = ""
        p = _last_burn_path(self.cimp, self.profile)
        if not os.path.isfile(p):
            return
        try:
            with open(p, encoding="utf-8") as fh:
                obj = json.load(fh)
            card = str((obj or {}).get("card") or "").strip() if isinstance(obj, dict) else ""
            note = str((obj or {}).get("note") or "") if isinstance(obj, dict) else ""
            if not card or card == self.card_label or "STILL ARMED" in note or "CONSERVATIVE ARMED HOLD" in note:
                os.unlink(p)
        except (OSError, ValueError):
            try:
                os.unlink(p)
            except OSError:
                pass

    def validate_hunt_plan(self) -> tuple[bool, str]:
        """Validate custom --hunt-plan path, JSON structure, shot cap, and optional card match."""
        self.hunt_plan_error = ""
        if not self.hunt_plan_custom:
            self.hunt_plan_shot_cap = int(HUNT_MODES[self.hunt_mode_idx].get("shot_cap") or 120)
            return True, ""
        exp = os.path.abspath(os.path.expanduser(self.hunt_plan_custom))
        if not os.path.isfile(exp):
            self.hunt_plan_error = "custom --hunt-plan not found: %s" % exp
            return False, self.hunt_plan_error
        try:
            with open(exp, encoding="utf-8") as fh:
                pl = json.load(fh)
        except (OSError, ValueError) as e:
            self.hunt_plan_error = "custom --hunt-plan invalid JSON (%s): %s" % (os.path.basename(exp), e)
            return False, self.hunt_plan_error
        if not isinstance(pl, dict) or not any(k in pl for k in ("columns", "steps", "boots", "adaptive")):
            self.hunt_plan_error = "custom --hunt-plan missing columns/steps/adaptive (%s)" % os.path.basename(exp)
            return False, self.hunt_plan_error
        pl_card = str(pl.get("card") or "").strip()
        if pl_card and self.card_label and pl_card != self.card_label:
            self.hunt_plan_error = "custom --hunt-plan card=%r does not match active card=%r" % (pl_card, self.card_label)
            return False, self.hunt_plan_error
        if pl.get("phase") == "adaptive" and isinstance(pl.get("adaptive"), dict):
            try:
                bad_ad = gh.check_plan(pl)
            except (AttributeError, TypeError, ValueError) as e:
                self.hunt_plan_error = "custom --hunt-plan invalid (%s): %s" % (os.path.basename(exp), e)
                return False, self.hunt_plan_error
            if bad_ad:
                reasons = "; ".join("; ".join(x[2]) for x in bad_ad if len(x) >= 3)
                self.hunt_plan_error = "custom --hunt-plan invalid (%s): %s" % (os.path.basename(exp), reasons)
                return False, self.hunt_plan_error
            self.hunt_plan_shot_cap = int(pl["adaptive"]["budget"])
        else:
            try:
                self.hunt_plan_shot_cap = int(pl.get("max_shots_per_boot") or 120)
            except (TypeError, ValueError):
                self.hunt_plan_shot_cap = 120
        self.hunt_plan_custom = exp
        return True, ""

    def set_custom_hunt_plan(self, path: str) -> tuple[bool, str]:
        """Load or clear an interactive Stage 4 custom hunt plan JSON file."""
        raw = str(path or "").strip()
        if not raw:
            had = bool(self.hunt_plan_custom)
            self.hunt_plan_custom = ""
            self.hunt_plan_error = ""
            self.hunt_plan_shot_cap = int(HUNT_MODES[self.hunt_mode_idx].get("shot_cap") or 120)
            msg = "Cleared custom hunt plan; using built-in hunt modes." if had else "Using built-in hunt modes."
            self.log(msg)
            return True, msg
        prev_custom = self.hunt_plan_custom
        prev_err = self.hunt_plan_error
        prev_cap = self.hunt_plan_shot_cap
        self.hunt_plan_custom = raw
        ok, err = self.validate_hunt_plan()
        if not ok:
            self.hunt_plan_custom = prev_custom
            self.hunt_plan_error = prev_err
            self.hunt_plan_shot_cap = prev_cap
            self.log("REFUSED: %s" % err)
            return False, err
        msg = "Loaded custom hunt plan: %s (cap=%d/boot)" % (
            os.path.basename(self.hunt_plan_custom), self.hunt_plan_shot_cap)
        self.log(msg)
        return True, msg

    def _warm_start_die_id_sha256(self) -> str:
        """Die digest of the loaded snapshot file from cimp_plan.verified_die_id_sha256: the same reader bootrun
        applies to the checksummed die dump the bench preflight authenticates; '' if unreadable or conflicting."""
        if not self.snap_path:
            return ""
        return str(cp.verified_die_id_sha256(self.snap_path) or "").strip().lower()

    def warm_start_path(self) -> str:
        """Private per-die warm-start receipt path (hashed canonical rows 8..15; empty when no die identity)."""
        die_sha = self._warm_start_die_id_sha256()
        if not die_sha:
            return ""
        pdir = self.cimp.profile_dir(self.profile)
        return os.path.join(pdir, "warm-start-die-%s.json" % die_sha[:16])

    def warm_start_summary(self) -> str:
        """Concise 1-line summary of any saved Shot-1 winning receipt verified against this die's identity."""
        die_sha = self._warm_start_die_id_sha256()
        p = self.warm_start_path()
        if not die_sha or not p or not os.path.isfile(p):
            return ""
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
            if not isinstance(d, dict):
                return ""
            saved_die = str(d.get("die_id_sha256") or "").strip().lower()
            if saved_die != die_sha:
                return ""
            sh = d.get("shot") if isinstance(d.get("shot"), dict) else d
            reg = sh.get("regime")
            mv = sh.get("v_dip_mv")
            vc = d.get("v_closed_mv")
            dc = d.get("d_card_mv")
            parts = []
            if reg and isinstance(mv, (int, float)) and not isinstance(mv, bool) and math.isfinite(mv):
                parts.append("%s @ %dmV" % (reg, int(mv)))
            if isinstance(dc, (int, float)) and not isinstance(dc, bool) and math.isfinite(dc):
                parts.append("d=%.1fmV" % float(dc))
            if isinstance(vc, (int, float)) and not isinstance(vc, bool) and math.isfinite(vc):
                parts.append("rc4>%dmV" % int(vc))
            if parts:
                return " ".join(parts)
        except Exception:
            return ""
        return ""

    @staticmethod
    def _finite_mv(val, lo: int = 250, hi: int = 825) -> int | None:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return None
        if not math.isfinite(val):
            return None
        iv = int(round(val))
        return iv if lo <= iv <= hi else None

    @staticmethod
    def _parse_burn_status_record(rec: dict) -> dict[str, int] | None:
        """Parse all frozen ffmacro.STATUS_REGS entries from a vfi_burn status journal event."""
        st: dict[str, int] = {}
        for name, off in fm.STATUS_REGS.items():
            if name not in rec:
                return None
            raw = rec[name]
            if type(raw) is int:
                v = raw
            elif isinstance(raw, str):
                try:
                    v = int(raw.strip(), 0)
                except ValueError:
                    return None
            else:
                return None
            if not (0 <= v <= 0xFFFFFFFF) or fm.is_bad(v, off):
                return None
            st[name] = v
        return st

    @classmethod
    def _journal_confirms_plm_window_closed(
        cls,
        journal_path: str,
        *,
        expected_plan_sha: str = "",
        expected_snap_sha: str = "",
    ) -> bool:
        """Verify one ordered, internally consistent vfi_burn.py post-sense PLM rc=4 refusal journal."""
        if not journal_path or not os.path.isfile(journal_path):
            return False
        plan_want = str(expected_plan_sha or "").strip().lower()
        snap_want = str(expected_snap_sha or "").strip().lower()
        # Exact 6-state DFA bound to frozen tools/burn/{vfi_burn,ffmacro}.py post-sense PLM refusal:
        # 0: start (mode=="burn", matching plan/snap SHAs)
        # 1: optional pre-session metadata (<=1 each) -> status-before passing fm.entry_problems()==[]
        # 2: status-after-sense (DSOV==0, PLM!=0xffffffff) -> compute exact expected_why = fm.window_problems()
        # 3: refused (why == expected_why verbatim)
        # 4: single terminal end (rc==RC_WINDOW and writes==2: EN_SW_OVERRIDE + CMD_SENSE)
        # 5: terminal (any trailing event is rejected)
        state = 0
        seen_meta: set[str] = set()
        expected_why: list[str] | None = None
        try:
            with open(journal_path, encoding="utf-8") as fh:
                for line in fh:
                    ln = line.strip()
                    if not ln:
                        continue
                    try:
                        rec = json.loads(ln, parse_constant=cls._reject_json_constant)
                    except ValueError:
                        return False
                    if not isinstance(rec, dict) or cls._has_nonfinite_json(rec):
                        return False
                    ev = str(rec.get("event") or "").lower()
                    if state == 0:
                        if ev != "start":
                            return False
                        mode_s = str(rec.get("mode") or "").strip().lower()
                        if mode_s != "burn":
                            return False
                        if plan_want and str(rec.get("plan_sha256") or "").strip().lower() != plan_want:
                            return False
                        if snap_want and str(rec.get("snapshot_sha256") or "").strip().lower() != snap_want:
                            return False
                        state = 1
                    elif state == 1:
                        if ev in ("media_sweep", "extended_confirm", "red_groups"):
                            if ev in seen_meta:
                                return False
                            seen_meta.add(ev)
                        elif ev == "status-before":
                            st_before = cls._parse_burn_status_record(rec)
                            if st_before is None or fm.entry_problems(st_before):
                                return False
                            state = 2
                        else:
                            return False
                    elif state == 2:
                        if ev != "status-after-sense":
                            return False
                        st_after = cls._parse_burn_status_record(rec)
                        if st_after is None:
                            return False
                        if st_after["DSOV_STATUS"] != 0 or st_after["PLM_FC"] == 0xFFFFFFFF:
                            return False
                        expected_why = fm.window_problems(st_after)
                        plm_msg = "PLM 0x8200fc=%#010x (want 0xffffffff)" % st_after["PLM_FC"]
                        if not expected_why or plm_msg not in expected_why:
                            return False
                        state = 3
                    elif state == 3:
                        if ev != "refused":
                            return False
                        if rec.get("why") != expected_why:
                            return False
                        state = 4
                    elif state == 4:
                        if ev != "end":
                            return False
                        end_rc = rec.get("rc")
                        end_writes = rec.get("writes")
                        if type(end_rc) is not int or end_rc != vb.RC_WINDOW:
                            return False
                        # Pinned vfi_burn.py post-sense refusal performs exactly 2 control writes (EN_SW_OVERRIDE + CMD_SENSE)
                        if type(end_writes) is not int or end_writes != 2:
                            return False
                        state = 5
                    else:
                        return False
        except OSError:
            return False
        return state == 5

    @classmethod
    def _has_nonfinite_json(cls, obj) -> bool:
        if isinstance(obj, float):
            return not math.isfinite(obj)
        if isinstance(obj, dict):
            return any(cls._has_nonfinite_json(v) for v in obj.values())
        if isinstance(obj, (list, tuple)):
            return any(cls._has_nonfinite_json(v) for v in obj)
        return False

    @staticmethod
    def _reject_json_constant(tok: str):
        raise ValueError("non-finite JSON constant %r" % (tok,))

    def warm_start_v_closed_mv(self) -> int | None:
        """Return verified same-die rc=4 closed-window floor (mV), or None."""
        p = self.warm_start_path()
        die_sha = self._warm_start_die_id_sha256()
        if not p or not die_sha or not os.path.isfile(p):
            return None
        try:
            with open(p, encoding="utf-8") as fh:
                raw = json.loads(fh.read(), parse_constant=self._reject_json_constant)
            if (
                not isinstance(raw, dict)
                or self._has_nonfinite_json(raw)
                or raw.get("die_verified") is not True
                or str(raw.get("die_id_sha256") or "").strip().lower() != die_sha
            ):
                return None
            return self._finite_mv(raw.get("v_closed_mv"))
        except (OSError, ValueError):
            return None

    def clear_rc4_closed_window(self) -> tuple[bool, str]:
        """Clear a recorded per-die rc=4 closed-window floor while preserving valid d_card_mv / shot."""
        p = self.warm_start_path()
        die_sha = self._warm_start_die_id_sha256()
        if not p or not die_sha:
            msg = "Cannot clear rc=4 floor: verified die identity unavailable."
            self.log(msg)
            return False, msg
        if not os.path.isfile(p):
            msg = "No rc=4 closed-window floor recorded for this die."
            self.log(msg)
            return False, msg
        try:
            with open(p, encoding="utf-8") as fh:
                raw = json.loads(fh.read(), parse_constant=self._reject_json_constant)
            if (
                not isinstance(raw, dict)
                or self._has_nonfinite_json(raw)
                or raw.get("die_verified") is not True
                or str(raw.get("die_id_sha256") or "").strip().lower() != die_sha
            ):
                msg = "Refused rc=4 floor clear: warm-start file die identity did not match active die."
                self.log(msg)
                return False, msg
            prev_vc = self._finite_mv(raw.get("v_closed_mv"))
            if prev_vc is None:
                msg = "No rc=4 closed-window floor recorded for this die."
                self.log(msg)
                return False, msg
            data: dict = {}
            sh = raw.get("shot")
            if isinstance(sh, dict) and not self._has_nonfinite_json(sh):
                clean_sh, _sh_errs = AS.validate_warm_shot_dict(sh)
                if clean_sh is not None:
                    data["shot"] = clean_sh
            dc = raw.get("d_card_mv")
            if isinstance(dc, (int, float)) and not isinstance(dc, bool) and math.isfinite(dc) and -250.0 <= float(dc) <= 250.0:
                data["d_card_mv"] = float(dc)
            if data:
                data["die_id_sha256"] = die_sha
                data["die_verified"] = True
                encoded = json.dumps(data, sort_keys=True, allow_nan=False) + "\n"
                tmp = "%s.tmp.%d.%d" % (p, os.getpid(), int(time.time() * 1e6))
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(encoded)
                    os.replace(tmp, p)
                except Exception:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
            else:
                os.unlink(p)
            msg = "Advanced: Cleared rc=4 closed-window floor (was rc4>%dmV) for this die." % prev_vc
            self.log(msg)
            return True, msg
        except (OSError, ValueError) as e:
            msg = "Failed to clear rc=4 floor: %s" % e
            self.log(msg)
            return False, msg

    def record_rc4_closed_window(
        self,
        *,
        burn_boot_id: str = "",
        journal_path: str = "",
        plan_sha: str = "",
        snap_sha: str = "",
    ) -> tuple[bool, str]:
        """Record a verified per-die rc=4 closed-window floor only when burn journal, boot_id, and current-run receipt match."""
        try:
            die_sha = self._warm_start_die_id_sha256()
            p = self.warm_start_path()
            bid = str(burn_boot_id or "").strip()
            if not die_sha or not p or not bid or _is_bad_sentinel_bid(bid):
                return False, "Skipped rc=4 floor update (missing verified die or live boot_id)."
            if not journal_path or not self._journal_confirms_plm_window_closed(
                journal_path,
                expected_plan_sha=plan_sha,
                expected_snap_sha=snap_sha,
            ):
                return False, "Skipped rc=4 floor update (burn journal did not confirm post-sense PLM closed window)."

            # Locate and strictly validate the CURRENT run's adaptive-win.json (never read stale cached shots!)
            vc = None
            cand_dirs = []
            for attr in ("hunt_log_dir", "detached_hunt_run_dir", "_adopted_hunt_run_dir"):
                d_val = str(getattr(self, attr, "") or "").strip()
                if d_val and d_val not in cand_dirs:
                    cand_dirs.append(d_val)
            for hdir in cand_dirs:
                wf = os.path.join(hdir, "adaptive-win.json")
                if not os.path.isfile(wf):
                    continue
                try:
                    with open(wf, encoding="utf-8") as fh:
                        wobj = json.loads(fh.read(), parse_constant=self._reject_json_constant)
                except (OSError, ValueError):
                    continue
                if not isinstance(wobj, dict) or self._has_nonfinite_json(wobj):
                    continue
                if wobj.get("die_verified") is not True:
                    continue
                w_die = str(wobj.get("die_id_sha256") or "").strip().lower()
                w_bid = str(wobj.get("boot_id") or "").strip()
                if w_die != die_sha or not w_bid or w_bid != bid:
                    continue
                wsh = wobj.get("shot") if isinstance(wobj.get("shot"), dict) else wobj
                cand_vc = self._finite_mv(wsh.get("v_dip_mv"))
                if cand_vc is not None:
                    vc = cand_vc
                    break
            if vc is None:
                return False, "Skipped rc=4 floor update (no verified current-boot hold receipt for this die)."

            # Retain only explicitly validated finite fields from any existing same-die profile
            data: dict = {}
            prev_vc = None
            if os.path.isfile(p):
                try:
                    with open(p, encoding="utf-8") as fh:
                        raw = json.loads(fh.read(), parse_constant=self._reject_json_constant)
                    if (
                        isinstance(raw, dict)
                        and raw.get("die_verified") is True
                        and str(raw.get("die_id_sha256") or "").strip().lower() == die_sha
                    ):
                        prev_vc = self._finite_mv(raw.get("v_closed_mv"))
                        sh = raw.get("shot")
                        if isinstance(sh, dict) and not self._has_nonfinite_json(sh):
                            clean_sh, _sh_errs = AS.validate_warm_shot_dict(sh)
                            if clean_sh is not None:
                                data["shot"] = clean_sh
                        dc = raw.get("d_card_mv")
                        if isinstance(dc, (int, float)) and not isinstance(dc, bool) and math.isfinite(dc) and -250.0 <= float(dc) <= 250.0:
                            data["d_card_mv"] = float(dc)
                except (OSError, ValueError):
                    data = {}

            if prev_vc is not None:
                vc = max(vc, prev_vc)
            data["die_id_sha256"] = die_sha
            data["die_verified"] = True
            data["v_closed_mv"] = int(vc)
            data["v_closed_boot_id"] = bid
            data["v_closed_ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            if self._has_nonfinite_json(data):
                return False, "Skipped rc=4 floor update (non-finite value in receipt)."
            try:
                encoded = json.dumps(data, sort_keys=True, allow_nan=False) + "\n"
                json.loads(encoded, parse_constant=self._reject_json_constant)
            except (TypeError, ValueError):
                return False, "Skipped rc=4 floor update (strict JSON serialization failed)."

            os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
            tmp = "%s.tmp.%d.%d" % (p, os.getpid(), int(time.time() * 1e6))
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(encoded)
                os.replace(tmp, p)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                return False, "Skipped rc=4 floor update (failed writing private receipt)."
            msg = "Recorded verified rc=4 closed-window floor v_closed=%d mV -> next hunt will step shallower." % int(vc)
            self.log(msg)
            return True, msg
        except Exception as e:
            return False, "Skipped rc=4 floor update (%s)." % e

    def _default_snap_path(self) -> str:
        pl = self.card_cfg.get("plan_local", "")
        dd = self.card_cfg.get("die_dump", "")
        if pl and dd:
            return os.path.join(pl, dd)
        return ""

    def _default_plan_path(self) -> str:
        pl = self.card_cfg.get("plan_local", "")
        dd = self.card_cfg.get("die_dump", "")
        pf = (self.card_cfg.get("plan_files", "") or "").split()
        others = [f for f in pf if f != dd]
        if pl and len(others) == 1:
            return os.path.join(pl, others[0])
        return ""

    def log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.status_msg = msg
        self.activity.append("%s  %s" % (ts, msg))
        del self.activity[:-80]

    def _read_last_hunt_detail(self, run_dir: str) -> str:
        """Read the last meaningful non-empty line from run.log or cimp-ui-launcher.out."""
        if not run_dir or not os.path.isdir(run_dir):
            return ""
        for fname in ("run.log", "cimp-ui-launcher.out"):
            p = os.path.join(run_dir, fname)
            if not os.path.isfile(p):
                continue
            try:
                with open(p, errors="replace") as fh:
                    lines = [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
            except OSError:
                continue
            for ln in reversed(lines):
                if not ln.startswith("----"):
                    return ln[:140]
        return ""

    def _record_hunt_exit(self, rc: int) -> None:
        self.last_hunt_rc = rc
        if self._hunt_exit_reported:
            return
        self._hunt_exit_reported = True
        detail = self._read_last_hunt_detail(self.hunt_log_dir)
        hint = _explain_hunt_exit(rc, detail)
        if detail:
            detail = re.sub(r"^#+ RUN (?:stopped|done): (?:unknown outcome: )?", "", detail)
            self.last_hunt_summary = "rc=%d %s (%s)" % (rc, hint, detail[:56])
            self.log("Hunt exited rc=%d: %s" % (rc, detail[:85]))
        else:
            self.last_hunt_summary = "rc=%d | %s" % (rc, hint)
            self.log("Hunt exited rc=%d: %s" % (rc, hint))

    def hunt_alive(self) -> bool:
        if self.hunt_proc is None:
            return False
        rc = self.hunt_proc.poll()
        if rc is None:
            return True
        self._record_hunt_exit(rc)
        self.hunt_proc = None
        return False

    def detect_detached_hunt(self) -> bool:
        """Detect a still-running hunt started outside this UI instance (after detach, restart, or CLI)."""
        if self.hunt_alive():
            self.detached_hunt_run_dir = ""
            self.detached_hunt_pid = None
            self._detached_hunt_starttime = None
            self._detached_hunt_boot_id = ""
            return False
        lock_busy = self._controller_lock_busy()
        base_log = self.cimp.abs_log_dir(self.eff)
        cand_dir = ""
        cand_mtime = 0.0
        if os.path.isdir(base_log):
            for pat in ("aio-*", "*"):
                for p in glob.glob(os.path.join(base_log, pat)):
                    if not os.path.isdir(p):
                        continue
                    bn = os.path.basename(p)
                    if bn in self._cleared_runs:
                        continue
                    rl = os.path.join(p, "run.log")
                    boots = glob.glob(os.path.join(p, "boot-[0-9][0-9].log"))
                    pidf = os.path.join(p, "cimp-ui-launcher.pid")
                    files = [f for f in ([rl, pidf] + boots) if os.path.isfile(f)]
                    if not files:
                        continue
                    mt = max(os.path.getmtime(f) for f in files)
                    if mt > cand_mtime:
                        cand_mtime = mt
                        cand_dir = p
                if cand_dir:
                    break

        if not cand_dir:
            self.detached_hunt_run_dir = ""
            self.detached_hunt_pid = None
            self._detached_hunt_starttime = None
            self._detached_hunt_boot_id = ""
            return False

        # Never adopt a run whose run.log or watch snapshot reports run_ended / FINISHED / STOP file exit
        rl_path = os.path.join(cand_dir, "run.log")
        run_ended = False
        if os.path.isfile(rl_path):
            try:
                with open(rl_path, errors="replace") as fh:
                    rl_lines = fh.read().splitlines()
                hend = getattr(self.cimp, "R_HEND", re.compile(r"^######## RUN (done|stopped: .*) after (\d+) boots"))
                if any(hend.match(ln) or "stop file" in ln.lower() for ln in rl_lines):
                    run_ended = True
            except OSError:
                pass

        ws = self.watch_snap or {}
        ws_run = str(ws.get("run") or "").strip()
        cand_name = os.path.basename(cand_dir.rstrip("/"))
        if ws and (not ws_run or ws_run == cand_name):
            ws_phase = ws.get("phase") or ("", "")
            ws_pname = str(ws_phase[0] or "").upper()
            ws_pwords = str(ws_phase[1] or "").lower()
            if ws.get("run_ended") or ws_pname in ("FINISHED", "STOPPED") or "stop file" in ws_pwords:
                run_ended = True

        if run_ended:
            if self._adopted_hunt_run_dir == cand_dir:
                bt_end, mt_end = _latest_boot_log_text(cand_dir)
                keep_adopted_hold = bool(
                    bt_end
                    and re.search(r"^>>> GOLDILOCKS HELD\b", bt_end, re.M)
                    and not re.search(r"^>>> STALL DSOV0 HELD\b", bt_end, re.M)
                    and (not self._adopted_hunt_t or mt_end >= self._adopted_hunt_t)
                )
                if not keep_adopted_hold:
                    self._adopted_hunt_run_dir = ""
                    self._adopted_hunt_t = 0.0
            self.detached_hunt_run_dir = ""
            self.detached_hunt_pid = None
            self._detached_hunt_starttime = None
            self._detached_hunt_boot_id = ""
            return False

        # Verify JSON launcher PID metadata: require matching local boot_id AND live /proc/<pid>/stat starttime
        alive_pid: int | None = None
        alive_starttime: int | None = None
        alive_boot_id: str = ""
        pidf = os.path.join(cand_dir, "cimp-ui-launcher.pid")
        if os.path.isfile(pidf):
            try:
                with open(pidf, encoding="utf-8") as fh:
                    meta = json.load(fh)
                if isinstance(meta, dict):
                    pid_val = meta.get("pid")
                    rec_st_raw = meta.get("starttime")
                    rec_bid = str(meta.get("boot_id") or "").strip()
                    local_bid = _read_local_boot_id()
                    if (
                        isinstance(pid_val, int)
                        and not isinstance(pid_val, bool)
                        and pid_val > 1
                        and rec_st_raw is not None
                        and not isinstance(rec_st_raw, bool)
                        and rec_bid
                        and local_bid
                        and rec_bid == local_bid
                    ):
                        rec_st = int(rec_st_raw)
                        os.kill(pid_val, 0)
                        live_st = _read_proc_starttime(pid_val)
                        if live_st is not None and live_st == rec_st:
                            alive_pid = pid_val
                            alive_starttime = live_st
                            alive_boot_id = local_bid
            except (OverflowError, OSError, ValueError, TypeError):
                alive_pid = None

        if alive_pid is not None:
            if self._adopted_hunt_run_dir != cand_dir:
                self._adopted_hunt_run_dir = cand_dir
                bt_adopt, mt_adopt = _latest_boot_log_text(cand_dir)
                if bt_adopt and "HELD" in bt_adopt:
                    self._adopted_hunt_t = max(time.time(), mt_adopt + 1.0)
                else:
                    self._adopted_hunt_t = time.time() - 0.05
            self.detached_hunt_pid = alive_pid
            self._detached_hunt_starttime = alive_starttime
            self._detached_hunt_boot_id = alive_boot_id
            self.detached_hunt_run_dir = cand_dir
            if not self.hunt_stop_file:
                self.hunt_stop_file = os.path.join(cand_dir, "STOP")
            return True

        now = time.time()
        fresh = (now - cand_mtime) < 150.0 and (not self._last_cycle_t or cand_mtime > self._last_cycle_t)
        if lock_busy and not run_ended and fresh:
            if self._adopted_hunt_run_dir != cand_dir:
                self._adopted_hunt_run_dir = cand_dir
                bt_adopt, mt_adopt = _latest_boot_log_text(cand_dir)
                if bt_adopt and "HELD" in bt_adopt:
                    self._adopted_hunt_t = max(now, mt_adopt + 1.0)
                else:
                    self._adopted_hunt_t = now - 0.05
            self.detached_hunt_pid = None
            self._detached_hunt_starttime = None
            self._detached_hunt_boot_id = ""
            self.detached_hunt_run_dir = cand_dir
            if not self.hunt_stop_file:
                self.hunt_stop_file = os.path.join(cand_dir, "STOP")
            return True

        self.detached_hunt_run_dir = ""
        self.detached_hunt_pid = None
        self._detached_hunt_starttime = None
        self._detached_hunt_boot_id = ""
        return False

    def detached_hunt_active(self) -> bool:
        """True if an adopted detached hunt is active (verified live PID or active lock with open run dir)."""
        if self.hunt_alive():
            return False
        if self.detached_hunt_pid is not None:
            try:
                os.kill(self.detached_hunt_pid, 0)
            except (OverflowError, OSError, ValueError, TypeError):
                self.detached_hunt_pid = None
                self.detached_hunt_run_dir = ""
                self._detached_hunt_starttime = None
                self._detached_hunt_boot_id = ""
                return False
            local_bid = _read_local_boot_id()
            live_st = _read_proc_starttime(self.detached_hunt_pid)
            if (
                not local_bid
                or not self._detached_hunt_boot_id
                or self._detached_hunt_boot_id != local_bid
                or live_st is None
                or self._detached_hunt_starttime is None
                or live_st != self._detached_hunt_starttime
            ):
                self.detached_hunt_pid = None
                self.detached_hunt_run_dir = ""
                self._detached_hunt_starttime = None
                self._detached_hunt_boot_id = ""
                return False
            return True
        return bool(self.detached_hunt_run_dir and self._controller_lock_busy())

    def _active_session_run_dir(self) -> tuple[str, float]:
        """Return (run_dir, min_hold_mtime) for a run launched or adopted live during this UI session."""
        if self.hunt_log_dir:
            return self.hunt_log_dir, self.session_start_t
        if self.detached_hunt_run_dir:
            return self.detached_hunt_run_dir, (self._adopted_hunt_t or self.session_start_t)
        if self._adopted_hunt_run_dir:
            bn = os.path.basename(self._adopted_hunt_run_dir.rstrip("/"))
            if bn not in self._cleared_runs and os.path.isdir(self._adopted_hunt_run_dir):
                return self._adopted_hunt_run_dir, (self._adopted_hunt_t or self.session_start_t)
        return "", self.session_start_t

    def _note_boot_id(self, bid: str) -> None:
        """Reset per-window hold/arm-check results whenever the bench boot_id changes."""
        bid = (bid or "").strip()
        if not bid:
            return
        if self._last_known_boot_id and bid != self._last_known_boot_id:
            self.arm_check_ok = None
            self.goldilocks_seen = False
            self._auto_advanced_hold = False
            self.live_temp_hold_optin = False
        self._last_known_boot_id = bid

    def _invalidate_preburn(self) -> None:
        """Clear all Stage 5/6 verification state whenever plan, snapshot, hunt, arm-check, burn or cycle changes."""
        self.ctrl_status = None
        self.ctrl_status_t = 0.0
        self.tree_clean = None
        self.preburn_local_ok = False
        self.tool_shas = {}
        self.preburn_brief = None
        self.preburn_paths = None
        self.ai_confirmed = False
        self.ai_confirmed_sha = ""

    def clear_verify_receipt(self) -> None:
        """Clear Stage 7 verification receipt so stale [COMPLETE]/[PARTIAL] never lingers across later burns/plans."""
        self.verify_rc = None
        self.verify_output = []
        self.after_snap_path = ""
        self.after_info = None
        self.verify_clear_refused = False
        self.verify_clear_refused_reason = ""
        self.verify_clear_recovery_loc = ""
        self.media_acked_card = ""
        self.media_test_result = None
        self.media_test_receipt_path = ""
        self.media_test_receipt_sha256 = ""
        self.media_test_groups = []
        self.media_test_offer_pending = False
        self.done_stages.discard(7)

    def _record_bench_conflict(self, obj, *, kind: str = "conflict", live: bool = False) -> None:
        info = _conflict_info_from_obj(obj, profile=self.profile)
        if not info:
            return
        self.bench_conflict_kind = kind
        self.bench_conflict_msg = info["msg"]
        self.bench_conflict_profiles = list(info["profiles"])
        self.bench_conflict_files = list(info["files"])
        self.bench_conflict_rebind_cmd = info["rebind_cmd"]
        if live:
            self._bench_conflict_live = True

    def _clear_bench_conflict(self) -> None:
        self.bench_conflict_kind = ""
        self.bench_conflict_msg = ""
        self.bench_conflict_profiles = []
        self.bench_conflict_files = []
        self.bench_conflict_rebind_cmd = ""
        self._bench_conflict_live = False

    def _has_bench_conflict(self) -> bool:
        return bool(self.bench_conflict_msg)

    def _missing_bench_identity(self) -> tuple[bool, str]:
        if hasattr(cp, "require_bench_identity"):
            ok, msg = cp.require_bench_identity(self.cimp, self.profile, cfg=self.eff)
            return (not ok), msg
        return False, ""

    def _refresh_bench_conflict(self, for_cycle: bool = False) -> bool:
        lm = self._last_live_macs or None
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff, live_macs=lm)
        if _is_conflict_sentinel(bs):
            c_kind = "unidentified_owed" if bs.get("_unidentified_owed") else "conflict"
            self._record_bench_conflict(bs, kind=c_kind)
            self.suspect = None
            self.verify_required = None
            return True
        if hasattr(cp, "check_unidentified_owed_records"):
            try:
                ok_unid, unid_msg = cp.check_unidentified_owed_records(self.cimp, profile=self.profile)
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e, kind="conflict")
                self.suspect = None
                self.verify_required = None
                return True
            if not ok_unid:
                self.bench_conflict_kind = "unidentified_owed"
                self.bench_conflict_msg = unid_msg
                self.bench_conflict_profiles = []
                self.bench_conflict_files = []
                self.bench_conflict_rebind_cmd = "./cimp burnstate rebind --profile %s" % self.profile
                self._bench_conflict_live = False
                self.suspect = None
                self.verify_required = None
                return True
        if hasattr(cp, "check_no_extended_state"):
            try:
                ok_ext, ext_msg = _call_with_supported_kwargs(
                    cp.check_no_extended_state,
                    self.cimp, self.profile, self.card_label, cfg=self.eff, live_macs=lm, bs=bs,
                    for_cycle=for_cycle,
                )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e, kind="conflict")
                self.suspect = None
                self.verify_required = None
                return True
            if not ok_ext:
                self.bench_conflict_kind = "extended_state"
                self.bench_conflict_msg = ext_msg
                self.bench_conflict_profiles = []
                self.bench_conflict_files = []
                self.bench_conflict_rebind_cmd = ""
                self._bench_conflict_live = False
                self.suspect = None
                self.verify_required = None
                return True
        if self._bench_conflict_live and self.bench_conflict_msg:
            return True
        self._clear_bench_conflict()
        return False

    def _bench_conflict_refusal(self) -> str:
        if self.bench_conflict_kind in ("unidentified_owed", "extended_state") and self.bench_conflict_msg:
            msg = self.bench_conflict_msg.strip()
            return msg if msg.startswith("REFUSED:") else ("REFUSED: %s" % msg)
        if _one_profile_exit_cmds(self.bench_conflict_msg):
            msg = self.bench_conflict_msg.strip()
            return msg if msg.startswith("REFUSED:") else ("REFUSED: BENCH IDENTITY CONFLICT (%s)." % msg)
        cmd = self.bench_conflict_rebind_cmd or ("./cimp burnstate rebind --profile %s" % self.profile)
        return "REFUSED: BENCH IDENTITY CONFLICT (%s). Run '%s' (type REBIND %s on a TTY)." % (
            self.bench_conflict_msg or "conflicting bench profiles", cmd, self.profile,
        )

    def _check_local_bench_preflight(self, *, check_extended: bool = True, for_cycle: bool = False) -> tuple[bool, str]:
        if getattr(self, "update_applied", False):
            return False, "REFUSED: CiMP was updated on disk; restart `./cimp start` before running bench actions."
        if self._refresh_bench_conflict(for_cycle=for_cycle):
            if check_extended or self.bench_conflict_kind != "extended_state":
                return False, self._bench_conflict_refusal()
        missing_id, id_msg = self._missing_bench_identity()
        if missing_id:
            return False, id_msg
        return True, ""

    def _controller_lock_busy(self) -> bool:
        """Check controller bench lock without ever confusing a BenchIdentityConflictError for lock-busy."""
        try:
            return bool(self.cimp.controller_lock_busy(self.profile))
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            return False

    def _get_verify_required(self) -> dict | None:
        try:
            vr = cp.get_verify_required(self.cimp, self.profile, self.card_label, cfg=self.eff)
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            self.verify_required = None
            return None
        if _is_conflict_sentinel(vr):
            self._record_bench_conflict(vr)
            self.verify_required = None
            return None
        self.verify_required = vr
        if isinstance(vr, dict) and not _is_raw_corrupt_vr(vr):
            vr_card = str(vr.get("card") or "").strip()
            if not vr_card or not self.card_label or vr_card == self.card_label:
                vrc = vr.get("rc")
                if isinstance(vrc, int) and not isinstance(vrc, bool):
                    self.last_burn_rc_for_verify = vrc
                    self.last_burn_is_legacy_unknown = False
                elif vrc == "unknown" and not vr.get("corrupt"):
                    self.last_burn_rc_for_verify = None
                    self.last_burn_is_legacy_unknown = True
        return vr

    def _abandon_card_label(self, vr: dict | None = None) -> str:
        """Return the required card label for ABANDON <card> (vr['card'] when non-empty, else active card_label)."""
        vr = vr if vr is not None else self.verify_required
        if isinstance(vr, dict) and not _is_raw_corrupt_vr(vr) and not _is_conflict_sentinel(vr):
            vr_card = str(vr.get("card") or "").strip()
            if vr_card:
                return vr_card
        return (self.card_label or "").strip() or "default"

    def _effective_last_verify_rc(self, bs: dict | None = None, vr: dict | None = None) -> int | None:
        if bs is None:
            bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if isinstance(bs, dict) and not _is_bad_sentinel_bid(str(bs.get("armed_boot_id") or "")):
            cur_vr = vr if vr is not None else self.verify_required
            if isinstance(cur_vr, dict) and not _is_raw_corrupt_vr(cur_vr) and not _is_conflict_sentinel(cur_vr):
                lvr, _lv_bid, _lv_dsov = _vr_verify_meta(bs, cur_vr)
                if isinstance(lvr, int) and not isinstance(lvr, bool):
                    self.last_verify_rc = lvr
                    return lvr
                return None
            lvr = bs.get("last_verify_rc")
            if isinstance(lvr, int) and not isinstance(lvr, bool):
                self.last_verify_rc = lvr
                return lvr
        if isinstance(self.last_verify_rc, int) and not isinstance(self.last_verify_rc, bool):
            return self.last_verify_rc
        if isinstance(self.verify_rc, int) and not isinstance(self.verify_rc, bool):
            return self.verify_rc
        return None

    def _has_cold_verify_fail_for_abandon(self, vr: dict | None = None, bs: dict | None = None) -> bool:
        """True when a cold DSOV=1 verify on a new boot recorded rc in (1, 3, 5) for THIS verify_required entry."""
        vr = vr if vr is not None else self._get_verify_required()
        if not isinstance(vr, dict) or _is_raw_corrupt_vr(vr) or _is_conflict_sentinel(vr):
            return False
        if bs is None:
            bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if not isinstance(bs, dict) or _is_bad_sentinel_bid(str(bs.get("armed_boot_id") or "")):
            return False
        burn_bid = str(vr.get("burn_boot_id") or self.burn_boot_id or "").strip()
        lvr, lv_bid, lv_dsov = _vr_verify_meta(bs, vr)
        return bool(
            isinstance(lvr, int)
            and not isinstance(lvr, bool)
            and lvr in (vb.RC_REFUSED, vb.RC_FAULT, vb.RC_WRONG_CARD)
            and lv_dsov == 1
            and bool(lv_bid)
            and (not burn_bid or lv_bid != burn_bid)
        )

    def _verify_failed_needs_abandon(self) -> bool:
        """True when verify_required is owed and a cold DSOV=1 verify already returned rc in (1, 3, 5)."""
        if not self._verify_owed():
            return False
        return self._has_cold_verify_fail_for_abandon()

    def _partial_pending_refusal(self) -> str:
        """The do-NOT-cold-boot refusal while a half-taken row is pending, else ''."""
        pp = self._get_partial_pending()
        return ("REFUSED: " + cp.format_partial_pending_warning(pp[0])) if pp else ""

    def _no_cold_advice(self, msg: str) -> str:
        """Cold-cycle advice, replaced while a row is or may be half written: a cold boot would apply it for good."""
        fault = self._burn_fault_uncycled()
        return self._partial_pending_refusal() or ("REFUSED: " + fault if fault else msg)

    def _window_consumed_refusal(self, tail: str) -> str:
        by = self.window_consumed_by if self.window_consumed_by in ("arm-check", "burn") else "arm-check or burn"
        return self._no_cold_advice("REFUSED: held window was consumed by %s; %s" % (by, tail))

    def _verify_owed_replace_refusal(self) -> str:
        return self._no_cold_advice(self._verify_owed_replace_refusal_raw())

    def _verify_owed_replace_refusal_raw(self) -> str:
        ok_ab, _why_ab = self.can_abandon_verify_required()
        if ok_ab:
            ab_card = self._abandon_card_label()
            lvr = self._effective_last_verify_rc()
            if lvr in (vb.RC_REFUSED, vb.RC_FAULT, vb.RC_WRONG_CARD):
                return (
                    "REFUSED: cold verify is owed on the last burn (last verify rc=%d): "
                    "press Stage 7 [A] ABANDON %s or run ./cimp burn resolve --card %s"
                    % (lvr, ab_card, ab_card)
                )
            return (
                "REFUSED: cold verify is owed on the last burn: "
                "finish Stage 7 [V] or press Stage 7 [A] ABANDON %s / ./cimp burn resolve --card %s"
                % (ab_card, ab_card)
            )
        return "REFUSED: cold verify is owed on the last burn: finish Stage 7 [C] -> [V] first."

    def _verify_owed(self) -> bool:
        return bool(self.verify_persist_failed or (self._get_verify_required() is not None))

    def _check_verify_not_owed(self) -> tuple[bool, str]:
        ok, why = self._check_verify_not_owed_raw()
        if ok or self._has_bench_conflict():
            return ok, why
        return False, self._no_cold_advice(why)

    def _check_verify_not_owed_raw(self) -> tuple[bool, str]:
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        if self.verify_persist_failed:
            return (
                False,
                "REFUSED: cold verify owed (could not persist verify-owed state); "
                "run Stage 7 [C] then [V] before continuing.",
            )
        vr = self._get_verify_required()
        if self._has_bench_conflict():
            return False, self._bench_conflict_refusal()
        if vr is None:
            return True, ""
        try:
            ok, msg = cp.check_verify_not_owed(self.cimp, self.profile, self.card_label, cfg=self.eff)
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            return False, self._bench_conflict_refusal()
        if not ok and msg:
            return False, msg
        if _is_raw_corrupt_vr(vr):
            return False, _CORRUPT_BURNSTATE_MSG
        return False, "REFUSED: cold verify owed: run Stage 7 [V]"

    def _get_suspect(self) -> dict | None:
        try:
            sp = cp.get_suspect(self.cimp, self.profile, self.card_label, cfg=self.eff)
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            self.suspect = None
            return None
        if _is_conflict_sentinel(sp):
            self._record_bench_conflict(sp)
            self.suspect = None
            return None
        self.suspect = sp
        if isinstance(sp, dict) and not sp.get("corrupt"):
            sp_card = str(sp.get("card") or "").strip()
            if not sp_card or not self.card_label or sp_card == self.card_label:
                src_rc = sp.get("burn_rc") if sp.get("burn_rc") is not None else sp.get("rc")
                if self.last_burn_rc_for_verify is None and isinstance(src_rc, int) and not isinstance(src_rc, bool):
                    self.last_burn_rc_for_verify = src_rc
                elif src_rc == "unknown" and not sp.get("corrupt"):
                    self.last_burn_is_legacy_unknown = True
        return sp

    def _get_suspect_list(self) -> list[dict]:
        """Return ALL active persisted suspect entries (empty on bench identity conflict)."""
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if _is_conflict_sentinel(bs):
            self._record_bench_conflict(bs)
            self.suspect = None
            return []
        out: list[dict] = []
        if isinstance(bs, dict):
            if str(bs.get("armed_boot_id") or "").strip() == "__corrupt__":
                return [{"corrupt": True, "reason": "corrupt_burnstate", "card": self.card_label}]
            if hasattr(cp, "_extract_susp_list"):
                try:
                    raw = cp._extract_susp_list(bs)
                    if isinstance(raw, list):
                        out = [dict(x) for x in raw if isinstance(x, dict) and x]
                except (TypeError, ValueError, AttributeError):
                    out = []
            if not out:
                raw_list = bs.get("suspect_list")
                if isinstance(raw_list, list):
                    out = [dict(x) for x in raw_list if isinstance(x, dict) and x]
                elif isinstance(bs.get("suspect"), dict) and bs.get("suspect"):
                    out = [dict(bs["suspect"])]
        if not out:
            sp_one = self._get_suspect()
            if isinstance(sp_one, dict) and not _is_conflict_sentinel(sp_one):
                out = [dict(sp_one)]
        return out

    def _suspect_scope(self) -> tuple[bool, list[str]]:
        """Return (active_card_is_suspect, other_suspect_cards) from persisted suspect list."""
        if self._has_bench_conflict():
            return False, []
        slist = self._get_suspect_list()
        if not slist:
            return False, []
        want_card = (self.card_label or "").strip()
        active_hit = False
        other_cards: list[str] = []
        for sp in slist:
            if not isinstance(sp, dict):
                continue
            if sp.get("corrupt"):
                active_hit = True
                continue
            sc = str(sp.get("card") or "").strip()
            if not sc or not want_card or sc == want_card:
                active_hit = True
            elif sc not in other_cards:
                other_cards.append(sc)
        return active_hit, other_cards

    def _suspect_banner_prefix(self) -> str:
        active_hit, other_cards = self._suspect_scope()
        if active_hit:
            return "CARD SUSPECT"
        if other_cards:
            return "OTHER CARD SUSPECT (%s)" % ", ".join(other_cards)
        return "CARD SUSPECT"

    def _is_suspect(self) -> bool:
        """Never returns True on a bench identity conflict (conflict has its own dedicated panel)."""
        sp = self._get_suspect()
        return sp is not None and not self._has_bench_conflict()

    def _check_not_suspect(self) -> tuple[bool, str]:
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        sp = self._get_suspect()
        if self._has_bench_conflict():
            return False, self._bench_conflict_refusal()
        if sp is None:
            return True, ""
        try:
            ok, msg = cp.check_not_suspect(self.cimp, self.profile, self.card_label, cfg=self.eff)
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            return False, self._bench_conflict_refusal()
        if not ok and msg:
            return False, msg
        if isinstance(sp, dict) and sp.get("corrupt"):
            return False, _CORRUPT_BURNSTATE_MSG
        return False, "REFUSED: card marked SUSPECT; review journal and clear via Stage 7 [S] or [U]"

    def _get_media_functional_owed(self, die_id_sha256: str = "") -> dict | None:
        want_die = (die_id_sha256 or _snapshot_die_id_sha256(self.snap_path, self.info)).strip().lower()
        lm = self._last_live_macs or None
        try:
            mf = _call_with_supported_kwargs(
                cp.get_media_functional_owed,
                self.cimp, self.profile, self.card_label,
                cfg=self.eff, die_id_sha256=want_die, snapshot_path=self.snap_path, live_macs=lm,
            )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            self.media_functional_owed = None
            return None
        if _is_conflict_sentinel(mf):
            self._record_bench_conflict(mf)
            self.media_functional_owed = None
            return None
        self.media_functional_owed = mf
        return mf

    def _is_media_functional_owed(self) -> bool:
        mf = self._get_media_functional_owed()
        return mf is not None and not self._has_bench_conflict()

    def _check_media_functional_not_owed(self, die_id_sha256: str = "") -> tuple[bool, str]:
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        want_die = (die_id_sha256 or _snapshot_die_id_sha256(self.snap_path, self.info)).strip().lower()
        mf = self._get_media_functional_owed(die_id_sha256=want_die)
        if self._has_bench_conflict():
            return False, self._bench_conflict_refusal()
        if mf is None:
            return True, ""
        lm = self._last_live_macs or None
        try:
            ok, msg = _call_with_supported_kwargs(
                cp.check_media_functional_not_owed,
                self.cimp, self.profile, self.card_label,
                cfg=self.eff, die_id_sha256=want_die, snapshot_path=self.snap_path, live_macs=lm,
            )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            return False, self._bench_conflict_refusal()
        if not ok and msg:
            return False, msg
        if isinstance(mf, dict) and mf.get("corrupt"):
            return False, _CORRUPT_BURNSTATE_MSG
        c_lbl = str((mf or {}).get("card") or self.card_label or "<card>").strip() or "<card>"
        return (
            False,
            "REFUSED: media engines unverified (media_functional_owed); run functional tests and clear via Stage 7 [K] (MEDIA OK %s)"
            % c_lbl,
        )

    def _get_partial_pending(self) -> list[dict]:
        if not hasattr(cp, "get_partial_pending"):
            return []
        lm = self._last_live_macs or None
        try:
            pp = _call_with_supported_kwargs(
                cp.get_partial_pending,
                self.cimp, self.profile, self.card_label, cfg=self.eff, live_macs=lm,
            )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            return []
        if not isinstance(pp, list) or not pp:
            return []
        if isinstance(pp[0], dict) and (pp[0].get("conflict") or pp[0].get("corrupt")):
            if pp[0].get("conflict"):
                self._record_bench_conflict(pp[0])
            return []
        return [dict(x) for x in pp if isinstance(x, dict)]

    def _is_partial_pending(self) -> bool:
        return bool(self._get_partial_pending()) and not self._has_bench_conflict()

    def _check_partial_pending_not_owed(self) -> tuple[bool, str]:
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        pp = self._get_partial_pending()
        if pp:
            return False, "REFUSED: " + cp.format_partial_pending_warning(pp[0])
        return True, ""

    def _get_replan_required(self, die_id_sha256: str = "") -> list[dict]:
        """Return active replan_required entries matching active die_id (legacy die-less entries fail closed bench-wide)."""
        want_die = (die_id_sha256 or _snapshot_die_id_sha256(self.snap_path, self.info)).strip().lower()
        lm = self._last_live_macs or None
        if hasattr(cp, "get_replan_required"):
            try:
                kw = {"cfg": self.eff, "die_id_sha256": want_die}
                if lm:
                    kw["live_macs"] = lm
                res = _call_with_supported_kwargs(
                    cp.get_replan_required, self.cimp, self.profile, self.card_label, **kw,
                )
                if isinstance(res, list):
                    return [dict(x) for x in res if isinstance(x, dict)]
                if isinstance(res, dict) and not _is_conflict_sentinel(res) and not res.get("corrupt"):
                    return [dict(res)]
                return []
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
                return []
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff, live_macs=lm)
        if _is_conflict_sentinel(bs):
            self._record_bench_conflict(bs)
            return []
        if str(bs.get("armed_boot_id") or "").strip() in ("__corrupt__", "__unsupported_format__"):
            return []
        raw_rp = bs.get("replan_required")
        raw_list = bs.get("replan_required_list")
        out: list[dict] = []
        if isinstance(raw_rp, list):
            out = [dict(x) for x in raw_rp if isinstance(x, dict) and x]
        elif isinstance(raw_rp, dict) and raw_rp:
            out = [dict(raw_rp)]
        elif isinstance(raw_list, list):
            out = [dict(x) for x in raw_list if isinstance(x, dict) and x]
        filtered: list[dict] = []
        for rp in out:
            rp_die = str(rp.get("die_id_sha256") or "").strip().lower()
            if not rp_die or not want_die or rp_die == want_die:
                filtered.append(rp)
        return filtered

    def _format_replan_block_msg(self, replans: list[dict], *, want_die: str = "") -> str:
        rp0 = replans[0] if replans else None
        if hasattr(cp, "_format_replan_refusal"):
            return cp._format_replan_refusal(self.card_label, blocking_rp=rp0, want_die=want_die)
        rp_card = str((rp0 or {}).get("card") or "").strip() if isinstance(rp0, dict) else ""
        if rp_card and rp_card != self.card_label:
            return (
                "REFUSED: replan required for card %r (active session %r); "
                "capture a fresh cold snapshot for %s via Stage 1 [R] -> Stage 2 -> Stage 3."
                % (rp_card, self.card_label, rp_card)
            )
        return (
            "REFUSED: replan required after abandoned burn; "
            "capture a fresh cold snapshot (Stage 1 [R]) -> Stage 2 -> Stage 3 before continuing."
        )

    def _replan_required_active(self) -> bool:
        return bool(self._get_replan_required())

    def _match_fresh_cold_capture(self, snap_path: str, snap_sha: str) -> tuple[bool, str, str]:
        """True only if snap_path's exact + canonical SHA is already recorded in fresh_cold_captures after abandon_ts on a new boot."""
        ssha = (snap_sha or "").strip().lower()
        csha = _canonical_snapshot_sha256(snap_path)
        if not ssha:
            return False, "", ""
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if _is_conflict_sentinel(bs) or str(bs.get("armed_boot_id") or "").strip() == "__corrupt__":
            return False, "", ""
        entries = bs.get("fresh_cold_captures")
        if not isinstance(entries, list) or not entries:
            return False, "", ""
        replans = self._get_replan_required()
        abandon_bids = {str(rp.get("burn_boot_id") or "").strip() for rp in replans if str(rp.get("burn_boot_id") or "").strip()}
        min_ts = 0.0
        for rp in replans:
            t_ab = _parse_utc_ts(rp.get("abandon_ts") or rp.get("ts") or "")
            if t_ab > min_ts:
                min_ts = t_ab
        for ent in reversed(entries):
            if not isinstance(ent, dict):
                continue
            ent_sha = str(ent.get("snapshot_sha256") or ent.get("sha256") or "").strip().lower()
            ent_csha = str(ent.get("canonical_sha256") or ent.get("snapshot_canonical_sha256") or "").strip().lower()
            if ent_sha != ssha:
                continue
            if ent_csha and csha and ent_csha != csha:
                continue
            ent_bid = str(ent.get("boot_id") or ent.get("captured_boot_id") or "").strip()
            ent_ts = str(ent.get("ts") or ent.get("captured_ts") or "").strip()
            if abandon_bids and (not ent_bid or ent_bid in abandon_bids):
                continue
            if min_ts > 0.0:
                t_cap = _parse_utc_ts(ent_ts)
                if t_cap <= 0.0 or t_cap < min_ts:
                    continue
            return True, ent_bid, ent_ts
        return False, "", ""

    def _entry_matches_active_card(self, ent: dict | None) -> bool:
        if not isinstance(ent, dict):
            return False
        ec = str(ent.get("card") or "").strip()
        return (not ec) or (not self.card_label) or (ec == self.card_label)

    def _format_fault_burn_tag(self) -> str:
        """Return 'rc=3' or 'legacy burn, exit code not recorded' for PARTIAL AFTER FAULT labels."""
        eff_rc = self._effective_last_burn_rc()
        if eff_rc is not None:
            return "rc=%s" % eff_rc
        if self.last_burn_is_legacy_unknown:
            return "legacy burn, exit code not recorded"
        vr = self.verify_required
        if isinstance(vr, dict) and self._entry_matches_active_card(vr) and vr.get("rc") == "unknown" and not vr.get("corrupt"):
            return "legacy burn, exit code not recorded"
        sp = self.suspect
        if isinstance(sp, dict) and self._entry_matches_active_card(sp) and sp.get("burn_rc") == "unknown" and not sp.get("corrupt"):
            return "legacy burn, exit code not recorded"
        return "rc=unknown"

    def _partial_without_fault(self) -> bool:
        """True when a PARTIAL verdict needs no fault label: the burn exited cleanly, or nothing was ever burned."""
        return self.verify_no_burn or _is_clean_partial_burn_rc(self._effective_last_burn_rc())

    def _burn_fault_uncycled(self) -> str:
        """KEEP THE POWER ON, while a burn that may have ended inside a row is not cold-cycled yet; else ""."""
        if not self._armed_or_cold_cycle_required():
            return ""
        if self.verify_persist_failed:  # the record on disk is stale; this session knows how the burn ended
            return cp.burn_fault_note(self.last_burn_rc_for_verify)
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        return cp.burn_fault_uncycled(self.cimp, self.profile, bs)

    def _past_burn_note(self, note: str) -> str:
        """A stored burn note for the screen: after a cold cycle, KEEP THE POWER ON no longer applies."""
        m = re.match(r"KEEP THE POWER ON: (.+?), a row may be half written\.", note)
        return "%s; cold-cycled since then." % m.group(1) if m and not self._armed_or_cold_cycle_required() else note

    def _effective_last_burn_rc(self) -> int | None:
        """Return the tracked/persisted burn exit code that led to the current Stage 7 verification."""
        if self.last_burn_rc_for_verify is not None:
            return self.last_burn_rc_for_verify
        if self.last_burn_is_legacy_unknown:
            return None
        vr = self.verify_required
        if isinstance(vr, dict) and not _is_raw_corrupt_vr(vr) and self._entry_matches_active_card(vr):
            vrc = vr.get("rc")
            if isinstance(vrc, int) and not isinstance(vrc, bool):
                return vrc
        sp = self.suspect
        if isinstance(sp, dict) and not sp.get("corrupt") and self._entry_matches_active_card(sp):
            src_rc = sp.get("burn_rc") if sp.get("burn_rc") is not None else sp.get("rc")
            if isinstance(src_rc, int) and not isinstance(src_rc, bool):
                return src_rc
        if self.burn_rc is not None:
            return self.burn_rc
        if self.persisted_burn_rc is not None and self.persisted_burn_card == self.card_label:
            return self.persisted_burn_rc
        return None

    def _check_plan_not_abandoned(
        self,
        plan_sha: str = "",
        snap_sha: str = "",
        snap_path: str = "",
        require_cleared_replan: bool = True,
    ) -> tuple[bool, str]:
        """Refuse reusing an abandoned/retired plan or snapshot (including whitespace-reformatted copies) or proceeding while replan_required is active."""
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        psha = (plan_sha or self.plan_sha or "").strip().lower()
        ssha = (snap_sha or self.snap_sha or "").strip().lower()
        use_sp = snap_path or self.snap_path
        if not psha and self.plan_path and os.path.isfile(self.plan_path):
            try:
                psha = fc.sha256_file(self.plan_path).strip().lower()
            except OSError:
                psha = ""
        if not ssha and use_sp and os.path.isfile(use_sp):
            try:
                ssha = fc.sha256_file(use_sp).strip().lower()
            except OSError:
                ssha = ""
        csha = _canonical_snapshot_sha256(use_sp) if use_sp else ""
        dsha = _snapshot_die_id_sha256(use_sp, self.info if use_sp == self.snap_path else None)
        if psha or ssha or csha or dsha:
            try:
                ok, msg = _call_with_supported_kwargs(
                    cp.check_plan_not_abandoned,
                    self.cimp, self.profile,
                    plan_sha256=psha, snapshot_sha256=ssha,
                    cfg=self.eff,
                    snapshot_canonical_sha256=csha,
                    snapshot_path=use_sp,
                    card_label=self.card_label,
                    die_id_sha256=dsha,
                    allow_fresh_replan=(not require_cleared_replan),
                    fresh_capture=bool(self.snap_fresh_capture),
                    captured_boot_id=self.snap_captured_boot_id,
                    captured_ts=self.snap_captured_ts,
                )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
                return False, self._bench_conflict_refusal()
            except (OSError, ValueError) as e:
                return False, "REFUSED: could not check abandoned-plan journal: %s" % e
            if not ok:
                if "Stage 1 [R]" not in (msg or ""):
                    base = (msg or "REFUSED: this plan/snapshot pair was abandoned after an unverified burn").rstrip(".")
                    msg = "%s; capture a fresh cold snapshot (Stage 1 [R]) and re-plan in Stage 2 -> Stage 3." % base
                return False, msg
        replans = self._get_replan_required(die_id_sha256=dsha)
        if replans:
            ab_bids = {
                str(rp.get("burn_boot_id") or "").strip()
                for rp in replans if str(rp.get("burn_boot_id") or "").strip()
            }
            proven_fresh_new_boot = (
                (not require_cleared_replan)
                and bool(self.snap_fresh_capture)
                and (not ab_bids or (bool(self.snap_captured_boot_id) and self.snap_captured_boot_id not in ab_bids))
            )
            # Block canonical-identical copies loaded from disk ([L]), while allowing a proven post-abandon fresh [R]
            # capture on a new boot (e.g. 0 rows programmed before abandon -> identical silicon content).
            if csha and not proven_fresh_new_boot:
                for rp in replans:
                    ab_c = str(rp.get("abandoned_snapshot_canonical_sha256") or rp.get("canonical_snapshot_sha256") or "").strip().lower()
                    if ab_c and csha == ab_c:
                        return False, self._format_replan_block_msg([rp], want_die=dsha)
                    ab_sp = str(rp.get("abandoned_snapshot_path") or "").strip()
                    if ab_sp and os.path.isfile(ab_sp) and _canonical_snapshot_sha256(ab_sp) == csha:
                        return False, self._format_replan_block_msg([rp], want_die=dsha)
            if require_cleared_replan:
                return False, self._format_replan_block_msg(replans, want_die=dsha)
        return True, ""

    def _replan_capture_same_boot(self) -> bool:
        """True when the loaded fresh capture was read on a boot an active replan entry blocks (burn/abandon boot)."""
        if not self.info or not self.snap_fresh_capture or not self.snap_captured_boot_id:
            return False
        blocked = set()
        for rp in self._get_replan_required():
            for b in [rp.get("burn_boot_id"), rp.get("abandon_boot_id")] + list(rp.get("seen_boot_ids") or []):
                if isinstance(b, str) and b.strip():
                    blocked.add(b.strip())
        return self.snap_captured_boot_id in blocked

    def _fresh_replan_ready(self) -> bool:
        """True ONLY when a fresh Stage 1 [R] capture would actually pass lock_plan_and_brief."""
        if not self.info or not self.snap_fresh_capture or self.retired_snapshot_reason:
            return False
        replans = self._get_replan_required()
        if replans:
            ab_bids = {
                str(rp.get("burn_boot_id") or "").strip()
                for rp in replans if str(rp.get("burn_boot_id") or "").strip()
            }
            if ab_bids and (not self.snap_captured_boot_id or self.snap_captured_boot_id in ab_bids):
                return False
            if self._replan_capture_same_boot():
                return False
        cand_psha = ""
        prev = self.preview or {}
        if prev.get("state") == "ok" and prev.get("plan_bytes"):
            cand_psha = hashlib.sha256(prev["plan_bytes"]).hexdigest().lower()
        cand_ssha = (self.info.get("snap_sha") or self.snap_sha or "").strip().lower()
        ok_abp, _why = self._check_plan_not_abandoned(
            plan_sha=cand_psha, snap_sha=cand_ssha, snap_path=self.snap_path,
            require_cleared_replan=False,
        )
        return bool(ok_abp)

    def _is_burnstate_plan_completed(self, bs: dict | None) -> bool:
        """True when persisted burnstate marks the auto-loaded card plan already verified COMPLETE (rc=0)."""
        if not isinstance(bs, dict) or _is_conflict_sentinel(bs):
            return False
        if self._armed_or_cold_cycle_required() or self._verify_owed() or self._is_suspect() or self._replan_required_active():
            return False
        want_card = (self.card_label or "").strip()
        cur_psha = (self.plan_sha or "").strip().lower()
        last_ver_t = _parse_utc_ts(bs.get("last_verified_at") or "")
        if self.snap_fresh_capture and last_ver_t > 0.0:
            cap_t = _parse_utc_ts(self.snap_captured_ts or "")
            if cap_t > last_ver_t and (self.preview or {}).get("state") != "noop":
                return False
        vc = bs.get("verify_complete")
        if isinstance(vc, bool):
            if vc:
                return True
        elif isinstance(vc, dict):
            vc_card = str(vc.get("card") or "").strip()
            vc_psha = str(vc.get("plan_sha256") or "").strip().lower()
            if ((not want_card) or (not vc_card) or (vc_card == want_card)) and (
                (not vc_psha) or (not cur_psha) or (vc_psha == cur_psha)
            ):
                return True
        elif isinstance(vc, list):
            for ent in vc:
                if not isinstance(ent, dict):
                    continue
                vc_card = str(ent.get("card") or "").strip()
                vc_psha = str(ent.get("plan_sha256") or "").strip().lower()
                if ((not want_card) or (not vc_card) or (vc_card == want_card)) and (
                    (not vc_psha) or (not cur_psha) or (vc_psha == cur_psha)
                ):
                    return True
        lvr = bs.get("last_verified_rc")
        if lvr == 0 and not isinstance(lvr, bool):
            lv_card = str(bs.get("last_verified_card") or bs.get("card") or "").strip()
            lv_psha = str(bs.get("last_verified_plan_sha256") or "").strip().lower()
            card_ok = (not want_card) or (not lv_card) or (lv_card == want_card)
            plan_ok = (not lv_psha) or (not cur_psha) or (lv_psha == cur_psha)
            has_loaded_plan = bool(cur_psha) or bool(self.plan_path and os.path.isfile(self.plan_path)) or ((self.preview or {}).get("state") == "noop")
            if card_ok and plan_ok and has_loaded_plan:
                return True
        return False

    def _enforce_bench_gate(
        self,
        *,
        action: str = "bench",
        allow_cached: bool = False,
        require_reach: bool = True,
        check_owed: bool = True,
        check_armed: bool = True,
        check_verify: bool = True,
        check_suspect: bool = True,
        check_replan: bool = True,
        check_extended: bool = True,
        check_media_owed: bool = True,
        plan_sha: str = "",
        snap_sha: str = "",
        snap_path: str = "",
        allow_fresh_replan: bool = False,
    ) -> tuple[bool, str, dict]:
        """Unified fail-closed physical-NIC identity, anchor, anti-split, extended-state, and owed-state gate."""
        missing_id, id_msg = self._missing_bench_identity()
        if missing_id:
            return False, id_msg, {}
        if hasattr(cp, "check_unidentified_owed_records"):
            try:
                ok_unid, unid_msg = cp.check_unidentified_owed_records(self.cimp, profile=self.profile)
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e, kind="conflict", live=True)
                return False, self._bench_conflict_refusal(), {}
            if not ok_unid:
                self.bench_conflict_kind = "unidentified_owed"
                self.bench_conflict_msg = unid_msg
                self.bench_conflict_profiles = []
                self.bench_conflict_files = []
                self.bench_conflict_rebind_cmd = "./cimp burnstate rebind --profile %s" % self.profile
                self._bench_conflict_live = False
                return False, unid_msg, {}
        try:
            _gen, env, batch = _bench_ssh_env(self.cimp, self.profile, self.eff, self.cards, self.session_sshpass)
        except SystemExit as e:
            msg = str(e).strip()
            return False, (msg if msg.startswith("REFUSED:") else ("REFUSED: %s" % (msg or "bench SSH environment invalid"))), {}
        except (OSError, ValueError) as e:
            return False, "REFUSED: remote bench identity check failed: %s" % e, {}

        psha = (plan_sha or self.plan_sha or "").strip().lower()
        ssha = (snap_sha or self.snap_sha or "").strip().lower()
        sp = snap_path or self.snap_path or ""
        try:
            res = cp.enforce_bench_gate(
                self.cimp, self.profile, self.eff,
                allow_cached=allow_cached,
                require_reach=require_reach,
                action=action,
                card_label=self.card_label,
                env=env,
                batch=batch,
                cards=self.cards,
                check_owed=check_owed,
                check_armed=check_armed,
                check_verify=check_verify,
                check_suspect=check_suspect,
                check_replan=check_replan,
                check_extended=check_extended,
                check_media_owed=check_media_owed,
                plan_sha256=psha,
                snapshot_sha256=ssha,
                snapshot_path=sp,
                die_id_sha256=_snapshot_die_id_sha256(sp, self.info),
                allow_fresh_replan=allow_fresh_replan,
            )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e, kind="conflict", live=True)
            return False, self._bench_conflict_refusal(), {}
        except (SystemExit, subprocess.TimeoutExpired, OSError, ValueError) as e:
            msg = str(e).strip()
            return False, (msg if msg.startswith("REFUSED:") else ("REFUSED: remote bench identity check failed: %s" % (msg or type(e).__name__))), {}

        if not isinstance(res, dict) or not res.get("ok"):
            err = str((res or {}).get("error") or "remote bench identity gate refused").strip()
            if not err.startswith("REFUSED:"):
                err = "REFUSED: %s" % err
            return False, err, (res if isinstance(res, dict) else {})

        lm = list(res.get("live_macs") or [])
        if lm:
            self._last_live_macs = lm
        self._bench_conflict_live = False
        return True, "", res

    def _check_remote_bench_id_gate(
        self,
        *,
        plan_sha: str = "",
        snap_sha: str = "",
        snap_path: str = "",
        action: str = "bench",
        allow_cached: bool = False,
        require_reach: bool = True,
        check_owed: bool = True,
        check_armed: bool = True,
        check_verify: bool = True,
        check_suspect: bool = True,
        check_replan: bool = True,
        check_extended: bool = True,
        allow_fresh_replan: bool = False,
    ) -> tuple[bool, str]:
        """Fail-closed remote physical-NIC identity and anchor check via cp.enforce_bench_gate."""
        ok, msg, _gate = self._enforce_bench_gate(
            action=action,
            allow_cached=allow_cached,
            require_reach=require_reach,
            check_owed=check_owed,
            check_armed=check_armed,
            check_verify=check_verify,
            check_suspect=check_suspect,
            check_replan=check_replan,
            check_extended=check_extended,
            plan_sha=plan_sha,
            snap_sha=snap_sha,
            snap_path=snap_path,
            allow_fresh_replan=allow_fresh_replan,
        )
        return ok, msg

    def _is_burn_suspect_acked(self) -> bool:
        """True when a journaled SUSPECT acknowledgment already exists for the verified burn_boot_id."""
        if self._is_suspect():
            return False
        bid = (self.last_verified_burn_boot_id or self.burn_boot_id or "").strip()
        if not bid or _is_bad_sentinel_bid(bid):
            return False
        if bid in self._acked_suspect_boot_ids:
            return True
        try:
            if cp.is_burn_suspect_acked(self.cimp, self.profile, bid, cfg=self.eff):
                self._acked_suspect_boot_ids.add(bid)
                return True
        except (OSError, ValueError):
            pass
        return False

    def partial_requires_suspect_confirm(self) -> bool:
        """True when the burn leading to PARTIAL exited with fault/signal/unknown rc or persisted suspect is set."""
        if self._is_suspect():
            return True
        if self._is_burn_suspect_acked():
            return False
        return not self._partial_without_fault()

    def reload_profile(self) -> None:
        # the live NIC gate ran against the old profile: live temp needs a fresh [O] after any reload
        if self.live_temp_enabled:
            self.log("Live temp turned OFF (profile reloaded); press [O] to re-check and re-enable")
        self._disable_live_temp()
        self.eff, self.src, self.cards = self.cimp.resolve(self.profile)
        self.card_cfg = dict(self.cards.get(self.card_label, {}))
        self._bench_conflict_live = False
        self._init_watch()

    def _init_watch(self) -> None:
        gen = self.cimp.generate(self.profile, self.eff, self.cards)
        cred = (self.session_sshpass or self.cimp.ssh_password(self.profile)) if self.eff.get("ssh_auth") == "password" else None
        pin_dir, _hold_since = self._active_session_run_dir()
        live_phases = ("IDLE", "FINISHED", "STOPPED")
        wopts = {
            "log_dir": pin_dir or self.cimp.abs_log_dir(self.eff),
            "pinned_run_dir": pin_dir,
            "run_screens": self.eff.get("run_screens", ""),
            "bench_addr": self.eff.get("bench_addr") or self.eff.get("bench_host", ""),
            "bench_host": self.eff.get("bench_host", ""),
            "bench_py": self.eff.get("bench_py", "/opt/vfi/venv/bin/python"),
            "pico_port": self.eff.get("pico_port", "/dev/ttyACM0"),
            "ssh_bin": gen["bin"],
            "ssh_auth": self.eff.get("ssh_auth", "key"),
            "ssh_cred": cred,
            "tmin_c": self.eff.get("tmin_c", 39.5),
            "tstart_c": self.eff.get("tstart_c", 40.6),
            "tmax_c": self.eff.get("tmax_c", 41.8),
            "live_temp": False,
            "live_temp_interval": 6.0,
            "live_temp_phases": live_phases,
        }
        try:
            self.watch = self.cimp.Watch(wopts, live_temp_phases=live_phases)
        except TypeError:
            self.watch = self.cimp.Watch(wopts)
        # Never allow Watch to poll Pico on HOLD even on the very first IDLE -> HOLD transition
        self.watch.IDLE_POLL_PHASES = live_phases

    def _persisted_armed_boot_id(self) -> str:
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        return str(bs.get("armed_boot_id") or "").strip()

    def reload_cold_cycle_from_burnstate(self) -> bool:
        """Pick up a cold cycle recorded outside this TUI (`./cimp cycle`); [V] still checks the live boot_id."""
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if not isinstance(bs, dict) or _is_conflict_sentinel(bs) or str(bs.get("armed_boot_id") or "").strip():
            return False
        cyc = str(bs.get("cycled_boot_id") or bs.get("last_cold_cycle_boot_id") or "").strip()
        if not cyc or (self.cold_cycled and self.cycle_boot_id == cyc):
            return False
        if self.burn_boot_id and cyc == self.burn_boot_id:
            return False
        vr = self._get_verify_required()
        if isinstance(vr, dict) and (_is_raw_corrupt_vr(vr) or cyc == str(vr.get("burn_boot_id") or "").strip()):
            return False
        was_armed = bool(self.burn_boot_id or self.require_cold_cycle or self.window_consumed)
        if not was_armed and not isinstance(vr, dict):
            return False
        self.burn_boot_id = ""
        self.require_cold_cycle = False
        self.window_consumed = False
        self.last_capture_tainted = False
        if isinstance(vr, dict):
            self.cold_cycled = True
            self.cycle_boot_id = cyc
        parsed = _parse_utc_ts(bs.get("last_cold_cycle_ts") or bs.get("ts") or "")
        if parsed > float(self._last_cycle_t or 0.0):
            self._last_cycle_t = parsed
        self.log("Cold cycle recorded outside this TUI picked up from burnstate (boot_id %s...)" % cyc[:12])
        return True

    def _armed_or_cold_cycle_required(self) -> bool:
        armed_bid = self._persisted_armed_boot_id()
        if armed_bid == "__conflict__":
            return False
        return bool(self.require_cold_cycle or self.window_consumed or armed_bid)

    def _live_temp_blocked_by_arm(self) -> bool:
        return bool(
            self.window_consumed
            or self.require_cold_cycle
            or self.burn_boot_id
            or self._persisted_armed_boot_id()
        )

    def _effective_last_cycle_t(self) -> float:
        """Return the latest verified cold-cycle timestamp from session state or persisted burnstate."""
        t_val = float(self._last_cycle_t or 0.0)
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if isinstance(bs, dict) and not str(bs.get("armed_boot_id") or "").strip():
            cyc_bid = str(bs.get("cycled_boot_id") or bs.get("last_cold_cycle_boot_id") or "").strip()
            raw_ts = bs.get("last_cold_cycle_ts") or (bs.get("ts") if cyc_bid else "")
            parsed = _parse_utc_ts(raw_ts)
            if parsed > t_val:
                self._last_cycle_t = parsed
                t_val = parsed
        return t_val

    def _disk_logs_have_live_hold(self, active_dir: str = "") -> bool:
        """Fast read-only check whether the latest non-cleared boot log already reports HELD before polling live temp."""
        last_cyc_t = self._effective_last_cycle_t()
        cand_dirs: list[str] = []
        if active_dir and os.path.isdir(active_dir):
            cand_dirs.append(active_dir)
        else:
            log_dir = (self.watch.o.get("log_dir") if self.watch is not None else "") or self.cimp.abs_log_dir(self.eff)
            if log_dir and os.path.isdir(log_dir):
                if glob.glob(os.path.join(log_dir, "boot-[0-9][0-9].log")):
                    cand_dirs.append(log_dir)
                else:
                    newest_dir = ""
                    newest_mt = 0.0
                    for p in glob.glob(os.path.join(log_dir, "*")):
                        if not os.path.isdir(p):
                            continue
                        if os.path.basename(p.rstrip("/")) in self._cleared_runs:
                            continue
                        boots = sorted(glob.glob(os.path.join(p, "boot-[0-9][0-9].log")))
                        if not boots:
                            continue
                        try:
                            mt = os.path.getmtime(boots[-1])
                        except OSError:
                            continue
                        if mt > newest_mt:
                            newest_mt = mt
                            newest_dir = p
                    if newest_dir:
                        cand_dirs.append(newest_dir)
        for d in cand_dirs:
            if os.path.basename(d.rstrip("/")) in self._cleared_runs:
                continue
            bt, mt = _latest_boot_log_text(d)
            if not bt:
                continue
            if last_cyc_t and mt <= last_cyc_t:
                continue
            if re.search(r"^>>> .*\bHELD\b", bt, re.M):
                return True
        return False

    def _live_temp_blocked_by_hold(self) -> bool:
        if self.has_active_hold():
            return True
        cur_phase = (self.watch_snap.get("phase") or ("", ""))[0]
        return cur_phase == "HOLD" and not self._watch_snap_is_stale_pre_cycle()

    def _live_temp_refusal(self) -> str:
        """Local (no SSH) recheck before every live-temp poll: identity, conflicts, armed and owed state ('' when clear)."""
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            return why_pf
        if self._live_temp_blocked_by_arm():
            return "REFUSED: live temp opens the Pico, and the controller was armed/burned this session. %s" % (
                cp.LIVE_TEMP_ARMED_NEXT)
        return cp.live_temp_local_refusal(
            self.cimp, self.profile, self.card_label, cfg=self.eff, live_macs=self._last_live_macs or None,
        )

    def _live_temp_gate_on(self) -> str:
        """Full gate before [O] turns live temp ON: local recheck, then the live physical-NIC + armed/owed gate."""
        why = self._live_temp_refusal()
        if why:
            return why
        ok_g, why_g, _gate = self._enforce_bench_gate(
            action="live-temp",
            allow_cached=False,
            require_reach=True,
            check_owed=True,
            check_armed=True,
            check_verify=True,
            check_suspect=False,
            check_replan=False,
            check_extended=True,
        )
        return "" if ok_g else why_g

    def _disable_live_temp(self) -> None:
        self.live_temp_enabled = False
        self.live_temp_hold_optin = False
        if self.watch is not None:
            self.watch.o["live_temp"] = False

    def refresh_watch(self, poll_live: bool | None = None) -> dict:
        if self.hunt_proc is None:
            self.detect_detached_hunt()
        else:
            # Ensure hunt_alive() polls and surfaces exit summary promptly
            self.hunt_alive()
        if self.watch is None:
            self._init_watch()
        active_dir, hold_since = self._active_session_run_dir()
        if active_dir:
            self.watch.o["log_dir"] = active_dir
            self.watch.o["pinned_run_dir"] = active_dir
        self.watch.o["live_temp_phases"] = ("IDLE", "FINISHED", "STOPPED")
        self.watch.IDLE_POLL_PHASES = ("IDLE", "FINISHED", "STOPPED")

        # Never poll Pico while a hunt/lock is active, while a hold is up, after arm-check/burn, or while armed
        want_live = self.live_temp_enabled if poll_live is None else bool(poll_live and self.live_temp_enabled)
        hold_blocked = self._live_temp_blocked_by_hold() or self._disk_logs_have_live_hold(active_dir)
        arm_blocked = self._live_temp_blocked_by_arm()
        if hold_blocked:
            was_on = bool(self.live_temp_enabled)
            self._disable_live_temp()
            want_live = False
            if was_on:
                self.log("Live temp turned OFF on HOLD (avoids Pico lock contention).")
        if (
            self.hunt_alive()
            or self.detached_hunt_active()
            or self._controller_lock_busy()
            or arm_blocked
        ):
            want_live = False
        if arm_blocked and self.live_temp_enabled:
            # Fully OFF, not paused: after the cold cycle, live temp comes back only through a fresh [O] and its gate
            self._disable_live_temp()
            want_live = False
            self.log("Live temp turned OFF: armed. %s" % cp.LIVE_TEMP_ARMED_NEXT)
        if arm_blocked:
            self.live_temp_hold_optin = False
        if want_live:
            why_lt = self._live_temp_refusal()
            if why_lt:
                self._disable_live_temp()
                want_live = False
                self.log("Live temp turned OFF: %s" % why_lt)
        self.watch.o["live_temp"] = want_live
        self.watch_snap = self.watch.snapshot()
        snap_phase = (self.watch_snap.get("phase") or ("IDLE", ""))[0]
        snap_stale_cycle = self._watch_snap_is_stale_pre_cycle()
        if snap_phase == "HOLD" and not snap_stale_cycle:
            was_on = bool(self.live_temp_enabled)
            self._disable_live_temp()
            if was_on:
                self.log("Live temp turned OFF on HOLD (avoids Pico lock contention).")
        elif want_live and snap_stale_cycle and self.watch_snap.get("temp_source") != "live":
            # Stale pre-cycle logs may still say HOLD; poll Pico directly once user explicitly re-enabled [O]
            if self.watch.o.get("bench_host") and hasattr(self.watch, "poll_live_temp"):
                self.watch.poll_live_temp()
                now_t = float(self.watch_snap.get("now") or time.time())
                max_age = max(20.0, float(self.watch.o.get("live_temp_interval", 5.0)) * 3.0)
                lval = getattr(self.watch, "_live_val", None)
                lts = getattr(self.watch, "_live_ts", None)
                if lval is not None and lts is not None and (now_t - lts) <= max_age:
                    self.watch_snap["temp"] = lval
                    self.watch_snap["temp_age"] = now_t - lts
                    self.watch_snap["temp_source"] = "live"
                    self.watch_snap["temp_stale"] = False
                    self.watch_snap["live_temp_on"] = True
                    self.watch_snap["live_temp_note"] = getattr(self.watch, "_live_note", None)
                    thist = getattr(self.watch, "temp_hist", None) or []
                    pts = [(t0, v) for t0, v in thist if now_t - t0 <= 120]
                    if len(pts) >= 2 and pts[-1][0] - pts[0][0] >= 15:
                        self.watch_snap["trend"] = ((pts[-1][1] - pts[0][1]) / 10.0) / ((pts[-1][0] - pts[0][0]) / 60.0)

        run_id = str(self.watch_snap.get("run") or "")
        if run_id != self._last_watched_run:
            self._last_watched_run = run_id
            self.goldilocks_seen = False
            self._auto_advanced_hold = False
            self.live_temp_hold_optin = False

        if active_dir and is_goldilocks_hold(
            self.watch_snap, run_dir=active_dir, session_start_t=hold_since
        ):
            self.goldilocks_seen = True
        if getattr(self, "demo_mode", False) and self.demo_controller is not None and hasattr(self.demo_controller, "patch_watch_snap"):
            self.watch_snap = self.demo_controller.patch_watch_snap(self.watch_snap)
            self.goldilocks_seen = ((self.watch_snap.get("phase") or ("", ""))[0] == "HOLD")
        return self.watch_snap

    def effective_hunt_plan_info(self) -> tuple[bool, str]:
        """Inspect effective TRACE and summary for the selected hunt mode or custom plan."""
        if self.hunt_plan_custom:
            if not os.path.isfile(self.hunt_plan_custom):
                return False, "custom plan missing: %s" % os.path.basename(self.hunt_plan_custom)
            try:
                with open(self.hunt_plan_custom) as fh:
                    pl = json.load(fh)
                env_m = pl.get("env") or {}
                has_trace = str(env_m.get("TRACE", "0")) == "1"
                return has_trace, "custom=%s FLOOR=%s TRACE=%s" % (
                    os.path.basename(self.hunt_plan_custom), env_m.get("FLOOR", "?"), "1" if has_trace else "0")
            except (OSError, ValueError) as e:
                return False, "custom plan unreadable: %s" % e
        mode = HUNT_MODES[self.hunt_mode_idx]
        return self.trace_probe_on, "%s TRACE=%s" % (mode["key"], "1" if self.trace_probe_on else "0")

    def _watch_snap_is_stale_pre_cycle(self) -> bool:
        """True if watch_snap reflects logs older than a verified cold cycle (session or burnstate last_cold_cycle_ts)."""
        last_cyc_t = self._effective_last_cycle_t()
        if not last_cyc_t:
            return False
        boots = self.watch_snap.get("boots") or []
        newest = 0.0
        for b in boots:
            p = b.get("path") or ""
            if p:
                try:
                    newest = max(newest, os.path.getmtime(p))
                except OSError:
                    pass
        if newest <= 0.0:
            active_dir, _ = self._active_session_run_dir()
            fallback_dir = active_dir or (self.watch.o.get("log_dir") if self.watch is not None else "") or self.cimp.abs_log_dir(self.eff)
            _bt, resolved_mt = _resolve_boot_log_for_snap(self.watch_snap or {}, fallback_dir)
            if resolved_mt > 0.0:
                newest = resolved_mt
        run_id = str(self.watch_snap.get("run") or "")
        if run_id and run_id in self._cleared_runs and newest <= last_cyc_t:
            return True
        return newest > 0.0 and newest <= last_cyc_t

    def _hold_refusal(self, tail: str) -> str:
        """Refusal text for has_active_hold(): name the armed controller when that is the real state."""
        if self.burn_boot_id or self.require_cold_cycle or self._verify_owed():
            rc = self.last_burn_rc_for_verify
            return self._no_cold_advice(
                "REFUSED: controller armed: the card is still armed from the last burn or arm-check%s; "
                "press Stage 7 [C] to cold-cycle first." % (" (rc=%s)" % rc if rc is not None else "")
            )
        return self._no_cold_advice("REFUSED: a hold is active; " + tail)

    def has_active_hold(self) -> bool:
        if self.goldilocks_seen:
            return True
        if (self.watch_snap.get("phase") or ("", ""))[0] == "HOLD":
            if not self._watch_snap_is_stale_pre_cycle():
                return True
        active_dir, _hold_since = self._active_session_run_dir()
        if self.last_hunt_rc in (3, 4) and active_dir:
            bt, _ = _latest_boot_log_text(active_dir)
            if "HELD" in bt:
                return True
        return False

    def persisted_boot_blocked(self, *, cfg: dict | None = None, live_macs=None) -> tuple[bool, str]:
        """Fail-closed check against persisted burnstate: never auto-clears on an unverified boot_id change."""
        use_cfg = cfg if cfg is not None else self.eff
        lm = live_macs if live_macs is not None else (self._last_live_macs or None)
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=use_cfg, live_macs=lm)
        armed_bid = str(bs.get("armed_boot_id") or "").strip()
        cycled_bid = str(bs.get("cycled_boot_id") or "").strip()
        if not armed_bid:
            return False, ""
        if armed_bid == "__corrupt__":
            self.burn_boot_id = armed_bid
            try:
                _invalidate_verified_post_burn_snapshot(self)
            except Exception:
                pass
            self.require_cold_cycle = True
            return True, _CORRUPT_BURNSTATE_MSG
        if armed_bid == "__unsupported_format__":
            self.burn_boot_id = armed_bid
            self.require_cold_cycle = True
            return True, (
                "REFUSED: burnstate file uses an unsupported format (%s); upgrade cimp before continuing."
                % (bs.get("unsupported_format") or "newer")
            )
        if armed_bid == "__conflict__":
            self._record_bench_conflict(bs)
            return True, self._bench_conflict_refusal()
        cur_bid = read_bench_boot_id(self.cimp, self.profile, use_cfg, self.cards, self.session_sshpass)
        self._note_boot_id(cur_bid)
        if not cur_bid:
            self.burn_boot_id = armed_bid
            self.require_cold_cycle = True
            if bs.get("reason") == "arm-check":
                self.window_consumed = True
                self.window_consumed_by = "arm-check"
            return True, self._no_cold_advice((
                "REFUSED: persisted burnstate marks boot %s consumed (%s) and bench boot_id could not be read; "
                "cold-cycle via Stage 7 [C] first."
            ) % (armed_bid[:12], bs.get("reason") or "session"))
        if cycled_bid and cur_bid == cycled_bid and cur_bid != armed_bid:
            try:
                with _bench_locked(self.cimp, self.profile, cfg=use_cfg, live_macs=lm):
                    _record_cold_cycle_safe(
                        self.cimp, self.profile, cur_bid, card_label=self.card_label,
                        cfg=use_cfg, cycled_live_macs=lm,
                    )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e, live=True)
                return True, self._bench_conflict_refusal()
            except (SystemExit, OSError, ValueError):
                pass
            if not self.burn_boot_id or self.burn_boot_id == armed_bid:
                self.burn_boot_id = ""
                self.require_cold_cycle = False
                self.window_consumed = False
            return False, ""
        self.burn_boot_id = armed_bid
        self.require_cold_cycle = True
        if bs.get("reason") == "arm-check":
            self.window_consumed = True
            self.window_consumed_by = "arm-check"
        return True, self._no_cold_advice(
            "REFUSED: bench was armed/burned on boot %s; run Stage 7 [C] verified cold power cycle first." % armed_bid[:12]
        )

    def _check_persisted_boot_unconsumed(self, *, cfg: dict | None = None, live_macs=None) -> tuple[bool, str]:
        """Return (True, '') if bench boot is not blocked by persisted burnstate, else (False, reason)."""
        blocked, why = self.persisted_boot_blocked(cfg=cfg, live_macs=live_macs)
        return (not blocked), why

    # -- Stage 1 actions

    def run_bench_checks(self) -> bool:
        if self.hunt_alive():
            self.log("REFUSED: hunt is active (pid %d); wait or pause before testing bench." % self.hunt_proc.pid)
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        # Pick up a profile edited in another terminal (bench_mac set there) before checking it.
        try:
            self.reload_profile()
        except (SystemExit, OSError, ValueError) as e:
            self.bench_ok = False
            detail = (str(e).splitlines() or [type(e).__name__])[0][:80]
            self.log("Bench check error: could not reload profile %r (%s)" % (self.profile, detail))
            return False
        if self._refresh_bench_conflict():
            self.log(self._bench_conflict_refusal())
            return False
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                fails = self.cimp.run_checks(self.profile, self.eff, self.cards)
        except (SystemExit, subprocess.TimeoutExpired, OSError) as e:
            self.bench_ok = False
            self.log("Bench check error: %s" % str(e).splitlines()[0][:90])
            return False
        parsed = []
        for ln in buf.getvalue().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2 and parts[0] in ("PASS", "FAIL", "SKIP"):
                parsed.append((parts[0], parts[1].strip()))
        self.bench_checks = parsed
        self.bench_ok = (fails == 0)
        self.detected_cls = None
        for _tag, _det in parsed:
            if _det.startswith("GA100 GPU detected on bench"):
                _info_txt = _det.split("GA100 GPU detected on bench", 1)[1].strip()
                _m = "10g" if "10 GB family detected" in _info_txt else ("mixed" if "Mixed bench:" in _info_txt else ("8g" if "8 GB family detected" in _info_txt else "none"))
                self.detected_cls = {"mode": _m, "summary": _info_txt, "pico_required": "Pico VFI glitch required" in _info_txt}
                break
        if fails == 0:
            self.log("Bench checks: ALL PASS (0 failed)")
        else:
            first_fail = next((d for t, d in parsed if t == "FAIL"), "")
            if first_fail:
                self.log("Bench checks: %d failed - FAIL: %s" % (fails, first_fail[:85]))
            else:
                self.log("Bench checks: ISSUES FOUND (%d failed)" % fails)
        return self.bench_ok

    def find_bench_mac(self) -> dict:
        if self._refresh_bench_conflict():
            msg = self._bench_conflict_refusal()
            self.log(msg)
            return {"ok": False, "detail": msg}
        if self.hunt_alive():
            msg = "REFUSED: hunt is active; cannot change bench IP mid-hunt."
            self.log(msg)
            return {"ok": False, "detail": msg}
        if self._controller_lock_busy():
            msg = "REFUSED: controller bench lock busy (another cimp hunt or burn is active)."
            self.log(msg)
            return {"ok": False, "detail": msg}
        r = self.cimp.find_bench_by_mac(self.profile, self.eff, self.cards, update_config=True)
        if r["ok"]:
            self.reload_profile()
            if r["changed"]:
                self.log("MAC %s moved: %s -> %s (strict host key verified)" % (r["mac"], r["previous"], r["ip"]))
                if r.get("wol_broadcast_updated"):
                    self.log("Updated wol_broadcast: %s -> %s (new subnet)"
                             % (r.get("wol_broadcast_previous") or "", r.get("wol_broadcast") or ""))
            else:
                self.log("MAC %s confirmed at %s (strict host key verified)" % (r["mac"], r["ip"]))
        else:
            self.log("MAC lookup: %s" % r["detail"])
        return r

    def power_on_bench(self, discard_hold: bool = False) -> bool:
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            self.log(why_pf)
            return False
        if self.hunt_alive():
            self.log("REFUSED: hunt is running; cannot power on bench.")
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        if self._armed_or_cold_cycle_required():
            self.log(self._no_cold_advice(
                "REFUSED: controller was armed/burned; run Stage 7 [C] cold power cycle before powering on."))
            return False
        if self.has_active_hold() and not discard_hold:
            self.log("REFUSED: a hold is active; confirm DISCARD HOLD to power cycle/on.")
            return False
        pmode = (self.eff.get("power") or "").strip().lower()
        if pmode == "wol":
            mac = (self.eff.get("wol_mac") or self.eff.get("bench_mac") or "").strip()
            norm_mac = self.cimp.normalize_mac(mac) if mac else ""
            if not norm_mac:
                self.log("Wake-on-LAN settings incomplete (set wol_mac or bench_mac in profile).")
                return False
            bcast_raw = (self.eff.get("wol_broadcast") or "").strip()
            targets = self.cimp.resolve_wol_broadcast_targets(bcast_raw)
            mac_hex = norm_mac.replace(":", "").replace("-", "")
            packet = b"\xff" * 6 + bytes.fromhex(mac_hex) * 16
            sent_targets = []
            last_err = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    for addr in targets:
                        ok_a = False
                        for port in (9, 7):
                            try:
                                sock.sendto(packet, (addr, port))
                                ok_a = True
                            except OSError as e:
                                last_err = e
                        if ok_a:
                            sent_targets.append(addr)
                finally:
                    sock.close()
            except OSError as e:
                last_err = e
            if not sent_targets:
                self.log("Wake-on-LAN failed: %s" % (last_err or "no reachable broadcast target"))
                return False
            self.cold_cycled = False
            self.cycle_boot_id = ""
            self.log("Wake-on-LAN magic packet sent to %s via %s." % (norm_mac, ", ".join(sent_targets)))
            return True
        if pmode != "ipmi":
            self.log("Power control is '%s'; remote power-on requires power=ipmi or power=wol." % self.eff.get("power"))
            return False
        pf = os.path.expanduser(self.eff.get("ipmi_passfile") or "")
        if not (self.eff.get("ipmi_host") and self.eff.get("ipmi_user") and pf and os.path.isfile(pf)):
            self.log("IPMI settings incomplete (check ipmi_host, ipmi_user, ipmi_passfile).")
            return False
        cmd = ["ipmitool"] + (self.eff.get("ipmi_opts") or "-I lanplus").split() + [
            "-H", self.eff["ipmi_host"], "-U", self.eff["ipmi_user"], "-f", pf, "chassis", "power", "on"
        ]
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.log("IPMI power on failed: %s" % e)
            return False
        if p.returncode == 0:
            self.cold_cycled = False
            self.cycle_boot_id = ""
            self.log("IPMI chassis power ON sent to %s." % self.eff["ipmi_host"])
            return True
        self.log("IPMI error: %s" % (p.stderr or p.stdout).strip()[:80])
        return False

    def load_snapshot(
        self,
        path: str,
        *,
        _from_live_capture: bool = False,
        _captured_boot_id: str = "",
        _captured_ts: str = "",
    ) -> bool:
        if not getattr(self, "_in_init", False) and self._verify_owed():
            self.log(self._verify_owed_replace_refusal())
            return False
        path = os.path.abspath(os.path.expanduser(path))
        try:
            info = cp.inspect_snapshot(path)
        except (OSError, ValueError) as e:
            self.log("Snapshot refused: %s" % e)
            return False
        prev_snap_die = _snapshot_die_id_sha256(self.snap_path, self.info) if self.info else ""
        self.snap_path = path
        self.info = info
        self.snap_sha = info["snap_sha"]
        self.retired_snapshot_reason = ""
        self.last_capture_tainted = False
        if _from_live_capture:
            self.snap_fresh_capture = True
            self.snap_captured_boot_id = (_captured_boot_id or "").strip()
            self.snap_captured_ts = (_captured_ts or "").strip()
            self.plan_already_completed = False
        else:
            ok_fc, fc_bid, fc_ts = self._match_fresh_cold_capture(path, self.snap_sha)
            self.snap_fresh_capture = ok_fc
            self.snap_captured_boot_id = fc_bid
            self.snap_captured_ts = fc_ts
        new_die_chk = _snapshot_die_id_sha256(path, info)
        if getattr(self, "_card_label_is_fallback", False) and new_die_chk:
            _res_lbl, _res_why = self._resolve_card_label_from_die(new_die_chk)
            if _res_lbl and _res_lbl != self.card_label:
                self.card_label = _res_lbl
                self._card_label_is_fallback = False
                self.card_cfg = dict((self.cards or {}).get(_res_lbl, {}))
                if not (getattr(self, "_explicit_plan_init", False) and self.plan_path):
                    _new_plan = self._default_plan_path()
                    if self.plan_path and _new_plan != self.plan_path:
                        self.log(
                            "Card identified as %s; updated plan path to %s."
                            % (_res_lbl, _new_plan or "(none)")
                        )
                    self.plan_path = _new_plan
        if self.red_unlocked and (not prev_snap_die or not new_die_chk or prev_snap_die != new_die_chk):
            self.red_unlocked = False
            for g in cp.RED_GROUPS:
                self.groups.pop(g, None)
            self.log("Card die changed; Red tier reset to locked (press [R] to unlock for this card).")
        self.ext_fuses = cp.inspect_extended_fuses(info, include_red=self.red_unlocked)
        # Auto-deselect any burnable group already at target on silicon so Stage 2 shows [=] immediately
        # without requiring the operator to manually toggle off completed Green/Yellow/Red items.
        for _fi in self.ext_fuses:
            if _fi.get("burnable") and _fi.get("has_change") is False:
                self.groups[_fi["key"]] = False
        if not any(self.groups.values()):
            for _fi in self.ext_fuses:
                if _fi.get("key") in cp.PROVEN_GROUPS and _fi.get("burnable") and _fi.get("has_change") is True:
                    self.groups[_fi["key"]] = True
        if self.ext_fuses:
            self.fuse_cursor = min(self.fuse_cursor, len(self.ext_fuses) - 1)
        prev_gib = self.hbm_vram_gib
        prev_hbm_die = str(((self.hbm_report or {}).get("card_identity") or {}).get("die_id_sha256") or "").strip().lower()
        new_snap_die = _snapshot_die_id_sha256(path, info)
        gib_updated = False
        if not self._hbm_vram_manual:
            gib_now = info["summary"].get("gib_now")
            if gib_now in (64, 80):
                self.hbm_vram_gib = float(gib_now)
                self._hbm_vram_source = "from loaded snapshot current gib_now"
                gib_updated = (self.hbm_vram_gib != prev_gib)
        if self.hbm_report_from_receipt and self.hbm_report is not None:
            # Saved capture stays strictly bound to its own card_identity; never adopt the newly selected card.
            self.hbm_export_info = None
            self._hbm_refresh_comparison()
        elif prev_hbm_die and new_snap_die and prev_hbm_die != new_snap_die:
            # Switching to a different physical die clears prior card live HBM inputs and baseline.
            self.hbm_clear()
        elif gib_updated or self.hbm_report is not None or self.hbm_export_info is not None or self.hbm_error:
            self.hbm_export_info = None
            if self.hbm_has_inputs():
                self.hbm_run_triage()
            else:
                self.hbm_report = None
                self.hbm_report_lines = []
                self.hbm_comparison = None
                self.hbm_comparison_error = ""
                self.hbm_error = ""
                self.hbm_scroll = 0
        self.done_stages.add(1)
        self.plan_synced = False
        self._invalidate_preburn()
        self.clear_verify_receipt()
        self.recompute_preview()
        if not getattr(self, "_in_init", False) and (self.preview or {}).get("state") != "noop":
            self.plan_already_completed = False
        csha = _canonical_snapshot_sha256(path)
        dsha = _snapshot_die_id_sha256(path, info)
        is_fresh = bool(_from_live_capture or self.snap_fresh_capture)
        try:
            ok_ab, why_ab = _call_with_supported_kwargs(
                cp.check_plan_not_abandoned,
                self.cimp, self.profile,
                plan_sha256="", snapshot_sha256=self.snap_sha,
                cfg=self.eff,
                snapshot_canonical_sha256=csha,
                snapshot_path=path,
                card_label=self.card_label,
                die_id_sha256=dsha,
                allow_fresh_replan=is_fresh,
                fresh_capture=is_fresh,
                captured_boot_id=self.snap_captured_boot_id,
                captured_ts=self.snap_captured_ts,
            )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            ok_ab, why_ab = True, ""
        except (OSError, ValueError) as e:
            ok_ab = False
            why_ab = (
                "REFUSED: could not check retired/abandoned snapshot state (%s); "
                "verify burnstate or capture a fresh cold snapshot via Stage 1 [R]." % e
            )
        if not ok_ab and str(why_ab or "").startswith("REFUSED: bench identity conflict"):
            self._record_bench_conflict({"conflict": str(why_ab).strip()})
            self.done_stages.discard(2)
            self.done_stages.discard(3)
            self.log("BENCH IDENTITY CONFLICT: %s" % str(why_ab).strip())
            return True
        if not ok_ab and not is_fresh:
            self.retired_snapshot_reason = (why_ab or "Snapshot was retired/abandoned; run Stage 1 [R] fresh cold capture.").strip()
            self.done_stages.discard(2)
            self.done_stages.discard(3)
            if not self._armed_or_cold_cycle_required() and not self._verify_owed():
                self._clear_last_burn_record()
            self.log("RETIRED SNAPSHOT: %s" % self.retired_snapshot_reason)
            return True
        self.log("Loaded cold snapshot %s (SM %d->%d, %d->%d GB, %d rows free)" % (
            os.path.basename(path), info["summary"]["sm_now"], info["summary"]["sm_ceiling"],
            info["summary"]["gib_now"], info["summary"]["gib_ceiling"], info["summary"]["ff_rows_free"]))
        return True

    def _build_card_die_index(self) -> tuple[dict[str, str], dict[str, str]]:
        """Build (die_sha -> card_label, card_label -> die_sha) across registered cards in this profile."""
        die_to_label: dict[str, str] = {}
        label_to_die: dict[str, str] = {}
        plans_dir = _profile_plans_dir(self.cimp, self.profile)
        for lbl in sorted((self.cards or {}).keys()):
            cfg_c = self.cards.get(lbl) or {}
            if not isinstance(cfg_c, dict):
                continue
            dsha = str(cfg_c.get("die_id_sha256") or "").strip().lower()
            if not dsha:
                dd = str(cfg_c.get("die_dump") or "").strip()
                if dd:
                    for base in (str(cfg_c.get("plan_local") or "").strip(), plans_dir):
                        if not base:
                            continue
                        cand = os.path.join(base, dd) if not os.path.isabs(dd) else dd
                        if os.path.isfile(cand):
                            dsha = _snapshot_die_id_sha256(cand)
                            if dsha:
                                break
            if dsha:
                label_to_die[lbl] = dsha
                die_to_label.setdefault(dsha, lbl)
        return die_to_label, label_to_die

    def _resolve_card_label_from_die(self, die_sha: str) -> tuple[str, str]:
        """Resolve target card label from live silicon Die ID when --card was not explicitly forced."""
        dsha = str(die_sha or "").strip().lower()
        if not dsha:
            return self.card_label, ""
        die_to_label, label_to_die = self._build_card_die_index()
        if self._explicit_card_label:
            matched = die_to_label.get(dsha, "")
            if matched and matched != self.card_label:
                return self.card_label, "explicit_matches:" + matched
            return self.card_label, ""
        matched = die_to_label.get(dsha, "")
        if matched:
            return matched, "matched"
        cur_die = label_to_die.get(self.card_label, "")
        if (cur_die and cur_die != dsha) or getattr(self, "_card_label_is_fallback", False):
            for n in (8, 12, 16, 24):
                cand = "die_" + dsha[:n]
                if cand not in self.cards or label_to_die.get(cand) == dsha:
                    return cand, "minted"
            return "die_" + dsha[:16], "minted"
        return self.card_label, ""

    def _switch_active_card_label(self, new_label: str, *, rename_snap_path: str = "") -> str:
        """Switch active UIState card_label cleanly and optionally rename a freshly captured snapshot."""
        old_label = self.card_label
        final_snap = rename_snap_path
        if rename_snap_path and os.path.isfile(rename_snap_path):
            dname = os.path.dirname(rename_snap_path)
            bname = os.path.basename(rename_snap_path)
            old_prefix = old_label + "-"
            if bname.startswith(old_prefix):
                new_bname = new_label + "-" + bname[len(old_prefix):]
                cand_p = os.path.join(dname, new_bname)
                if not os.path.exists(cand_p):
                    try:
                        os.replace(rename_snap_path, cand_p)
                        final_snap = cand_p
                    except OSError:
                        final_snap = rename_snap_path
        self.card_label = new_label
        self._card_label_is_fallback = False
        self.card_cfg = dict((self.cards or {}).get(new_label, {}))
        self.plan_path = self._default_plan_path()
        self.plan_sha = self.card_cfg.get("plan_sha256", "")
        self.snap_sha = self.card_cfg.get("snapshot_sha256", "")
        self.plan_synced = False
        self.plan_relock_required = False
        self.plan_already_completed = False
        self.retired_snapshot_reason = ""
        self.verify_rc = None
        self.after_snap_path = ""
        self.after_info = None
        self.media_test_result = None
        self.media_test_offer_pending = False
        self.a100_recovery_state = None
        self.last_hunt_summary = ""
        self.last_hunt_rc = None
        self.done_stages = set()
        self.prehunt_brief = None
        self.prehunt_paths = None
        self.hbm_report = None
        self.hbm_report_from_receipt = False
        self.hbm_report_lines = []
        self.hbm_ifttt = None
        self.hbm_topo_report = None
        self.hbm_topo_lines = []
        self.hbm_error = ""
        self._hbm_vram_manual = False
        try:
            self.burnstate = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        except Exception:
            pass
        return final_snap

    def capture_live_snapshot(self, ext: bool = False) -> bool:
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            self.log(why_pf)
            return False
        if self.hunt_alive():
            self.log("REFUSED: hunt is active; cannot read cold snapshot during a hunt.")
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        ok_pp, why_pp = self._check_partial_pending_not_owed()
        if not ok_pp:
            self.log(why_pp)
            return False
        if self.has_active_hold():
            self.log(self._hold_refusal("cold-cycle (Stage 7 [C]) before reading a cold snapshot."))
            return False
        if self.window_consumed:
            self.log(self._window_consumed_refusal("cold-cycle (Stage 7 [C]) before reading a cold snapshot."))
            return False
        if self.require_cold_cycle:
            self.log(self._no_cold_advice("REFUSED: cold power cycle required (Stage 7 [C]) before reading a cold snapshot."))
            return False
        if self._verify_owed():
            self.log(self._verify_owed_replace_refusal())
            return False
        ok_gate, why_gate, gate = self._enforce_bench_gate(
            action="capture",
            allow_cached=False,
            require_reach=True,
            check_owed=True,
            check_armed=True,
            check_verify=True,
            check_suspect=True,
            check_replan=False,
            check_extended=True,
            check_media_owed=False,
        )
        if not ok_gate:
            self.log(why_gate)
            return False
        eff_live = gate.get("eff_live") or self.eff
        live_macs = gate.get("live_macs") or []
        ok_boot, why_boot = self._check_persisted_boot_unconsumed(cfg=eff_live, live_macs=live_macs)
        if not ok_boot:
            self.log(why_boot)
            return False
        out_dir = _profile_plans_dir(self.cimp, self.profile)
        try:
            os.makedirs(out_dir, mode=0o700, exist_ok=True)
        except OSError:
            pass
        tag = "cold-ext" if ext else "cold"
        out_path = os.path.join(out_dir, "%s-%s-%s.json" % (self.card_label, tag, time.strftime("%Y%m%dT%H%M%S")))
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                saved = cp.capture_cold_snapshot(
                    self.cimp, self.profile, eff_live, self.cards,
                    card_label=self.card_label, label=tag, out_path=out_path, outdir=out_dir,
                    ext=bool(ext),
                )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e, live=True)
            self.log(self._bench_conflict_refusal())
            return False
        except (SystemExit, subprocess.TimeoutExpired, OSError) as e:
            _es = str(e)
            if "tainted by prior --temp-driver" in _es or "RECONFIG_OVERRIDE=" in _es:
                self.last_capture_tainted = True
                self.log(_summarize_capture_error(_es, 120) or "REFUSED: press [7] then [C] to cold-cycle first (boot tainted).")
            else:
                # the hint comes first: the end of a long line is cut off on a small screen
                self.log("Cold read failed%s: %s" % (
                    " (10 GB card? Press [0])" if any(x in _es for x in ("found 0", "is 0x10de:0x2082", "is 0x10de:0x20f1")) else "",
                    _summarize_capture_error(_es, 100) or type(e).__name__))
            return False
        cap_bid = read_bench_boot_id(self.cimp, self.profile, eff_live, self.cards, self.session_sshpass)
        self._note_boot_id(cap_bid)
        cap_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if saved and os.path.isfile(saved):
            dirty_ro = _snapshot_dirty_reconfig_override(str(saved))
            tainted_boot = (
                False if dirty_ro
                else _bench_temp_driver_tainted(self.cimp, self.profile, eff_live, self.cards, cap_bid, self.session_sshpass)
            )
            if dirty_ro or tainted_boot:
                try:
                    os.replace(str(saved), str(saved) + ".dirty-post-driver")
                except OSError:
                    pass
                self.last_capture_tainted = True
                if dirty_ro:
                    self.log(
                        "REFUSED: press [7] then [C] to cold-cycle first (post-nvidia RECONFIG_OVERRIDE=%s shifts SM count)."
                        % dirty_ro[0]
                    )
                else:
                    self.log(
                        "REFUSED: press [7] then [C] to cold-cycle first (bench boot tainted by prior --temp-driver nvidia load)."
                    )
                return False
            cap_die = _snapshot_die_id_sha256(str(saved))
            if cap_die:
                resolved_lbl, resolve_why = self._resolve_card_label_from_die(cap_die)
                if resolved_lbl and resolved_lbl != self.card_label:
                    saved = self._switch_active_card_label(resolved_lbl, rename_snap_path=str(saved))
                    if resolve_why == "matched":
                        self.log("Auto-identified seated GPU by silicon Die ID -> card %s (die=%s)" % (resolved_lbl, cap_die[:12]))
                    elif resolve_why == "minted":
                        self.log("New silicon detected (die=%s) -> auto-assigned card %s (no --card needed)" % (cap_die[:12], resolved_lbl))
                elif resolve_why.startswith("explicit_matches:"):
                    other_lbl = resolve_why.split(":", 1)[1]
                    self.log("NOTE: seated silicon die=%s matches existing card %s (keeping explicit --card %s)" % (cap_die[:12], other_lbl, self.card_label))
            try:
                with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                    _call_with_supported_kwargs(
                        cp.record_fresh_cold_capture,
                        self.cimp, self.profile,
                        snap_path=str(saved), boot_id=cap_bid, dsov=1,
                        card_label=self.card_label, cfg=eff_live, live_macs=live_macs,
                    )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
                self.log(self._bench_conflict_refusal())
                return False
            except (SystemExit, OSError, ValueError):
                pass
        return self.load_snapshot(
            saved, _from_live_capture=True, _captured_boot_id=cap_bid, _captured_ts=cap_ts,
        )

    # -- Stage 2 actions

    def _plan_file_groups(self, plan_path: str = "") -> list[str]:
        pp = plan_path or self.plan_path
        if not pp or not os.path.isfile(pp):
            return []
        try:
            pobj, _psha, _ = fc.load_json_sha(pp)
            pl = fc.load_plan(pobj)
            return list(pl.get("groups") or [])
        except (OSError, ValueError):
            return []

    def _plan_file_media_keep_off(self, plan_path: str = "") -> dict[str, int]:
        pp = plan_path or self.plan_path
        if not pp or not os.path.isfile(pp):
            return {}
        try:
            pobj, _psha, _ = fc.load_json_sha(pp)
            pl = fc.load_plan(pobj)
            mko = pl.get("media_keep_off")
            return dict(mko) if isinstance(mko, dict) else {}
        except (OSError, ValueError):
            return {}

    def _plan_file_media_sweep(self, plan_path: str = "") -> dict:
        pp = plan_path or self.plan_path
        if not pp or not os.path.isfile(pp):
            return {}
        try:
            pobj, _psha, _ = fc.load_json_sha(pp)
            pl = fc.load_plan(pobj)
            ms = pl.get("media_sweep")
            return dict(ms) if isinstance(ms, dict) else {}
        except (OSError, ValueError):
            return {}

    def allowed_extended_groups(self, require_preburn_brief: bool = False) -> list[str]:
        """Return sorted opt-in extended groups ONLY when checked in Stage 2 AND present in the locked plan
        (and for Stage 6 burn, also present in the confirmed Pre-Burn Brief)."""
        plan_groups = set(self._plan_file_groups())
        checked = {g for g in cp.EXTENDED_GROUPS if self.groups.get(g)}
        allowed = checked & plan_groups
        if require_preburn_brief:
            brief_groups = set((self.preburn_brief or {}).get("groups") or ())
            allowed &= brief_groups
        return sorted(allowed)

    def selected_red_groups(self) -> list[str]:
        if not self.red_unlocked:
            return []
        return sorted(g for g in cp.RED_GROUPS if self.groups.get(g))

    def plan_targets_a100_devid(self, plan_path: str = "") -> bool:
        pp = plan_path or self.plan_path
        if not pp or not os.path.isfile(pp):
            return False
        try:
            with open(pp, encoding="utf-8") as fh:
                pl = json.load(fh)
        except (OSError, ValueError):
            return False
        return cb._plan_devid_target(pl) == 0x20B5

    def allowed_red_groups(self, require_preburn_brief: bool = False) -> list[str]:
        """Return sorted Red opt-in groups ONLY when unlocked + checked in Stage 2 AND present in locked plan."""
        if not self.red_unlocked:
            return []
        plan_groups = set(self._plan_file_groups())
        checked = {g for g in cp.RED_GROUPS if self.groups.get(g)}
        allowed = checked & plan_groups
        if require_preburn_brief:
            brief_groups = set((self.preburn_brief or {}).get("groups") or ())
            allowed &= brief_groups
        return sorted(allowed)

    def allowed_optin_groups(self, require_preburn_brief: bool = False) -> list[str]:
        """Return combined sorted Yellow + Red opt-in groups authorized for check/arm-check/burn/verify."""
        return sorted(
            set(self.allowed_extended_groups(require_preburn_brief=require_preburn_brief))
            | set(self.allowed_red_groups(require_preburn_brief=require_preburn_brief))
        )

    def selected_media_keep_off(self, require_preburn_brief: bool = False) -> dict[str, int]:
        """Return verified media_keep_off dict for allowed media groups matching Stage 2, locked plan (and brief)."""
        allowed = set(self.allowed_extended_groups(require_preburn_brief=require_preburn_brief))
        plan_mko = self._plan_file_media_keep_off()
        brief_mko = (self.preburn_brief or {}).get("media_keep_off") if require_preburn_brief else None
        out: dict[str, int] = {}
        for g in cp.MEDIA_GROUPS:
            if g not in allowed:
                continue
            val = self.media_keep_off.get(g)
            if val is None or plan_mko.get(g) != val:
                continue
            if require_preburn_brief and (not isinstance(brief_mko, dict) or brief_mko.get(g) != val):
                continue
            out[g] = val
        return out

    def selected_media_sweep_path(self, require_preburn_brief: bool = False) -> str:
        """Return verified media_sweep_path when allowed media groups match Stage 2, locked plan (and brief)."""
        allowed = set(self.allowed_extended_groups(require_preburn_brief=require_preburn_brief))
        if not any(g in allowed for g in cp.MEDIA_GROUPS):
            return ""
        p = (self.media_sweep_path or "").strip()
        if not p or not os.path.isfile(p):
            return ""
        plan_ms = self._plan_file_media_sweep()
        want_sha = str(plan_ms.get("sha256") or "").lower()
        if not want_sha:
            return ""
        try:
            got_sha = fc.sha256_file(p).lower()
        except OSError:
            return ""
        if got_sha != want_sha:
            return ""
        if require_preburn_brief:
            brief_ms = (self.preburn_brief or {}).get("media_sweep")
            if not isinstance(brief_ms, dict) or str(brief_ms.get("sha256") or "").lower() != got_sha:
                return ""
        return p

    def _active_media_keep_off(self) -> dict[str, int] | None:
        mko = {g: self.media_keep_off[g] for g in cp.MEDIA_GROUPS if self.groups.get(g) and g in self.media_keep_off}
        return mko or None

    def _active_media_sweep_path(self) -> str | None:
        if any(self.groups.get(g) for g in cp.MEDIA_GROUPS) and (self.media_sweep_path or "").strip():
            return self.media_sweep_path.strip()
        return None

    def toggle_fuse_at_cursor(self, confirm_token: str = "", media_keep_off_val=None,
                              media_sweep_path: str = "", override_done: bool = False) -> tuple[bool, str]:
        if not self.ext_fuses:
            return False, "Load or capture a cold snapshot first."
        item = self.ext_fuses[self.fuse_cursor]
        key = item["key"]
        if not item["burnable"]:
            msg = "%s is LOCKED: %s" % (item["label"], item["lock_reason"])
            self.log(msg)
            return False, msg
        turning_on = not self.groups.get(key, False)
        if turning_on and item.get("tier") == "red" and item.get("live_regs_ok") is False:
            why_inel = item.get("live_regs_note") or item.get("current") or "ineligible on this card"
            msg = "%s is INELIGIBLE on this card (%s)" % (item["label"], why_inel)
            self.log(msg)
            return False, msg
        if turning_on and item.get("has_change") is False:
            if item.get("live_regs_ok") is False:
                why_inel = item.get("live_regs_note") or item.get("current") or "ineligible on this card"
                msg = "%s is INELIGIBLE on this card (%s)" % (item["label"], why_inel)
                self.log(msg)
                return False, msg
            if not (override_done or (confirm_token or "").strip().upper() == "OVERRIDE"):
                msg = (
                    "%s is already at target on silicon (0 records needed); "
                    "type OVERRIDE to select anyway."
                ) % item["label"]
                self.log(msg)
                return False, msg
        if item.get("tier") == "red":
            if not self.red_unlocked:
                msg = "%s is LOCKED: unlock Red tier first via [R]" % item["label"]
                self.log(msg)
                return False, msg
            auto_added: list[str] = []
            auto_cleared: list[str] = []
            if turning_on:
                by_key_g = {it["key"]: it for it in self.ext_fuses}
                for g in cp.PROVEN_GROUPS:
                    git = by_key_g.get(g)
                    if git is not None and git.get("has_change") is False:
                        if self.groups.get(g):
                            auto_cleared.append(g)
                        self.groups[g] = False
                    elif not self.groups.get(g):
                        # Pending Green group on a stock card: include automatically for valid single-pass plan
                        self.groups[g] = True
                        auto_added.append(g)
            self.groups[key] = turning_on
            self.recompute_preview()
            self.plan_synced = False
            self._invalidate_preburn()
            notes = []
            if auto_added:
                notes.append("auto-included pending Green: %s" % ", ".join(auto_added))
            if auto_cleared:
                notes.append("cleared already-active: %s" % ", ".join(auto_cleared))
            note_s = (" (%s)" % "; ".join(notes)) if notes else ""
            msg = "Red %s toggled %s%s" % (item["label"], "ON" if turning_on else "OFF", note_s)
            self.log(msg)
            return True, msg
        if turning_on and item.get("opt_in"):
            want_tok = key.upper()
            if (confirm_token or "").strip() != want_tok:
                msg = "Opt-in %s requires typed uppercase confirmation %s (cancelled)" % (item["label"], want_tok)
                self.log(msg)
                return False, msg
            if key in cp.MEDIA_GROUPS:
                ms_cand = (media_sweep_path or self.media_sweep_path or "").strip()
                if not ms_cand:
                    msg = (
                        "Opt-in %s requires a ga100-media-sweep-v1 JSON sweep file "
                        "(defect state cannot be read before burning; cancelled)"
                    ) % item["label"]
                    self.log(msg)
                    return False, msg
                ms_abs = os.path.abspath(os.path.expanduser(ms_cand))
                media_after = sorted({g for g in cp.MEDIA_GROUPS if self.groups.get(g)} | {key})
                try:
                    exp_die_id = fc.snap_die_id(self.info["snap"]) if (self.info and "snap" in self.info) else None
                    sweep_info = vb.load_media_sweep(
                        ms_abs, media_after,
                        expected_die_id=exp_die_id,
                        expected_snap_sha256=(self.snap_sha or None),
                        expected_snap_utc=(self.info.get("snap") if isinstance(self.info, dict) else None),
                    )
                except (OSError, ValueError, fc.PlanError) as e:
                    msg = "Opt-in %s refused (invalid --media-sweep): %s" % (item["label"], e)
                    self.log(msg)
                    return False, msg
                if media_keep_off_val is None or (isinstance(media_keep_off_val, str) and not media_keep_off_val.strip()):
                    msg = (
                        "Opt-in %s requires explicit media_keep_off from a volatile functional sweep "
                        "(defect state cannot be read before burning; cancelled)"
                    ) % item["label"]
                    self.log(msg)
                    return False, msg
                try:
                    parsed = cp.parse_media_keep_off_value(key, media_keep_off_val)
                except ValueError as e:
                    msg = "Opt-in %s refused: %s" % (item["label"], e)
                    self.log(msg)
                    return False, msg
                expect_mask = sweep_info["nvdec_mask"] if key == "nvdec" else sweep_info["nvjpg_ofa"]
                if parsed != expect_mask:
                    msg = (
                        "Opt-in %s refused: media_keep_off.%s=%r does not match sweep file value %r"
                        % (item["label"], key, parsed, expect_mask)
                    )
                    self.log(msg)
                    return False, msg
                # Ensure any previously selected media group mask also matches this sweep file
                for prev_mg, prev_val in self.media_keep_off.items():
                    if prev_mg == key or not self.groups.get(prev_mg):
                        continue
                    prev_exp = sweep_info["nvdec_mask"] if prev_mg == "nvdec" else sweep_info["nvjpg_ofa"]
                    if prev_val != prev_exp:
                        msg = (
                            "Opt-in %s refused: sweep file %s mask %r does not match active media_keep_off.%s=%r"
                            % (item["label"], prev_mg, prev_exp, prev_mg, prev_val)
                        )
                        self.log(msg)
                        return False, msg
                self.media_keep_off[key] = parsed
                self.media_sweep_path = ms_abs
        elif not turning_on:
            self.media_keep_off.pop(key, None)
            if not any(self.groups.get(g) for g in cp.MEDIA_GROUPS if g != key):
                self.media_sweep_path = ""

        self.groups[key] = turning_on
        self.recompute_preview()
        self.plan_synced = False
        self._invalidate_preburn()
        state = "ON" if self.groups[key] else "OFF"
        core_still_on = any(self.groups.get(g) for g in cp.PROVEN_GROUPS)
        if self.groups[key] and item.get("opt_in") and item.get("live_regs_ok") is False:
            msg = "%s enabled (requires Stage 1 [E] --ext fresh cold read before locking plan)" % item["label"]
        elif self.groups[key] and item.get("opt_in") and core_still_on:
            if key in self.media_keep_off:
                sw_bn = os.path.basename(self.media_sweep_path) or "-"
                mv_s = ("%#04x" % self.media_keep_off[key]) if key == "nvdec" else str(self.media_keep_off[key])
                msg = (
                    "%s toggled ON (media_keep_off.%s=%s from %s; combined single-pass plan with Green)."
                ) % (item["label"], key, mv_s, sw_bn)
            else:
                msg = (
                    "%s toggled ON (combined single-pass plan with Green)."
                ) % item["label"]
        elif self.groups[key] and key in self.media_keep_off:
            sw_bn = os.path.basename(self.media_sweep_path) or "-"
            msg = ("%s ON (media record %s). The engines are checked after the burn: Stage 7 [V], a decode test, "
                   "then [K] MEDIA OK." % (item["label"], sw_bn))
        else:
            msg = "%s toggled %s" % (item["label"], state)
        self.log(msg)
        return True, msg

    def select_all_green(self) -> None:
        for g in cp.PROVEN_GROUPS:
            self.groups[g] = True
        for g in cp.EXTENDED_GROUPS:
            self.groups[g] = False
        for g in cp.RED_GROUPS:
            if g in self.groups:
                self.groups[g] = False
        self.media_keep_off.clear()
        self.media_sweep_path = ""
        self.plan_synced = False
        self._invalidate_preburn()
        self.recompute_preview()
        self.log("Selected Core 3 green unlock groups (Compute, Memory, PCIe); opt-in Yellow/Red cleared.")

    def yellow_all_ready(self) -> tuple[bool, str]:
        """[Y] precondition: a cold --ext snapshot is loaded and all 3 Yellow groups are offered (works single-pass or post-Green)."""
        if not self.info or not self.ext_fuses:
            return False, "All Yellow: load or capture a cold snapshot first (Stage 1 [E] --ext read)."
        items = {it["key"]: it for it in self.ext_fuses if it.get("key") in cp.EXTENDED_GROUPS}
        for g in cp.EXTENDED_GROUPS:
            it = items.get(g)
            if not it or not it.get("burnable"):
                why = (it or {}).get("lock_reason") or "not offered for this card"
                return False, "All Yellow: %s is not available (%s)" % ((it or {}).get("label", g), why)
            if it.get("live_regs_ok") is False:
                return False, "All Yellow needs a fresh Stage 1 [E] --ext cold read (live MIG/media registers missing)."
        if not self.snap_path or not os.path.isfile(self.snap_path):
            return False, "All Yellow: the loaded snapshot file is missing; capture again with Stage 1 [E]."
        return True, ""

    def default_media_sweep_path(self) -> str:
        """Sweep record path for [Y]: <snapshot-stem>-media-sweep.json next to the loaded snapshot."""
        stem = os.path.splitext(os.path.basename(self.snap_path))[0]
        return os.path.join(os.path.dirname(os.path.abspath(self.snap_path)), stem + "-media-sweep.json")

    def media_mask_from_record(self, media_sweep_path: str, key: str) -> tuple[bool, object]:
        """Validate the media record for the loaded snapshot and return the keep-off value for one media group."""
        ms_abs = os.path.abspath(os.path.expanduser(media_sweep_path or ""))
        media_after = sorted({g for g in cp.MEDIA_GROUPS if self.groups.get(g)} | {key})
        try:
            info = vb.load_media_sweep(
                ms_abs, media_after,
                expected_die_id=fc.snap_die_id(self.info["snap"]),
                expected_snap_sha256=(self.snap_sha or None),
                expected_snap_utc=self.info.get("snap"),
            )
        except (OSError, ValueError, fc.PlanError, KeyError, TypeError) as e:
            return False, "%s refused: media record %s is not valid for this snapshot: %s" % (
                key, os.path.basename(ms_abs), e)
        return True, int(info["nvdec_mask"] if key == "nvdec" else info["nvjpg_ofa"])

    def enable_all_yellow(self, media_sweep_path: str) -> tuple[bool, str]:
        """Turn on MIG/SYS_PIPE, NVDEC and NVJPG/OFA together from one validated sweep record (masks taken from it)."""
        ok, why = self.yellow_all_ready()
        if not ok:
            self.log(why)
            return False, why
        ms_abs = os.path.abspath(os.path.expanduser(media_sweep_path or ""))
        try:
            exp_die_id = fc.snap_die_id(self.info["snap"])
            sweep_info = vb.load_media_sweep(
                ms_abs, sorted(cp.MEDIA_GROUPS),
                expected_die_id=exp_die_id,
                expected_snap_sha256=(self.snap_sha or None),
                expected_snap_utc=self.info.get("snap"),
            )
        except (OSError, ValueError, fc.PlanError) as e:
            msg = "All Yellow refused: sweep record %s is not valid for this snapshot: %s" % (os.path.basename(ms_abs), e)
            self.log(msg)
            return False, msg
        by_key_y = {it["key"]: it for it in self.ext_fuses}
        y_added_g: list[str] = []
        y_cleared_g: list[str] = []
        for g in cp.PROVEN_GROUPS:
            git = by_key_y.get(g)
            if git is not None and git.get("has_change") is False:
                if self.groups.get(g):
                    y_cleared_g.append(g)
                self.groups[g] = False
            else:
                if not self.groups.get(g):
                    y_added_g.append(g)
                self.groups[g] = True
        for g in cp.EXTENDED_GROUPS:
            eit = by_key_y.get(g)
            self.groups[g] = False if (eit is not None and eit.get("has_change") is False) else True
        self.media_keep_off = {
            "nvdec": int(sweep_info["nvdec_mask"]),
            "nvjpg_ofa": int(sweep_info["nvjpg_ofa"]),
        }
        self.media_sweep_path = ms_abs
        self.recompute_preview()
        self.plan_synced = False
        self._invalidate_preburn()
        y_notes = []
        if y_added_g:
            y_notes.append("auto-included pending Green: %s" % ", ".join(y_added_g))
        if y_cleared_g:
            y_notes.append("cleared already-active: %s" % ", ".join(y_cleared_g))
        y_note_s = (" [%s]" % "; ".join(y_notes)) if y_notes else ""
        msg = ("All Yellow ON: MIG/SYS_PIPE, NVDEC and NVJPG/OFA%s (media record %s). Press [Enter] to lock the plan; "
               "the engines are checked after the burn ([V], a decode test, [K] MEDIA OK)." % (y_note_s, os.path.basename(ms_abs)))
        self.log(msg)
        return True, msg

    def red_unlock_ready(self) -> tuple[bool, str]:
        """Red tier precondition: a cold snapshot is loaded (works for both 1-shot Green+Yellow+Red and post-Green Pass 2)."""
        if not self.info or not self.ext_fuses:
            return False, "Red tier: load or capture a cold snapshot first (Stage 1)."
        return True, ""

    def unlock_red(self, confirm_token: str = "") -> tuple[bool, str]:
        """Unlock Stage 2 Red opt-in items (all OFF by default) once Green is complete (zero typed ceremony)."""
        ok, why = self.red_unlock_ready()
        if not ok:
            self.log(why)
            return False, why
        self.red_unlocked = True
        for g in cp.RED_GROUPS:
            self.groups.setdefault(g, False)
        self.ext_fuses = cp.inspect_extended_fuses(self.info, include_red=True)
        for _fi in self.ext_fuses:
            if _fi.get("burnable") and _fi.get("has_change") is False:
                self.groups[_fi["key"]] = False
        if self.ext_fuses:
            self.fuse_cursor = min(self.fuse_cursor, len(self.ext_fuses) - 1)
        self.recompute_preview()
        msg = "RED tier unlocked (all Red items start OFF; Space toggles pending fuses, [R] prompts for A100 preset)."
        self.log(msg)
        return True, msg

    def enable_red_a100_preset(
        self,
        include_nvlink: bool = False,
        include_opengl: bool = False,
        include_yellow: bool = False,
        media_sweep_path: str = "",
    ) -> tuple[bool, str]:
        """Select pending A100 conversion preset (auto-including pending Green Core on stock cards, plus optional all Yellow)."""
        if not self.red_unlocked:
            msg = "Red A100 preset requires unlocking Red tier first (press [R])."
            self.log(msg)
            return False, msg
        ok, why = self.red_unlock_ready()
        if not ok:
            self.log(why)
            return False, why
        by_key = {it["key"]: it for it in self.ext_fuses}

        # Validate media sweep up front if include_yellow requests pending nvdec / nvjpg_ofa
        yellow_selected: list[str] = []
        yellow_skipped: list[str] = []
        sweep_info = None
        ms_abs = ""
        if include_yellow:
            for g in cp.EXTENDED_GROUPS:
                it = by_key.get(g)
                if it is not None and (it.get("has_change") is False or it.get("live_regs_ok") is False or not it.get("burnable")):
                    yellow_skipped.append(g)
                else:
                    yellow_selected.append(g)
            need_media_g = [g for g in cp.MEDIA_GROUPS if g in yellow_selected]
            if need_media_g:
                ms_cand = (media_sweep_path or self.media_sweep_path or "").strip()
                if not ms_cand:
                    msg = "1-shot ALL preset requires a media sweep record for %s." % ", ".join(need_media_g)
                    self.log(msg)
                    return False, msg
                ms_abs = os.path.abspath(os.path.expanduser(ms_cand))
                try:
                    exp_die_id = fc.snap_die_id(self.info["snap"])
                    sweep_info = vb.load_media_sweep(
                        ms_abs, sorted(need_media_g),
                        expected_die_id=exp_die_id,
                        expected_snap_sha256=(self.snap_sha or None),
                        expected_snap_utc=(self.info.get("snap") if isinstance(self.info, dict) else None),
                    )
                except (OSError, ValueError, fc.PlanError) as e:
                    msg = "1-shot ALL preset refused: media sweep %s invalid: %s" % (os.path.basename(ms_abs), e)
                    self.log(msg)
                    return False, msg

        preset = {"speed_select", "reconfig", "col_fp64", "col_ecc", "col_row_remap", "a100_devid"}
        if include_nvlink:
            preset.add("nvlink")
        if include_opengl:
            preset.add("col_opengl")
        red_selected: list[str] = []
        red_skipped: list[str] = []
        for g in sorted(preset):
            it = by_key.get(g)
            if it is not None and (it.get("has_change") is False or it.get("live_regs_ok") is False):
                red_skipped.append(g)
            else:
                red_selected.append(g)

        green_selected: list[str] = []
        green_auto_added: list[str] = []
        green_auto_cleared: list[str] = []
        for g in cp.PROVEN_GROUPS:
            it = by_key.get(g)
            if it is not None and it.get("has_change") is False:
                if self.groups.get(g):
                    green_auto_cleared.append(g)
                self.groups[g] = False
            else:
                if not self.groups.get(g):
                    green_auto_added.append(g)
                self.groups[g] = True
                green_selected.append(g)

        if include_yellow:
            yel_set = set(yellow_selected)
            for g in cp.EXTENDED_GROUPS:
                self.groups[g] = (g in yel_set)
            self.media_keep_off.clear()
            self.media_sweep_path = ""
            if sweep_info is not None:
                if "nvdec" in yel_set:
                    self.media_keep_off["nvdec"] = int(sweep_info["nvdec_mask"])
                if "nvjpg_ofa" in yel_set:
                    self.media_keep_off["nvjpg_ofa"] = int(sweep_info["nvjpg_ofa"])
                self.media_sweep_path = ms_abs
        else:
            # Keep any already-enabled pending Yellow groups intact rather than wiping them
            for g in cp.EXTENDED_GROUPS:
                it = by_key.get(g)
                if it is not None and it.get("has_change") is False:
                    self.groups[g] = False

        all_chosen = green_selected + (yellow_selected if include_yellow else []) + red_selected
        if not all_chosen:
            msg = "RED A100 preset: all preset fuses are already at target or ineligible on silicon (nothing selected)."
            self.log(msg)
            return False, msg
        sel_set = set(red_selected)
        for g in cp.RED_GROUPS:
            self.groups[g] = (g in sel_set)
        self.plan_synced = False
        self._invalidate_preburn()
        self.recompute_preview()
        skipped = yellow_skipped + red_skipped
        extra_notes = []
        if green_auto_added:
            extra_notes.append("auto-included pending Green: %s" % ", ".join(green_auto_added))
        if green_auto_cleared:
            extra_notes.append("cleared already-active: %s" % ", ".join(green_auto_cleared))
        if skipped:
            extra_notes.append("skipped already-set/ineligible: %s" % ", ".join(skipped))
        skip_note = (" (%s)" % "; ".join(extra_notes)) if extra_notes else ""
        tag = "1-shot ALL A100" if (include_yellow or green_selected) else "RED A100"
        msg = "%s preset selected (%s)%s; press [Enter] to lock plan -> Stage 3." % (
            tag, ", ".join(all_chosen), skip_note
        )
        self.log(msg)
        return True, msg

    # -- Advanced CLI flag drawer helpers (Stage 2 / Stage 4 [X])

    def _invalidate_plan_lock(self) -> None:
        """Invalidate locked plan + Stage 3/5 state whenever plan-shaping flags change."""
        had_locked = bool(self.plan_sha or (self.plan_path and os.path.isfile(self.plan_path)))
        self.plan_synced = False
        self.plan_sha = ""
        if had_locked:
            self.plan_relock_required = True
        self.prehunt_brief = None
        self.prehunt_paths = None
        self.done_stages.discard(3)
        self._invalidate_preburn()

    def _preview_plan_sha256(self) -> str:
        """Return lowercase SHA-256 of the current Stage 2/Advanced preview plan bytes, or '' if unavailable."""
        prev = self.recompute_preview() if self.info else self.preview
        if isinstance(prev, dict) and prev.get("state") == "ok" and prev.get("plan_bytes"):
            return hashlib.sha256(prev["plan_bytes"]).hexdigest().lower()
        return ""

    def _check_plan_lock_current(self) -> tuple[bool, str]:
        """Locked plan is current: not invalidated, SHA set and matching the file, and an exact match for a
        successful current preview. Used before Stage 5 verify, arm-check and Stage 6 burn."""
        if self.plan_relock_required:
            return False, "REFUSED: plan options changed since the Stage 3 lock (DEVIDB / target); re-lock in Stage 3"
        if not self.plan_sha or not self.plan_path or not os.path.isfile(self.plan_path):
            return False, "REFUSED: no current locked plan; lock the plan in Stage 3"
        try:
            file_sha = fc.sha256_file(self.plan_path).lower()
        except OSError as e:
            return False, "REFUSED: locked plan unreadable (%s); re-lock in Stage 3" % e
        if file_sha != self.plan_sha.strip().lower():
            return False, "REFUSED: locked plan file SHA %s != lock %s; re-lock in Stage 3" % (file_sha[:12], self.plan_sha[:12])
        if not self.info:
            return False, "REFUSED: no cold snapshot loaded, so the locked plan cannot be compared with a current preview"
        prev = self.recompute_preview()
        if not isinstance(prev, dict) or prev.get("state") != "ok" or not prev.get("plan_bytes"):
            detail = (prev or {}).get("detail") if isinstance(prev, dict) else "no preview"
            return False, "REFUSED: current preview failed (%s), so the locked plan cannot be compared" % (
                str(detail or (prev or {}).get("state") or "no preview").splitlines()[0][:100],)
        prev_sha = hashlib.sha256(prev["plan_bytes"]).hexdigest().lower()
        if prev_sha != file_sha:
            return False, "REFUSED: current Stage 2/Advanced preview SHA (%s) differs from locked plan SHA (%s); re-lock in Stage 3" % (
                prev_sha[:12], file_sha[:12])
        return True, ""

    def toggle_include_devidb(self) -> tuple[bool, str]:
        """Toggle DEVIDB (0x20F5) alongside DEVIDA (0x20B5) for a100_devid plans (CLI --no-devidb)."""
        self.include_devidb = not self.include_devidb
        self._invalidate_plan_lock()
        self.recompute_preview()
        relock = " (re-lock in Stage 3 required)" if self.plan_relock_required else ""
        msg = (
            "Advanced: DEVIDB ON (DEVIDA+DEVIDB, 2 rows: c2/b37+b38)%s" % relock
            if self.include_devidb
            else "Advanced: DEVIDB OFF (--no-devidb; DEVIDA only, 1 row: c2/b37)%s" % relock
        )
        self.log(msg)
        return True, msg

    def cycle_devid_target(self) -> tuple[bool, str]:
        """Cycle a100_devid target: Auto -> 0x20B5 -> 0x20C2 -> Auto (CLI --devid-target)."""
        order = (None, 0x20B5, 0x20C2)
        cur = self.devid_target if self.devid_target in order else None
        self.devid_target = order[(order.index(cur) + 1) % len(order)]
        self._invalidate_plan_lock()
        self.recompute_preview()
        lbl = "Auto (0x20B5 / rollback 0x20C2)" if self.devid_target is None else ("%#06x" % self.devid_target)
        relock = " (re-lock in Stage 3 required)" if self.plan_relock_required else ""
        msg = "Advanced: DevID target = %s%s" % (lbl, relock)
        self.log(msg)
        return True, msg

    def toggle_adaptive_overlap(self) -> tuple[bool, str]:
        """Toggle push3 release-edge overlap escalation in adaptive hunts (CLI --no-overlap)."""
        self.adaptive_allow_overlap = not self.adaptive_allow_overlap
        msg = (
            "Advanced: Push3 overlap AUTO on lab-psr1-push3"
            if self.adaptive_allow_overlap
            else "Advanced: Push3 overlap OFF (--no-overlap)"
        )
        self.log(msg)
        return True, msg

    ADAPTIVE_VBANDS = ((338, 406), (350, 406), (325, 406), (300, 406), (338, 450), (388, 450))
    ADAPTIVE_SAFE_FLOOR_DEFAULT = 338

    def next_adaptive_vband(self) -> tuple[int, int]:
        """Return the next (min_v, max_v) band in the Stage 4 [X] cycle."""
        cur = (self.adaptive_min_v, self.adaptive_max_v)
        idx = self.ADAPTIVE_VBANDS.index(cur) if cur in self.ADAPTIVE_VBANDS else 0
        return self.ADAPTIVE_VBANDS[(idx + 1) % len(self.ADAPTIVE_VBANDS)]

    def cycle_adaptive_vband(self, *, confirm_low_floor: bool = False) -> tuple[bool, str]:
        """Cycle adaptive voltage search band (CLI --min-v / --floor / --max-v).

        Any band lowering the hard floor below 338 mV (e.g. 325..406) requires
        confirm_low_floor=True; otherwise it is safely skipped to the next >=338 mV band.
        """
        bands = self.ADAPTIVE_VBANDS
        cur = (self.adaptive_min_v, self.adaptive_max_v)
        idx = bands.index(cur) if cur in bands else 0
        nxt_idx = (idx + 1) % len(bands)
        nxt = bands[nxt_idx]
        skipped_low = None
        if nxt[0] < self.ADAPTIVE_SAFE_FLOOR_DEFAULT and not confirm_low_floor:
            skipped_low = nxt
            for step in range(1, len(bands)):
                cand = bands[(nxt_idx + step) % len(bands)]
                if cand[0] >= self.ADAPTIVE_SAFE_FLOOR_DEFAULT:
                    nxt = cand
                    break
        self.adaptive_min_v, self.adaptive_max_v = nxt
        if self.adaptive_min_v < self.ADAPTIVE_SAFE_FLOOR_DEFAULT:
            msg = "Advanced: Adaptive V-band = %d..%d mV (LOW FLOOR <%dmV confirmed)" % (
                self.adaptive_min_v, self.adaptive_max_v, self.ADAPTIVE_SAFE_FLOOR_DEFAULT
            )
        elif skipped_low is not None:
            msg = "Advanced: Skipped low-floor %d..%d -> Adaptive V-band = %d..%d mV" % (
                skipped_low[0], skipped_low[1], self.adaptive_min_v, self.adaptive_max_v
            )
        else:
            msg = "Advanced: Adaptive V-band = %d..%d mV" % (self.adaptive_min_v, self.adaptive_max_v)
        self.log(msg)
        return True, msg

    def cycle_adaptive_poison_streak(self) -> tuple[bool, str]:
        """Cycle consecutive recovered poison streak before reboot (CLI --poison-streak)."""
        vals = (4, 2, 6)
        idx = vals.index(self.adaptive_poison_streak) if self.adaptive_poison_streak in vals else 0
        self.adaptive_poison_streak = vals[(idx + 1) % len(vals)]
        msg = "Advanced: Adaptive poison streak = %d" % self.adaptive_poison_streak
        self.log(msg)
        return True, msg

    def toggle_adaptive_fast_shot(self) -> tuple[bool, str]:
        """Toggle --fast-shot mode for adaptive hunts (default ON)."""
        self.adaptive_fast_shot = not getattr(self, "adaptive_fast_shot", True)
        msg = (
            "Advanced: Fast Shot ON (--fast-shot; newline PMBus + fast trace + tight BAR0 poll + early DSOV=1)"
            if self.adaptive_fast_shot
            else "Advanced: Fast Shot OFF (legacy slow timing)"
        )
        self.log(msg)
        return True, msg

    def toggle_adaptive_on_poison(self) -> tuple[bool, str]:
        """Toggle multi-boot poison retry policy for adaptive hunts (default CONTINUE)."""
        self.adaptive_on_poison_continue = not getattr(self, "adaptive_on_poison_continue", True)
        msg = (
            "Advanced: Adaptive On-Poison = CONTINUE (--on-poison continue; auto cold-cycle on tip)"
            if self.adaptive_on_poison_continue
            else "Advanced: Adaptive On-Poison = STOP (--on-poison stop; halt on poison tip)"
        )
        self.log(msg)
        return True, msg

    def _telemetry_mod(self):
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_telemetry as ct  # noqa: E402
        return ct

    def needs_telemetry_prompt(self) -> bool:
        try:
            return bool(self._telemetry_mod().needs_consent_prompt(self.cimp))
        except Exception:
            return False

    def telemetry_enabled(self) -> bool:
        try:
            return bool(self._telemetry_mod().telemetry_enabled(self.cimp))
        except Exception:
            return False

    def set_telemetry_consent(self, consent: str) -> tuple[bool, str]:
        ct = self._telemetry_mod()
        cfg = ct.set_telemetry_consent(self.cimp, consent)
        if cfg["consent"] == "enabled":
            msg = "Telemetry: ON (opt-in hardware-free glitch telemetry saved; ./cimp telemetry off to disable)"
        else:
            msg = "Telemetry: OFF (saved; ./cimp telemetry on or [X] to opt in later)"
        self.log(msg)
        return True, msg

    def toggle_telemetry_consent(self) -> tuple[bool, str]:
        return self.set_telemetry_consent("disabled" if self.telemetry_enabled() else "enabled")

    def pico_cycle_board(self) -> tuple[bool, str]:
        """Cycle target RP2350 board in the Pico Firmware overlay."""
        order = ("pico2_w", "pico2", "rp2350b")
        idx = order.index(self.pico_board) if self.pico_board in order else 0
        self.pico_board = order[(idx + 1) % len(order)]
        msg = "Pico FW: board = %s (%s)" % (self.pico_board, cpico.BOARD_SPECS[self.pico_board]["label"])
        self.log(msg)
        return True, msg

    def pico_toggle_auto_bootsel(self) -> tuple[bool, str]:
        """Toggle software BOOTSEL entry (`picotool reboot -f -u` -> 1200-baud touch) vs manual button."""
        self.pico_auto_bootsel = not self.pico_auto_bootsel
        msg = (
            "Pico FW: BOOTSEL entry = AUTO (picotool reboot -f -u -> 1200-baud -> button fallback)"
            if self.pico_auto_bootsel
            else "Pico FW: BOOTSEL entry = MANUAL (hold BOOTSEL button + replug USB, safest)"
        )
        self.log(msg)
        return True, msg

    def pico_toggle_local(self) -> tuple[bool, str]:
        """Toggle target host for Pico firmware check/flash: SSH bench vs local USB."""
        self.pico_local = not self.pico_local
        msg = "Pico FW: target = %s" % ("LOCAL USB (--local)" if self.pico_local else "CONFIGURED BENCH (SSH)")
        self.log(msg)
        return True, msg

    def pico_set_custom_uf2(self, raw_path: str) -> tuple[bool, str]:
        """Select a user-supplied custom RP2350 .uf2 file, or clear back to built-in normal prebuilt."""
        cleaned = (raw_path or "").strip()
        if not cleaned:
            self.pico_custom_uf2 = ""
            msg = "Pico FW: using built-in normal 150 MHz prebuilt UF2 (%s)" % self.pico_board
            self.log(msg)
            return True, msg
        p_uf2 = os.path.abspath(os.path.expanduser(cleaned))
        if not os.path.isfile(p_uf2):
            msg = "REFUSED: custom UF2 file not found: %s" % p_uf2
            self.log(msg)
            return False, msg
        info = cpico.inspect_uf2(p_uf2)
        if not info.get("ok"):
            msg = "REFUSED: invalid RP2350 UF2 (%s)" % "; ".join(info.get("errors") or ["check failed"])
            self.log(msg)
            return False, msg
        want_bid = cpico.BOARD_SPECS.get(self.pico_board, {}).get("board_id", "")
        if info.get("board_id") and want_bid and info["board_id"] != want_bid:
            msg = "REFUSED: UF2 is built for board=%s, not selected board %s (%s); switch [B]Board first." % (
                info["board_id"], self.pico_board, want_bid
            )
            self.log(msg)
            return False, msg
        self.pico_custom_uf2 = p_uf2
        tags = []
        if info.get("is_debug"):
            tags.append("DEBUG 1.50V")
        if not info.get("is_push3"):
            tags.append("CUSTOM/UNVERIFIED")
        tag_s = (" [%s]" % ", ".join(tags)) if tags else ""
        msg = "Pico FW: custom UF2 selected: %s%s (sha256=%s...)" % (
            os.path.basename(p_uf2), tag_s, (info.get("sha256") or "")[:12],
        )
        self.log(msg)
        return True, msg

    def pico_selected_uf2_info(self) -> tuple[dict | None, str]:
        """Resolve and verify either the built-in normal 150 MHz push3 UF2 or the user's selected custom UF2."""
        try:
            custom_p = getattr(self, "pico_custom_uf2", "") or ""
            if custom_p:
                info = cpico.resolve_uf2(
                    self.pico_board,
                    uf2_path=custom_p,
                    allow_unverified=True,
                    allow_debug=True,
                )
                want_bid = cpico.BOARD_SPECS.get(self.pico_board, {}).get("board_id", "")
                if info.get("board_id") and want_bid and info["board_id"] != want_bid:
                    return None, "custom UF2 built for board=%s, not %s (%s)" % (info["board_id"], self.pico_board, want_bid)
                info["is_custom"] = True
                return info, ""
            info = cpico.resolve_uf2(self.pico_board)
            info["is_custom"] = False
            return info, ""
        except Exception as e:
            return None, str(e)

    def _pico_bench_busy_reason(self) -> str:
        """Return refusal reason if touching/probing/flashing Pico is unsafe right now (even in local mode)."""
        if getattr(self, "update_applied", False):
            return "REFUSED: CiMP was updated on disk; restart `./cimp start` before probing or flashing Pico."
        try:
            if self.hunt_alive():
                return "REFUSED: active hunt running; stop hunt before probing or flashing Pico."
            if self._controller_lock_busy():
                return "REFUSED: controller bench lock busy (another hunt/burn/tool is active)."
            if self.has_active_hold():
                return "REFUSED: an unburned hold is active; do not probe or reset Pico while held."
            if self._armed_or_cold_cycle_required():
                return self._no_cold_advice("REFUSED: bench is armed/burned; run cold power cycle before probing or flashing Pico.")
            if self._verify_owed():
                return "REFUSED: post-burn cold verification is still owed; verify before flashing Pico."
        except Exception as e:
            return "REFUSED: cannot confirm idle bench state before touching Pico (%s)." % e
        return ""

    def pico_refresh_status(self) -> tuple[bool, str]:
        """Read-only probe of live Pico USB state, `v` banner (canonical lock), picotool, and ga100vfi."""
        why_busy = self._pico_bench_busy_reason()
        if why_busy:
            self.pico_status = None
            self.pico_error = why_busy
            self.log(why_busy)
            return False, why_busy
        try:
            ctx = cpico.TargetExec(local=self.pico_local, profile=self.profile, cimp_mod=self.cimp)
            st_p = cpico.probe_target(ctx, expected_board=self.pico_board)
            self.pico_status = st_p
            self.pico_error = ""
            fw_m = (st_p.get("fw") or {}).get("fw_marker") or st_p["device_state"]
            msg = "Pico FW status (%s): %s | campaign_ready=%s" % (
                st_p["host"], fw_m, "YES" if st_p["campaign_ready"] else "NO"
            )
            self.log(msg)
            return True, msg
        except Exception as e:
            self.pico_status = None
            self.pico_error = str(e)
            msg = "Pico FW probe error: %s" % str(e).splitlines()[0][:90]
            self.log(msg)
            return False, msg

    def refresh_build_info(self) -> dict:
        """Refresh cached local version/build/git SHA info."""
        self.build_info = cupd.local_build_info()
        return self.build_info

    def start_background_update_check(self) -> None:
        """Launch one non-blocking background repo update check on TUI startup."""
        if self.update_check_running or self.update_check_done or cupd.update_checks_disabled() or os.environ.get("PYTEST_CURRENT_TEST") or not sys.stdin.isatty():
            return
        self.update_check_running = True

        def _worker():
            try:
                res = cupd.check_for_update(timeout=4.0)
                self.update_info = res
                if res.get("status") == "UPDATE_AVAILABLE":
                    self.log("Update available: %s -> %s (press Stage 1 [W] to update)." % (
                        self.build_info.get("display", ""), res.get("remote_sha", ""),
                    ))
            except Exception:
                pass
            finally:
                self.update_check_done = True
                self.update_check_running = False

        t = threading.Thread(target=_worker, name="cimp-update-check", daemon=True)
        t.start()

    def check_update_sync(self) -> tuple[bool, str]:
        """Run an on-demand repo update check (Stage 1 [W]Update)."""
        self.refresh_build_info()
        res = cupd.check_for_update(timeout=5.0, force=True)
        self.update_info = res
        self.update_check_done = True
        msg = res.get("message") or ("Update status: %s" % res.get("status", "UNKNOWN"))
        self.log(msg)
        return res.get("status") != "OFFLINE", msg

    def can_prompt_update_now(self) -> bool:
        """True when a startup update prompt can safely be shown without interrupting bench work."""
        if getattr(self, "update_prompt_shown", True) or getattr(self, "update_applied", False):
            return False
        u = getattr(self, "update_info", None)
        if not isinstance(u, dict) or u.get("status") != "UPDATE_AVAILABLE":
            return False
        if not u.get("can_pull", False):
            return False
        if getattr(self, "stage", 1) != 1:
            return False
        try:
            if self.hunt_alive() or self._controller_lock_busy():
                return False
            if self.has_active_hold() or self._armed_or_cold_cycle_required() or self._verify_owed():
                return False
        except Exception:
            return False
        return True

    def reset_advanced_options(self) -> tuple[bool, str]:
        """Reset all advanced CLI flag overrides back to defaults."""
        plan_changed = (not self.include_devidb) or (self.devid_target is not None)
        self.include_devidb = True
        self.devid_target = None
        self.adaptive_allow_overlap = True
        self.adaptive_min_v = 338
        self.adaptive_max_v = 406
        self.adaptive_poison_streak = 4
        self.adaptive_fast_shot = True
        self.adaptive_on_poison_continue = True
        if plan_changed:
            self._invalidate_plan_lock()
            self.recompute_preview()
        msg = "Advanced options reset to defaults."
        self.log(msg)
        return True, msg

    def review_custom_hunt_plan(self) -> dict | None:
        """Read the custom hunt plan once and resolve its effective limits with the launcher's own resolver
        (goldilocks_hunt.effective_limits). The returned bytes and sha256 are what start_hunt launches."""
        if not self.hunt_plan_custom:
            return None
        name = os.path.basename(self.hunt_plan_custom)
        rev = {"path": self.hunt_plan_custom, "name": name, "phase": "unknown", "kind": None, "error": "",
               "min_v": None, "max_v": None, "allow_overlap": None, "poison_streak": None,
               "unverified": [], "bytes": b"", "sha256": ""}
        try:
            with open(self.hunt_plan_custom, "rb") as fh:
                raw = fh.read()
            pl = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as e:
            rev.update(error="plan unreadable (%s)" % e, summary="%s: unreadable" % name)
            return rev
        rev["bytes"] = raw
        rev["sha256"] = hashlib.sha256(raw).hexdigest()
        rev["phase"] = str(pl.get("phase") or "custom") if isinstance(pl, dict) else "unknown"
        rev.update(gh.effective_limits(pl))
        if rev["error"]:
            rev["summary"] = "%s: REFUSED (%s)" % (name, rev["error"])
            return rev
        v_s = ("%d..%d mV" % (rev["min_v"], rev["max_v"])) if (rev["min_v"] is not None and rev["max_v"] is not None) else "V unverified"
        ov_s = "overlap=?" if rev["allow_overlap"] is None else ("overlap=ON" if rev["allow_overlap"] else "overlap=OFF")
        ps_s = ("poison_streak=%d" % rev["poison_streak"]) if rev["poison_streak"] is not None else "poison_streak=?"
        rev["summary"] = "%s (%s, %s): %s, %s, %s" % (name, rev["kind"], rev["sha256"][:12], v_s, ov_s, ps_s)
        return rev

    def custom_hunt_plan_limits(self) -> dict | None:
        """Effective limits of the custom hunt plan (see review_custom_hunt_plan)."""
        return self.review_custom_hunt_plan()

    def check_custom_hunt_plan_conflicts(self, review: dict | None = None) -> tuple[bool, str]:
        """Refuse a custom hunt plan that the launcher would not run as reviewed (ambiguous or unknown format), or
        whose effective limits conflict with, or cannot be checked against, an operator-selected [X] restriction."""
        if not self.hunt_plan_custom:
            return True, ""
        lim = review if review is not None else (self.review_custom_hunt_plan() or {})
        if lim.get("error"):
            return False, "REFUSED: custom hunt plan %s: %s." % (lim.get("name") or "", lim["error"])
        want_ov = not self.adaptive_allow_overlap
        want_vb = (self.adaptive_min_v, self.adaptive_max_v) != (338, 406)
        want_ps = self.adaptive_poison_streak != 4
        if not (want_ov or want_vb or want_ps):
            return True, ""
        problems: list[str] = []
        if want_ov:
            if lim.get("allow_overlap") is None:
                problems.append("overlap setting cannot be verified")
            elif lim["allow_overlap"]:
                problems.append("custom plan allows overlap but [X] sets --no-overlap")
        if want_vb:
            if lim.get("min_v") is None or lim.get("max_v") is None:
                problems.append("voltage range cannot be verified")
            else:
                if lim["min_v"] < self.adaptive_min_v:
                    problems.append("custom min %d mV is deeper than [X] limit %d mV" % (lim["min_v"], self.adaptive_min_v))
                if lim["max_v"] > self.adaptive_max_v:
                    problems.append("custom max %d mV exceeds [X] limit %d mV" % (lim["max_v"], self.adaptive_max_v))
        if want_ps:
            if lim.get("poison_streak") is None:
                problems.append("poison streak cannot be verified")
            elif lim["poison_streak"] > self.adaptive_poison_streak:
                problems.append("custom poison_streak=%d exceeds [X] limit %d" % (lim["poison_streak"], self.adaptive_poison_streak))
        if problems:
            return False, "REFUSED: custom hunt plan vs Advanced [X] restrictions (%s); reset [X] or switch plan." % "; ".join(problems)
        return True, ""

    def advanced_options_summary(self) -> str:
        """Compact summary of any non-default CLI flag overrides, or '' when all defaults."""
        parts: list[str] = []
        if not self.include_devidb:
            parts.append("--no-devidb")
        if self.devid_target is not None:
            parts.append("--devid-target=%#06x" % self.devid_target)
        if not self.adaptive_allow_overlap:
            parts.append("--no-overlap")
        if (self.adaptive_min_v, self.adaptive_max_v) != (338, 406):
            parts.append("--min-v=%d..%d" % (self.adaptive_min_v, self.adaptive_max_v))
        if self.adaptive_poison_streak != 4:
            parts.append("--poison-streak=%d" % self.adaptive_poison_streak)
        if not getattr(self, "adaptive_fast_shot", True):
            parts.append("--no-fast-shot")
        if not getattr(self, "adaptive_on_poison_continue", True):
            parts.append("--on-poison=stop")
        return " ".join(parts)

    def recompute_preview(self) -> dict | None:
        if not self.info:
            self.preview = None
            return None
        red_sel = self.selected_red_groups()
        self.preview = cp.preview_plan_for_groups(
            self.info, self.groups,
            media_keep_off=self._active_media_keep_off(),
            media_sweep_path=self._active_media_sweep_path(),
            allow_red_groups=red_sel or None,
            devid_target=self.devid_target,
            include_devidb=self.include_devidb,
        )
        return self.preview

    # -- Stage 3 actions

    def lock_plan_and_brief(self, sync_bench: bool = False) -> bool:
        if self._refresh_bench_conflict():
            self.log(self._bench_conflict_refusal())
            return False
        ok_pp, why_pp = self._check_partial_pending_not_owed()
        if not ok_pp:
            self.log(why_pp)
            return False
        if self._verify_owed():
            self.log(self._verify_owed_replace_refusal())
            return False
        ok_mf, why_mf = self._check_media_functional_not_owed()
        if not ok_mf:
            self.log(why_mf)
            return False
        if not self.info:
            self.log("Load a cold snapshot before locking a plan.")
            return False
        if sync_bench and self.hunt_alive():
            self.log("REFUSED: hunt is active; cannot sync plan to bench mid-hunt.")
            return False
        if sync_bench and self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        prev = self.recompute_preview()
        if not prev or prev["state"] != "ok" or not prev["plan_bytes"]:
            self.log("Cannot lock plan: %s" % (prev["detail"] if prev else "no preview"))
            return False
        cand_plan_sha = hashlib.sha256(prev["plan_bytes"]).hexdigest().lower()
        cand_snap_sha = (self.info.get("snap_sha") or self.snap_sha or "").strip().lower()
        cand_die_sha = _snapshot_die_id_sha256(self.snap_path, self.info)
        replans_before = self._get_replan_required(die_id_sha256=cand_die_sha)
        ok_abp, why_abp = self._check_plan_not_abandoned(
            plan_sha=cand_plan_sha, snap_sha=cand_snap_sha, snap_path=self.snap_path,
            require_cleared_replan=False,
        )
        if not ok_abp:
            self.log(why_abp)
            return False
        if replans_before:
            # Must come from a fresh Stage 1 [R] cold capture on a new boot (loading from disk via [L] cannot bypass)
            if not self.snap_fresh_capture:
                ok_fc, fc_bid, fc_ts = self._match_fresh_cold_capture(self.snap_path, cand_snap_sha)
                if ok_fc:
                    self.snap_fresh_capture = True
                    self.snap_captured_boot_id = fc_bid
                    self.snap_captured_ts = fc_ts
            ab_bids = {str(rp.get("burn_boot_id") or "").strip() for rp in replans_before if str(rp.get("burn_boot_id") or "").strip()}
            if not self.snap_fresh_capture or (ab_bids and self.snap_captured_boot_id and self.snap_captured_boot_id in ab_bids):
                self.log(self._format_replan_block_msg(replans_before, want_die=cand_die_sha))
                return False
        sync_live_macs: list[str] = []
        if sync_bench:
            ok_gate, why_gate, gate = self._enforce_bench_gate(
                action="sync-plan",
                allow_cached=False,
                require_reach=True,
                check_owed=True,
                check_armed=True,
                check_verify=True,
                check_suspect=True,
                check_replan=False,
                check_extended=True,
                plan_sha=cand_plan_sha,
                snap_sha=cand_snap_sha,
                snap_path=self.snap_path,
            )
            if not ok_gate:
                self.log(why_gate)
                return False
            sync_live_macs = gate.get("live_macs") or []
        old_plan_sha = self.plan_sha
        self._invalidate_preburn()
        self.clear_verify_receipt()
        out_dir = self.card_cfg.get("plan_local") or os.path.dirname(self.snap_path)
        out_path = self.plan_path or os.path.join(out_dir, "%s-plan.json" % self.card_label)
        if os.path.abspath(out_path) == os.path.abspath(self.snap_path):
            out_path = os.path.join(out_dir, "%s-plan.json" % self.card_label)

        # Write to candidate file first; only atomically replace out_path after cmd_check passes
        cand_path = out_path + ".candidate"
        cp._write_private_bytes(cand_path, prev["plan_bytes"], mode=0o600)
        allow_ext = sorted(g for g in cp.EXTENDED_GROUPS if self.groups.get(g))
        allow_red = self.selected_red_groups()
        active_mko = self._active_media_keep_off() or {}
        active_ms = self._active_media_sweep_path()
        check_lines = []
        rc = vb.cmd_check(
            argparse.Namespace(
                plan=cand_path,
                snapshot=self.snap_path,
                allow_group=allow_ext + allow_red,
                media_keep_off_nvdec=active_mko.get("nvdec"),
                media_keep_off_nvjpg_ofa=active_mko.get("nvjpg_ofa"),
                media_sweep=active_ms,
            ),
            log=check_lines.append,
        )
        if rc != 0:
            try:
                os.unlink(cand_path)
            except OSError:
                pass
            self.log("Cross-check FAILED: %s" % (check_lines[-1] if check_lines else "rc=%d" % rc))
            return False
        bak_path = _backup_existing_plan_safe(out_path, prev["plan_bytes"])
        os.replace(cand_path, out_path)
        os.chmod(out_path, 0o600)

        self.plan_path = out_path
        self.plan_sha = fc.sha256_file(out_path)
        self.snap_sha = self.info["snap_sha"]
        self.plan_relock_required = False
        rdir = self.card_cfg.get("plan_remote") or os.path.join(self.eff["bench_dir"], "plans", self.card_label)
        try:
            reg = cp.register_card_plan(
                self.cimp, self.profile, self.eff, self.card_label, self.info,
                self.snap_path, self.plan_path, self.plan_sha,
                plan_remote=rdir, sync_bench=sync_bench,
                media_sweep_path=active_ms or "",
            )
        except (SystemExit, subprocess.TimeoutExpired, OSError) as e:
            # Wide cap: the register refusals carry the remedy in their first line, and the Stage 2
            # log is where the operator needs to see it (the old 100-char cut hid it).
            self.log("Register/sync failed: %s" % str(e).splitlines()[0][:300])
            return False
        self.plan_synced = bool(reg.get("synced_bench"))
        self.reload_profile()

        brief = cp.build_brief_dict(
            "ok", self.info, self.snap_path, self.plan_path, prev["plan"], prev["check"],
            self.plan_sha, self.groups, crosscheck_ok=True, registered=reg, card=self.card_label,
            eff=self.eff, media_sweep_path=active_ms,
        )
        brief["repo_head"] = cb._git_head(REPO)
        self.prehunt_brief = brief
        self.prehunt_paths = cp.write_verification_brief(
            brief, os.path.dirname(self.plan_path), stage="prehunt", card=self.card_label, eff=self.eff,
        )
        self.done_stages.update({2, 3})
        if replans_before:
            try:
                use_lm = sync_live_macs or (self._last_live_macs or None)
                with _bench_locked(self.cimp, self.profile, cfg=self.eff, live_macs=use_lm):
                    cleared_rp = bool(_call_with_supported_kwargs(
                        cp.clear_replan_required_for_new_plan,
                        self.cimp, self.profile,
                        new_plan_sha256=self.plan_sha, new_snapshot_sha256=self.snap_sha,
                        card_label=self.card_label, cfg=self.eff,
                        new_snapshot_canonical_sha256=_canonical_snapshot_sha256(self.snap_path),
                        new_snapshot_path=self.snap_path,
                        die_id_sha256=_snapshot_die_id_sha256(self.snap_path, self.info),
                        fresh_capture=bool(self.snap_fresh_capture),
                        captured_boot_id=self.snap_captured_boot_id,
                        captured_ts=self.snap_captured_ts,
                        live_macs=use_lm,
                    ))
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
                self.log(self._bench_conflict_refusal())
                return False
            except (SystemExit, OSError, ValueError) as e:
                self.log("REFUSED: could not clear replan_required: %s" % e)
                return False
            if not cleared_rp and self._replan_required_active():
                self.log(
                    "REFUSED: replan_required not cleared (requires a fresh Stage 1 [R] cold capture on a new boot)."
                )
                return False
        if (
            (old_plan_sha and self.plan_sha != old_plan_sha)
            or bool(bak_path)
            or "STILL ARMED" in self.burn_note
            or "STILL ARMED" in self.persisted_burn_note
            or "CONSERVATIVE ARMED HOLD" in self.burn_note
            or "CONSERVATIVE ARMED HOLD" in self.persisted_burn_note
        ):
            self._clear_last_burn_record()
        self.retired_snapshot_reason = ""
        self.plan_already_completed = False
        bak_note = (" (prev backed up to %s)" % os.path.basename(bak_path)) if bak_path else ""
        self.log("Plan locked (%d rows, sha %s...) & pre-hunt brief written%s%s." % (
            len(prev["plan"]["records"]), self.plan_sha[:12],
            " + synced to bench" if self.plan_synced else "",
            bak_note))
        return True

    # -- Stage 4 actions

    def start_hunt(self, discard_hold: bool = False, check_locks: bool = True, check_remote_plan: bool = True) -> bool:
        mode = HUNT_MODES[self.hunt_mode_idx]
        if mode["key"] == "watch":
            self.log("Watch-only mode active on %s." % self.cimp.abs_log_dir(self.eff))
            return True
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            self.log(why_pf)
            return False
        if self.hunt_alive():
            self.log("REFUSED: hunt already running (pid %d)." % self.hunt_proc.pid)
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        if self._armed_or_cold_cycle_required():
            self.log(self._no_cold_advice(
                "REFUSED: controller was armed/burned; run Stage 7 [C] cold power cycle before starting a new hunt."))
            return False
        ok_v, why_v = self._check_verify_not_owed()
        if not ok_v:
            self.log(why_v)
            return False
        ok_pp, why_pp = self._check_partial_pending_not_owed()
        if not ok_pp:
            self.log(why_pp)
            return False
        ok_s, why_s = self._check_not_suspect()
        if not ok_s:
            self.log(why_s)
            return False
        ok_mf, why_mf = self._check_media_functional_not_owed()
        if not ok_mf:
            self.log(why_mf)
            return False
        ok_abp, why_abp = self._check_plan_not_abandoned()
        if not ok_abp:
            self.log(why_abp)
            return False
        if self.plan_already_completed:
            self.log(
                "REFUSED: plan already verified COMPLETE on silicon; "
                "capture a fresh cold snapshot in Stage 1 [R] before starting a new hunt."
            )
            return False
        if self.has_active_hold() and not discard_hold:
            self.log("REFUSED: a hold is active; confirm DISCARD HOLD before launching a new hunt.")
            return False
        if self.hunt_plan_custom:
            ok_hp, err_hp = self.validate_hunt_plan()
            if not ok_hp:
                self.log("REFUSED: %s" % err_hp)
                return False
        ok_gate, why_gate, _gate = self._enforce_bench_gate(
            action="hunt",
            allow_cached=False,
            require_reach=True,
            check_owed=True,
            check_armed=True,
            check_verify=True,
            check_suspect=True,
            check_replan=True,
            check_extended=True,
            plan_sha=self.plan_sha,
            snap_sha=self.snap_sha,
            snap_path=self.snap_path,
        )
        if not ok_gate:
            self.log(why_gate)
            return False
        if check_locks:
            ok_lk, why_lk = probe_bench_locks_free(self.cimp, self.profile, self.eff, self.cards, self.session_sshpass)
            if not ok_lk:
                self.log("REFUSED: %s" % why_lk)
                return False
        if check_remote_plan and self.card_cfg.get("plan_files"):
            cfg_ssha = str(self.card_cfg.get("snapshot_sha256") or "").strip().lower()
            cur_ssha = str(self.snap_sha or "").strip().lower()
            pstate = (self.preview or {}).get("state", "empty")
            superseded_noop = bool(
                cfg_ssha and cur_ssha and cfg_ssha != cur_ssha
                and pstate in ("empty", "noop") and not self.plan_synced
            )
            if not superseded_noop:
                ok_rp, why_rp = check_remote_plan_shas(
                    self.cimp, self.profile, self.eff, self.cards, self.card_cfg,
                    self.plan_path, self.snap_path, self.plan_sha, self.snap_sha, self.session_sshpass,
                )
                if not ok_rp:
                    self.log("REFUSED: %s" % why_rp)
                    return False

        # Verify custom hunt plan TRACE matches probe-off toggle
        if self.hunt_plan_custom:
            has_trace, desc = self.effective_hunt_plan_info()
            if has_trace and not self.trace_probe_on:
                self.log(
                    "REFUSED: custom plan enables TRACE=1 (%s); TRACE/PROBE-ON is for calibration sessions - "
                    "toggle [T] on if probe lead is attached." % desc
                )
                return False

        stamp = time.strftime("%Y%m%dT%H%M%S")
        base_log = self.cimp.abs_log_dir(self.eff)
        review = None
        if self.hunt_plan_custom:
            review = self.review_custom_hunt_plan() or {}
            ok_cc, why_cc = self.check_custom_hunt_plan_conflicts(review=review)
            if not ok_cc:
                self.log(why_cc)
                return False
            stem = os.path.splitext(os.path.basename(self.hunt_plan_custom))[0]
            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("_")[:24] or "plan"
            run_name = "aio-custom-%s-%s" % (safe_stem, stamp)
            mode_tag = "custom (%s)" % os.path.basename(self.hunt_plan_custom)
        else:
            run_name = "aio-%s-%s" % (mode["key"], stamp)
            mode_tag = mode["key"]
        run_dir = os.path.join(base_log, run_name)
        os.makedirs(run_dir, mode=0o700, exist_ok=True)
        plan_file = ""
        if review is not None:
            # Launch the exact bytes that were reviewed, never a re-read of the operator's file.
            plan_file = os.path.join(run_dir, "reviewed-plan.json")
            cp._write_private_bytes(plan_file, review["bytes"], mode=0o600)
            if fc.sha256_file(plan_file) != review["sha256"]:
                self.log("REFUSED: reviewed custom plan copy does not match the reviewed SHA-256.")
                return False
            self.log("Custom plan reviewed: %s" % review.get("summary", ""))
        cimp_bin = os.path.join(REPO, "cimp")
        if not plan_file:
            plan_file = os.path.join(run_dir, "hunt-plan-%s.json" % mode["key"])
            if mode["key"] == "adaptive":
                die_sha = self._warm_start_die_id_sha256()
                ws_path = self.warm_start_path()
                gen_args = [
                    sys.executable, os.path.join(TOOLS, "hunter", "goldilocks_hunt.py"),
                    "adaptive", "--mode", self.adaptive_submode,
                    "--min-v", str(self.adaptive_min_v), "--floor", str(self.adaptive_min_v),
                    "--max-v", str(self.adaptive_max_v),
                    "--poison-streak", str(self.adaptive_poison_streak),
                    "--budget", str(mode.get("shot_cap") or 350),
                ]
                if not self.adaptive_allow_overlap:
                    gen_args += ["--no-overlap"]
                if getattr(self, "adaptive_fast_shot", True):
                    gen_args += ["--fast-shot"]
                if die_sha and ws_path:
                    gen_args += ["--die-id-sha256", die_sha, "--save-win", ws_path]
                    if self.warm_start_summary():
                        gen_args += ["--warm-start", ws_path]
                mode_tag = "adaptive/%s" % self.adaptive_submode
            else:
                gen_args = [sys.executable, os.path.join(TOOLS, "hunter", "goldilocks_hunt.py")] + list(mode["args"])
            if self.trace_probe_on:
                gen_args.append("--trace")
            gen_args += ["--out", plan_file]
            p = subprocess.run(gen_args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            if p.returncode != 0:
                self.log("Hunt plan build failed: %s" % (p.stderr or p.stdout).strip()[:90])
                return False

        env = dict(os.environ)
        env["NO_ON_HOLD"] = "1"  # Hard invariant: hunting never burns
        tmin_c = float(self.eff.get("tmin_c", 39.5))
        tstart_c = float(self.eff.get("tstart_c", 40.6))
        env["TMIN"] = str(int(round(tmin_c * 10)))
        if tstart_c:
            env["TSTART"] = str(int(round(tstart_c * 10)))
        else:
            env.pop("TSTART", None)
        if self.trace_probe_on:
            env["TRACE"] = "1"
        else:
            env.pop("TRACE", None)
        if self.eff.get("ssh_auth") == "password":
            pw = self.session_sshpass or self.cimp.ssh_password(self.profile) or ""
            if pw:
                env["CIMP_SSH_PASSWORD"] = pw
                env["SSHPASS"] = pw
        else:
            env.pop("SSHPASS", None)

        cmd = [
            cimp_bin, "--profile", self.profile, "hunt", "run", plan_file,
            "--card", self.card_label, "--execute", "--log-dir", run_dir,
        ]
        if discard_hold:
            cmd.append("--discard-hold")
        want_on_poison_cont = False
        if getattr(self, "adaptive_on_poison_continue", True):
            if not self.hunt_plan_custom and mode["key"] == "adaptive":
                want_on_poison_cont = True
            else:
                try:
                    with open(plan_file, encoding="utf-8") as _pfh:
                        _pobj = json.load(_pfh)
                    if isinstance(_pobj, dict) and _pobj.get("phase") == "adaptive" and _pobj.get("on_poison") == "continue":
                        want_on_poison_cont = True
                except (OSError, ValueError):
                    pass
        if want_on_poison_cont:
            cmd += ["--on-poison", "continue"]
        # Use .out (never .log) so queue globs cannot confuse launcher output with runner logs (B3)
        log_out = os.path.join(run_dir, "cimp-ui-launcher.out")
        fh = open(log_out, "a", encoding="utf-8")
        self.hunt_stop_file = os.path.join(run_dir, "STOP")  # before the launch: after a Ctrl-C here [P] still stops this run
        try:
            self.hunt_proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                env=env, start_new_session=True,
            )
        except OSError as e:
            fh.close()
            self.log("Failed to launch hunt: %s" % e)
            return False
        fh.close()
        try:
            pid_meta = {
                "pid": self.hunt_proc.pid,
                "starttime": _read_proc_starttime(self.hunt_proc.pid),
                "boot_id": _read_local_boot_id(),
            }
            cp._write_private_bytes(
                os.path.join(run_dir, "cimp-ui-launcher.pid"),
                (json.dumps(pid_meta, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o600,
            )
        except OSError:
            pass

        # Reset all hold/pre-burn/arm-check latches cleanly for the new hunt session
        self.hunt_log_dir = run_dir
        self.detached_hunt_run_dir = ""
        self.detached_hunt_pid = None
        self._detached_hunt_starttime = None
        self._detached_hunt_boot_id = ""
        self._adopted_hunt_run_dir = ""
        self._adopted_hunt_t = 0.0
        self.last_hunt_rc = None
        self.last_hunt_summary = ""
        self._hunt_exit_reported = False
        self.goldilocks_seen = False
        self._auto_advanced_hold = False
        self.live_temp_hold_optin = False
        self.arm_check_ok = None
        self.cold_cycled = False
        self.cycle_boot_id = ""
        self.session_start_t = time.time() - 1.0
        self._invalidate_preburn()
        self._init_watch()
        self.log("Started %s hunt (pid %d, NO_ON_HOLD=1, %s) -> %s" % (
            mode_tag, self.hunt_proc.pid,
            "TRACE/PROBE-ON" if self.trace_probe_on else "PROBE-OFF",
            os.path.basename(run_dir)))
        return True

    def pause_hunt_graceful(self) -> None:
        """Write STOP file so a managed or detached hunter finishes the current boot and parks cleanly."""
        stop_target = self.hunt_stop_file
        if not stop_target and self.detached_hunt_run_dir:
            stop_target = os.path.join(self.detached_hunt_run_dir, "STOP")
        if not stop_target and self.watch is not None and self.watch_snap.get("run"):
            cand_dir = os.path.join(self.watch.o.get("log_dir", ""), str(self.watch_snap["run"]))
            if os.path.isdir(cand_dir):
                stop_target = os.path.join(cand_dir, "STOP")
            elif os.path.isdir(self.watch.o.get("log_dir", "")) and os.path.isfile(
                os.path.join(self.watch.o.get("log_dir", ""), "run.log")
            ):
                stop_target = os.path.join(self.watch.o.get("log_dir", ""), "STOP")
        if stop_target:
            try:
                with open(stop_target, "w") as f:
                    f.write("stop requested from cimp ui at %s\n" % time.strftime("%Y-%m-%dT%H:%M:%S"))
                self.log("STOP written (%s): hunter will stop cleanly after this boot." % _display_path(stop_target))
            except OSError as e:
                self.log("Could not write STOP file: %s" % e)
        else:
            self.log("No active managed or detached hunt to pause.")

    # -- Stage 5 actions

    def run_preburn_verification(self) -> bool:
        self._disable_live_temp()
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            self.log(why_pf)
            return False
        if self.hunt_alive():
            self.log("REFUSED: hunt is still running (pid %d); wait for hunt to finish." % self.hunt_proc.pid)
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        if self.window_consumed:
            self.log(self._window_consumed_refusal("cold-cycle (Stage 7 [C]) and hunt a fresh hold."))
            return False
        if self.require_cold_cycle:
            self.log(self._no_cold_advice(
                "REFUSED: prior burn/fault requires a cold power cycle (Stage 7 [C]) before re-verifying."))
            return False
        ok_v, why_v = self._check_verify_not_owed()
        if not ok_v:
            self.log(why_v)
            return False
        ok_pp, why_pp = self._check_partial_pending_not_owed()
        if not ok_pp:
            self.log(why_pp)
            return False
        ok_s, why_s = self._check_not_suspect()
        if not ok_s:
            self.log(why_s)
            return False
        ok_mf, why_mf = self._check_media_functional_not_owed()
        if not ok_mf:
            self.log(why_mf)
            return False
        ok_abp, why_abp = self._check_plan_not_abandoned()
        if not ok_abp:
            self.log(why_abp)
            return False
        ok_gate, why_gate, gate = self._enforce_bench_gate(
            action="preburn",
            allow_cached=False,
            require_reach=True,
            check_owed=True,
            check_armed=True,
            check_verify=True,
            check_suspect=True,
            check_replan=True,
            check_extended=True,
            plan_sha=self.plan_sha,
            snap_sha=self.snap_sha,
            snap_path=self.snap_path,
        )
        if not ok_gate:
            self.log(why_gate)
            return False
        blocked, why_b = self.persisted_boot_blocked(cfg=gate.get("eff_live"), live_macs=gate.get("live_macs"))
        if blocked:
            self.log(why_b)
            return False
        self._invalidate_preburn()
        self.reload_profile()
        self.repo_head = cb._git_head(REPO)

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.tree_clean = cb._check_clean_burn_tree(REPO, log=print)
            self.ctrl_status_t = time.time()
            self.ctrl_status = cb.probe_controller_status(self.cimp, self.profile, card_label=self.card_label)
            self.tool_shas = self.ctrl_status.get("tool_sha256") or {}

            local_ok = False
            plan_obj, check_res = None, None
            ok_lk, preview_mismatch_msg = self._check_plan_lock_current()
            if ok_lk and self.snap_path and os.path.isfile(self.snap_path):
                allow_ext = self.allowed_optin_groups(require_preburn_brief=False)
                mko_ext = self.selected_media_keep_off(require_preburn_brief=False)
                ms_ext = self.selected_media_sweep_path(require_preburn_brief=False)
                chk = cb._local_check_and_hashes(
                    self.plan_path, self.snap_path, self.plan_sha, self.snap_sha,
                    allowed_groups=allow_ext, media_keep_off=mko_ext or None,
                    media_sweep_path=ms_ext or None,
                )
                if chk is not None:
                    plan_obj_c, check_res_c, plan_sha_c, snap_sha_c = chk
                    if plan_sha_c.lower() != self.plan_sha.lower():
                        preview_mismatch_msg = "Cross-check returned plan SHA %s != locked %s; re-lock in Stage 3." % (
                            plan_sha_c[:12], self.plan_sha[:12])
                    else:
                        plan_obj, check_res, self.plan_sha, self.snap_sha = plan_obj_c, check_res_c, plan_sha_c, snap_sha_c
                        local_ok = True
            self.preburn_local_ok = local_ok
            self.preburn_fail_detail = "" if local_ok else preview_mismatch_msg
            if not local_ok and self.plan_path and os.path.isfile(self.plan_path):
                p_grps = set(self._plan_file_groups())
                allow_set = set(self.allowed_optin_groups(require_preburn_brief=False))
                miss_red = sorted(g for g in p_grps if g in cp.RED_GROUPS and g not in allow_set)
                miss_ext = sorted(g for g in p_grps if g in cp.EXTENDED_GROUPS and g not in allow_set)
                if miss_red:
                    self.preburn_fail_detail = (
                        "plan has Red group(s) (%s) unchecked in Stage 2: press [2] -> [R] -> check boxes -> [5] -> [R]"
                        % ",".join(miss_red)
                    )
                elif miss_ext:
                    self.preburn_fail_detail = (
                        "plan has Yellow group(s) (%s) unchecked in Stage 2: press [2] -> check boxes -> [5] -> [R]"
                        % ",".join(miss_ext)
                    )

        for ln in buf.getvalue().splitlines()[-12:]:
            if ln.strip():
                self.activity.append("%s  %s" % (time.strftime("%H:%M:%S"), ln.strip()[:120]))
        del self.activity[:-80]

        if self.info and plan_obj and check_res and self.preburn_local_ok:
            brief_literals = cp.collect_brief_literals(self.eff)
            brief = cp.build_brief_dict(
                "ok" if (self.ctrl_status.get("window_open") and self.tree_clean and self.preburn_local_ok) else "hold-check",
                self.info, self.snap_path, self.plan_path, plan_obj, check_res,
                self.plan_sha, self.groups, crosscheck_ok=self.preburn_local_ok, card=self.card_label,
                eff=self.eff, media_sweep_path=self.selected_media_sweep_path(require_preburn_brief=False) or None,
            )
            brief["repo_head"] = self.repo_head
            brief["clean_tree"] = bool(self.tree_clean)
            brief["tool_sha256"] = dict(self.tool_shas)
            brief["controller_status"] = cp.scrub_brief_text(
                self.ctrl_status.get("output") or self.ctrl_status.get("error") or "",
                literals=brief_literals,
            )
            brief["window_open"] = bool(self.ctrl_status.get("window_open"))
            brief["arm_check_passed"] = self.arm_check_ok
            self.preburn_brief = brief
            self.preburn_paths = cp.write_verification_brief(
                brief, os.path.dirname(self.plan_path), stage="preburn", card=self.card_label, eff=self.eff,
            )

        all_ok = bool(self.ctrl_status.get("window_open") and self.tree_clean and self.preburn_local_ok and self.tool_shas)
        if all_ok:
            self.log("Pre-burn gates PASS: window=OPEN  clean_tree=OK  plan_sha=OK  HEAD=%s" % self.repo_head[:10])
        else:
            fail_reason = ""
            if not self.ctrl_status.get("window_open"):
                fail_reason = str(self.ctrl_status.get("error") or "window CLOSED/ERR").splitlines()[0][:70]
            elif not self.tree_clean:
                fail_reason = "git tree DIRTY or non-git"
            elif not self.preburn_local_ok:
                fail_reason = self.preburn_fail_detail or "plan/snapshot SHA cross-check FAILED"
            elif not self.tool_shas:
                fail_reason = "bench tool SHA-256 verification missing"
            self.log("Pre-burn gates FAIL: %s (HEAD=%s)" % (fail_reason, self.repo_head[:10]))
        return all_ok

    def confirm_ai_signoff(self) -> tuple[bool, str]:
        """Bind operator sign-off to the exact SHA-256 of the verified pre-burn brief file on disk."""
        if not self.preburn_brief or not self.preburn_local_ok:
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            msg = "REFUSED: run [R] VerifyAll first to generate a valid pre-burn brief."
            self.log(msg)
            return False, msg
        if self.ai_confirmed:
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            msg = "Verification sign-off CLEARED."
            self.log(msg)
            return True, msg
        if not self.preburn_paths or len(self.preburn_paths) < 2 or not os.path.isfile(self.preburn_paths[1]):
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            msg = "REFUSED: Pre-Burn Brief file missing on disk (re-run [R] in Stage 5)."
            self.log(msg)
            return False, msg
        want_sha = _brief_hash(self.preburn_brief, card=self.card_label, eff=self.eff)
        try:
            disk_sha = fc.sha256_file(self.preburn_paths[1])
        except OSError:
            disk_sha = ""
        if not want_sha or disk_sha != want_sha:
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            msg = "REFUSED: Pre-Burn Brief file on disk does not match verified brief (re-run [R] in Stage 5)."
            self.log(msg)
            return False, msg
        self.ai_confirmed_sha = disk_sha
        self.ai_confirmed = True
        msg = "Verification sign-off CONFIRMED for brief %s..." % self.ai_confirmed_sha[:12]
        self.log(msg)
        return True, msg

    def preburn_ready_for_stage6(self) -> tuple[bool, str]:
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            return False, why_pf
        if self.hunt_alive():
            return False, "Hunt is still running (pid %d); wait for hunt to finish." % self.hunt_proc.pid
        if self._controller_lock_busy():
            return False, "Controller bench lock busy (another cimp hunt or burn is active)."
        if self.require_cold_cycle and self.burn_rc is not None:
            return False, self._no_cold_advice(
                "Previous burn/fault requires a cold power cycle (Stage 7 [C]) before burning again.")
        if self.window_consumed:
            if self.window_consumed_by == "burn":
                return False, self._no_cold_advice(
                    "Previous burn/fault requires a cold power cycle (Stage 7 [C]) before burning again.")
            return False, self._no_cold_advice(
                "arm-check armed this window: cold-boot (Stage 7 [C]) and hunt a new hold before burning.")
        if self.require_cold_cycle:
            return False, self._no_cold_advice(
                "Previous burn/fault requires a cold power cycle (Stage 7 [C]) before burning again.")
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        armed_bid = str(bs.get("armed_boot_id") or "").strip()
        if armed_bid:
            return False, self._no_cold_advice("Persisted burnstate marks boot %s armed (%s); cold-cycle (Stage 7 [C]) first." % (
                armed_bid[:12], bs.get("reason") or "session",
            ))
        ok_v, why_v = self._check_verify_not_owed()
        if not ok_v:
            return False, why_v
        ok_pp, why_pp = self._check_partial_pending_not_owed()
        if not ok_pp:
            return False, why_pp
        ok_s, why_s = self._check_not_suspect()
        if not ok_s:
            return False, why_s
        ok_mf, why_mf = self._check_media_functional_not_owed()
        if not ok_mf:
            return False, why_mf
        ok_abp, why_abp = self._check_plan_not_abandoned()
        if not ok_abp:
            return False, why_abp
        if not self.plan_path or not self.snap_path or not os.path.isfile(self.plan_path):
            return False, "Plan and snapshot must be locked first (Stage 3)."
        if not self.preburn_local_ok:
            return False, "Run [R] VerifyAll in Stage 5 to cross-check plan and snapshot."
        if self.tree_clean is not True:
            return False, "Git tree must be clean for burner/wrapper files (commit or revert first)."
        if not self.tool_shas:
            return False, "Bench burner tool SHA-256 sums not verified (press [R] in Stage 5)."
        if not (self.ctrl_status and self.ctrl_status.get("window_open")):
            return False, "Live controller status must confirm Goldilocks write window OPEN (press [R])."
        if not self.preburn_brief:
            return False, "Pre-burn verification brief missing (press [R] in Stage 5)."
        sel_groups = [g for g in cp.ALL_SELECTABLE_GROUPS if self.groups.get(g)]
        brief_groups = list(self.preburn_brief.get("groups") or [])
        if set(sel_groups) != set(brief_groups) or len(sel_groups) != len(brief_groups):
            return False, "Selected fuse groups differ from verified plan (re-lock in Stage 3 and re-verify in Stage 5)."
        sel_mko = self._active_media_keep_off() or {}
        brief_mko = self.preburn_brief.get("media_keep_off") or {}
        if sel_mko != brief_mko:
            return False, "Selected media_keep_off differs from verified plan (re-lock in Stage 3 and re-verify in Stage 5)."
        brief_ms = self.preburn_brief.get("media_sweep")
        if isinstance(brief_ms, dict) and brief_ms:
            if not self.selected_media_sweep_path(require_preburn_brief=True):
                return False, "Selected media sweep file missing or differs from verified plan (re-lock in Stage 3 and re-verify in Stage 5)."
        cur_plan_sha = fc.sha256_file(self.plan_path)
        if self.preburn_brief.get("plan_sha256") != self.plan_sha or cur_plan_sha != self.plan_sha:
            return False, "Plan file changed since verification (re-run [R] in Stage 5)."
        ok_lk, why_lk = self._check_plan_lock_current()
        if not ok_lk:
            return False, why_lk + " (re-verify in Stage 5 after re-lock)."
        if not self.preburn_paths or len(self.preburn_paths) < 2 or not os.path.isfile(self.preburn_paths[1]):
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            return False, "Pre-Burn Brief file missing on disk (re-run [R] and press [C] to confirm in Stage 5)."
        try:
            disk_sha = fc.sha256_file(self.preburn_paths[1])
        except OSError:
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            return False, "Pre-Burn Brief file unreadable on disk (re-run [R] and press [C] to confirm in Stage 5)."
        want_sha = _brief_hash(self.preburn_brief, card=self.card_label, eff=self.eff)
        if not self.ai_confirmed:
            return False, "Pre-Burn Brief sign-off pending (review brief and press [C] to confirm in Stage 5)."
        if not want_sha or self.ai_confirmed_sha != want_sha or disk_sha != self.ai_confirmed_sha:
            self.ai_confirmed = False
            self.ai_confirmed_sha = ""
            return False, "Pre-Burn Brief file changed since sign-off (re-run [R] and press [C] to confirm in Stage 5)."
        return True, "Ready for interactive TTY burn."

    # -- Stage 7 actions

    def _resolve_verify_media_sweep(self, explicit_path: str = "", plan_path: str = "") -> str:
        """Resolve media sweep path for read-only Stage 7 [V] (works across TUI restarts)."""
        plan_ms = self._plan_file_media_sweep(plan_path=plan_path)
        want_sha = str(plan_ms.get("sha256") or "").lower()
        cands = [explicit_path, self.media_sweep_path, self.card_cfg.get("media_sweep") or ""]
        for raw in cands:
            p = (raw or "").strip()
            if not p:
                continue
            p_abs = os.path.abspath(os.path.expanduser(p))
            if not os.path.isfile(p_abs):
                continue
            if want_sha:
                try:
                    if fc.sha256_file(p_abs).lower() != want_sha:
                        if raw == explicit_path:
                            return p_abs
                        continue
                except OSError:
                    continue
            return p_abs
        if want_sha:
            dirs = []
            for d in (os.path.dirname(os.path.abspath(plan_path or self.plan_path or "")) if (plan_path or self.plan_path) else "",
                      os.path.dirname(os.path.abspath(self.snap_path)) if self.snap_path else ""):
                if d and d not in dirs and os.path.isdir(d):
                    dirs.append(d)
            for d in dirs:
                for cand in sorted(glob.glob(os.path.join(d, "*-media-sweep.json"))):
                    try:
                        if fc.sha256_file(cand).lower() == want_sha:
                            return os.path.abspath(cand)
                    except OSError:
                        continue
        if explicit_path and explicit_path.strip():
            return os.path.abspath(os.path.expanduser(explicit_path.strip()))
        return ""

    def run_cold_verify_capture(self, media_sweep_path: str = "", media_keep_off: dict | None = None) -> bool:
        self._disable_live_temp()
        ok_pf, why_pf = self._check_local_bench_preflight(check_extended=True)
        if not ok_pf:
            self.log(why_pf)
            return False
        if self.hunt_alive():
            self.log(self._no_cold_advice("REFUSED: hunt is active; stop hunt and cold-cycle first."))
            return False
        if self._controller_lock_busy():
            self.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return False
        if self.has_active_hold():
            self.log(self._hold_refusal("cold-cycle first before capturing verification snapshot."))
            return False
        self.reload_cold_cycle_from_burnstate()
        if not self.cold_cycled or not self.cycle_boot_id:
            self.log(self._no_cold_advice("REFUSED: cold-cycle first ([C]) before capturing post-burn verification snapshot."))
            return False
        ok_gate, why_gate, gate = self._enforce_bench_gate(
            action="verify",
            allow_cached=False,
            require_reach=True,
            check_owed=True,
            check_armed=True,
            check_verify=False,
            check_suspect=False,
            check_replan=False,
            check_extended=True,
            check_media_owed=False,
        )
        if not ok_gate:
            self.log(why_gate)
            return False
        eff_live = gate.get("eff_live") or self.eff
        live_macs = gate.get("live_macs") or []
        bs_vr = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=eff_live, live_macs=live_macs)
        if _is_conflict_sentinel(bs_vr):
            self._record_bench_conflict(bs_vr, live=True)
            self.log(self._bench_conflict_refusal())
            return False
        vr_before = self._get_verify_required()
        if _is_conflict_sentinel(vr_before):
            self._record_bench_conflict(vr_before, live=True)
            self.log(self._bench_conflict_refusal())
            return False
        vr_all = cp._extract_vr_list(bs_vr) if (isinstance(bs_vr, dict) and hasattr(cp, "_extract_vr_list")) else []
        if not vr_all and isinstance(vr_before, dict) and not _is_raw_corrupt_vr(vr_before):
            vr_all = [dict(vr_before)]
        if vr_all and not _is_raw_corrupt_vr(vr_before):
            want_card = (self.card_label or "").strip()
            cur_psha = (self.plan_sha or "").strip().lower()
            cur_ssha = (self.snap_sha or "").strip().lower()
            cur_die = _snapshot_die_id_sha256(self.snap_path, self.info)

            def _cand_die(c: dict) -> str:
                d = str(c.get("die_id_sha256") or "").strip().lower()
                if d:
                    return d
                sp_c = str(c.get("snapshot_path") or "").strip()
                if sp_c and os.path.isfile(sp_c):
                    return _snapshot_die_id_sha256(sp_c)
                return ""

            def _card_compatible(c: dict) -> bool:
                c_card = str(c.get("card") or "").strip()
                if want_card and c_card and c_card != want_card:
                    return False
                c_die = _cand_die(c)
                if cur_die and c_die and c_die != cur_die:
                    return False
                return True

            matched_ent = None
            for cand in vr_all:
                if not isinstance(cand, dict) or not _card_compatible(cand):
                    continue
                c_psha = str(cand.get("plan_sha256") or "").strip().lower()
                c_ssha = str(cand.get("snapshot_sha256") or "").strip().lower()
                if cur_psha and c_psha and c_psha != cur_psha:
                    continue
                if cur_ssha and c_ssha and c_ssha != cur_ssha:
                    continue
                matched_ent = dict(cand)
                break
            if matched_ent is None:
                for cand in vr_all:
                    if isinstance(cand, dict) and _card_compatible(cand):
                        matched_ent = dict(cand)
                        break
            if matched_ent is None:
                other_cards = sorted({str(c.get("card") or "<unlabelled>").strip() for c in vr_all if isinstance(c, dict)})
                other_lbl = other_cards[0] if other_cards else "other"
                self.log(
                    "REFUSED: cold verify is owed for another card (%s), not active card %r; "
                    "switch to --card %s to verify or resolve that owed entry (or Stage 7 [A] / ./cimp burn resolve --card %s)."
                    % (", ".join(other_cards) or other_lbl, want_card or "default", other_lbl, other_lbl)
                )
                return False
            vr_before = matched_ent
        vr_burn_bid = ""
        use_plan_path = self.plan_path
        use_snap_path = self.snap_path
        active_vr = isinstance(vr_before, dict) and not _is_raw_corrupt_vr(vr_before) and not _is_conflict_sentinel(vr_before)
        if active_vr:
            vr_burn_bid = str(vr_before.get("burn_boot_id") or "").strip()
            vr_pp = str(vr_before.get("plan_path") or "").strip()
            vr_sp = str(vr_before.get("snapshot_path") or "").strip()
            if vr_pp:
                use_plan_path = vr_pp
            if vr_sp:
                use_snap_path = vr_sp
        if not active_vr and (not use_plan_path or not use_snap_path):
            self.log("Plan and snapshot paths required for verify.")
            return False
        cur_bid = read_bench_boot_id(self.cimp, self.profile, self.eff, self.cards, self.session_sshpass)
        self._note_boot_id(cur_bid)
        if not cur_bid or cur_bid != self.cycle_boot_id:
            self.cold_cycled = False
            self.cycle_boot_id = ""
            self.log(self._no_cold_advice("REFUSED: bench boot_id no longer matches the verified cold cycle; run Stage 7 [C] again."))
            return False
        if self.burn_boot_id and cur_bid == self.burn_boot_id:
            self.cold_cycled = False
            self.cycle_boot_id = ""
            self.log(self._no_cold_advice("REFUSED: bench boot_id unchanged since burn; run Stage 7 [C] cold power cycle first."))
            return False
        if vr_burn_bid and cur_bid == vr_burn_bid:
            self.cold_cycled = False
            self.cycle_boot_id = ""
            self.log(self._no_cold_advice("REFUSED: bench boot_id unchanged since burn; run Stage 7 [C] cold power cycle first."))
            return False

        # When verify_required is owed, validate stored burned plan & snapshot exist and match recorded SHAs.
        # If missing or SHA-drifted, STILL perform a cold capture and record the failed verify attempt so [A] is not a dead end.
        was_verify_owed = bool(vr_before is not None or self.verify_persist_failed)
        if vr_burn_bid:
            self.last_verified_burn_boot_id = vr_burn_bid
        self.last_clean_refusal_rc = None
        self.verify_clear_refused = False
        self.verify_clear_refused_reason = ""
        self.verify_no_burn = False
        bad_pair_reason = ""
        bad_pair_path = ""
        bad_pair_short = ""
        if active_vr:
            want_psha = str(vr_before.get("plan_sha256") or "").strip().lower()
            want_ssha = str(vr_before.get("snapshot_sha256") or "").strip().lower()
            if not use_plan_path or not os.path.isfile(use_plan_path):
                bad_pair_reason = "Burned plan file missing"
                bad_pair_path = use_plan_path or "(plan_path not recorded)"
                bad_pair_short = "Burned plan file missing: %s" % _display_path(bad_pair_path)
            elif not use_snap_path or not os.path.isfile(use_snap_path):
                bad_pair_reason = "Burned snapshot file missing"
                bad_pair_path = use_snap_path or "(snapshot_path not recorded)"
                bad_pair_short = "Burned snapshot file missing: %s" % _display_path(bad_pair_path)
            else:
                try:
                    verify_plan_sha = fc.sha256_file(use_plan_path)
                except OSError:
                    verify_plan_sha = ""
                try:
                    verify_snap_sha = fc.sha256_file(use_snap_path)
                except OSError:
                    verify_snap_sha = ""
                if want_psha and verify_plan_sha.lower() != want_psha:
                    bad_pair_reason = "Burned plan file SHA-256 mismatch"
                    bad_pair_path = use_plan_path
                    bad_pair_short = "Burned plan SHA-256 mismatch: %s" % _display_path(bad_pair_path)
                elif want_ssha and verify_snap_sha.lower() != want_ssha:
                    bad_pair_reason = "Burned snapshot file SHA-256 mismatch"
                    bad_pair_path = use_snap_path
                    bad_pair_short = "Burned snapshot SHA-256 mismatch: %s" % _display_path(bad_pair_path)
        else:
            try:
                verify_plan_sha = fc.sha256_file(use_plan_path) if os.path.isfile(use_plan_path) else self.plan_sha
            except OSError:
                verify_plan_sha = self.plan_sha
            try:
                verify_snap_sha = fc.sha256_file(use_snap_path) if os.path.isfile(use_snap_path) else self.snap_sha
            except OSError:
                verify_snap_sha = self.snap_sha

        if bad_pair_path:
            self.after_info = None
            self.after_snap_path = ""
            try:
                _invalidate_verified_post_burn_snapshot(self)
            except Exception:
                pass
            cap_dir = _profile_plans_dir(self.cimp, self.profile)
            try:
                os.makedirs(cap_dir, mode=0o700, exist_ok=True)
            except OSError:
                cap_dir = os.path.dirname(use_plan_path) if (use_plan_path and os.path.isdir(os.path.dirname(use_plan_path) or "")) else "."
            cap_after_path = os.path.join(
                cap_dir, "%s-postburn-%s.json" % (self.card_label, time.strftime("%Y%m%dT%H%M%S"))
            )
            cap_buf = io.StringIO()
            after_dsov = -1
            cap_err = ""
            saved_after = ""
            try:
                with redirect_stdout(cap_buf):
                    saved_after = cp.capture_cold_snapshot(
                        self.cimp, self.profile, eff_live, self.cards,
                        card_label=self.card_label, label="postburn", out_path=cap_after_path, outdir=cap_dir,
                        ext=bool(self.allowed_extended_groups(require_preburn_brief=False)),
                    )
            except SystemExit as e:
                cap_err = str(e)
                low_e = cap_err.lower()
                if "dsov=0" in low_e or "dsov!=1" in low_e or "not a cold boot" in low_e:
                    after_dsov = 0
            except (subprocess.TimeoutExpired, OSError) as e:
                cap_err = str(e)

            if saved_after and os.path.isfile(saved_after):
                try:
                    with open(saved_after, encoding="utf-8") as _af:
                        raw_obj = json.load(_af)
                    after_dsov = int(str(raw_obj.get("regs", {}).get("DSOV", "0x0")), 0)
                except (OSError, ValueError):
                    after_dsov = 0
                if after_dsov != 1:
                    ref_path = re.sub(r"\.json$", "-refused.json", saved_after)
                    if ref_path == saved_after:
                        ref_path = saved_after + "-refused.json"
                    try:
                        os.replace(saved_after, ref_path)
                        os.chmod(ref_path, 0o600)
                    except OSError:
                        pass
                    self.after_snap_path = ""
                    self.after_info = None
                    try:
                        _invalidate_verified_post_burn_snapshot(self)
                    except Exception:
                        pass
                else:
                    self.after_snap_path = saved_after
                    try:
                        self.after_info = cp.inspect_snapshot(saved_after)
                    except (OSError, ValueError):
                        self.after_info = None
                    try:
                        _invalidate_verified_post_burn_snapshot(
                            self, rejected_path=saved_after, reason="bad_pair_verify_refused"
                        )
                    except Exception:
                        pass

            after_bid = read_bench_boot_id(self.cimp, self.profile, eff_live, self.cards, self.session_sshpass) or cur_bid
            rec_card = self._abandon_card_label(vr_before)
            try:
                with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                    _call_with_supported_kwargs(
                        cp.record_verify_attempt,
                        self.cimp, self.profile,
                        verify_rc=vb.RC_REFUSED,
                        after_boot_id=after_bid,
                        dsov=after_dsov,
                        card_label=rec_card,
                        detail="burned pair unavailable: %s" % bad_pair_path,
                        cfg=eff_live,
                        plan_sha256=str((vr_before or {}).get("plan_sha256") or ""),
                        snapshot_sha256=str((vr_before or {}).get("snapshot_sha256") or ""),
                        burn_boot_id=vr_burn_bid,
                        live_macs=live_macs,
                    )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
            except (SystemExit, OSError, ValueError):
                pass
            self._get_verify_required()
            self.verify_clear_refused = True
            self.verify_clear_refused_reason = bad_pair_short or ("%s: %s" % (bad_pair_reason, _display_path(bad_pair_path)))
            self.verify_rc = vb.RC_REFUSED
            self.last_verify_rc = vb.RC_REFUSED
            self.done_stages.discard(7)

            plan_remote_dir = (
                str(self.card_cfg.get("plan_remote") or "").strip()
                or str(self.eff.get("plan_remote") or "").strip()
                or (str(self.eff.get("bench_dir") or "/opt/vfi").rstrip("/") + "/plans/" + (rec_card or self.card_label))
            ).rstrip("/")
            bad_bn = os.path.basename(bad_pair_path) if (bad_pair_path and not bad_pair_path.startswith("(")) else ""
            recovery_loc = ("%s/%s" % (plan_remote_dir, bad_bn)) if bad_bn else plan_remote_dir
            self.verify_clear_recovery_loc = plan_remote_dir + "/"
            ok_ab, _why_ab = self.can_abandon_verify_required()
            if ok_ab and after_dsov == 1:
                msg_bad = (
                    "VERIFY CLEAR REFUSED: %s (%s); cold capture saved (DSOV=1). "
                    "Check %s for a recovery copy, or press Stage 7 [A] ABANDON %s / ./cimp burn resolve --card %s"
                    % (bad_pair_reason, os.path.basename(bad_pair_path), recovery_loc, rec_card, rec_card)
                )
            elif ok_ab:
                cap_note = _summarize_capture_error(cap_err, 60) if cap_err else ("DSOV=%s" % after_dsov)
                msg_bad = (
                    "VERIFY CLEAR REFUSED: %s (%s); cold capture did not confirm DSOV=1 (%s). "
                    "Check %s for a recovery copy, or press Stage 7 [A] ABANDON %s / ./cimp burn resolve --card %s"
                    % (bad_pair_reason, os.path.basename(bad_pair_path), cap_note, recovery_loc, rec_card, rec_card)
                )
            else:
                cap_note = _summarize_capture_error(cap_err, 60) if cap_err else ("DSOV=%s" % after_dsov)
                msg_bad = (
                    "VERIFY CLEAR REFUSED: %s (%s); cold capture did not confirm DSOV=1 (%s). "
                    "Check %s for a recovery copy and run Stage 7 [C] -> [V]."
                    % (bad_pair_reason, os.path.basename(bad_pair_path), cap_note, recovery_loc)
                )
            self.verify_output = [
                _sanitize_single_line(ln)
                for ln in (cap_buf.getvalue().splitlines() + ([cap_err] if cap_err else []) + [msg_bad])
                if _sanitize_single_line(ln)
            ]
            self.log(msg_bad)
            return False

        # Resolve extended groups and media args from the burned plan too so [V] works after TUI restart
        plan_optin = sorted(
            g for g in self._plan_file_groups(plan_path=use_plan_path)
            if g in cp.EXTENDED_GROUPS or g in cp.RED_GROUPS
        )
        allow_ver = sorted(set(self.allowed_optin_groups(require_preburn_brief=False)) | set(plan_optin))
        plan_media = [g for g in cp.MEDIA_GROUPS if g in allow_ver]
        mko_ver = dict(self.selected_media_keep_off(require_preburn_brief=False))
        if isinstance(media_keep_off, dict):
            for mg in plan_media:
                if mg in media_keep_off and media_keep_off[mg] is not None:
                    mko_ver[mg] = media_keep_off[mg]
        plan_mko = self._plan_file_media_keep_off(plan_path=use_plan_path)
        for mg in plan_media:
            if mg not in mko_ver and mg in plan_mko:
                mko_ver[mg] = plan_mko[mg]
        ms_ver = ""
        if plan_media:
            ms_ver = self._resolve_verify_media_sweep(explicit_path=media_sweep_path, plan_path=use_plan_path)
            if not ms_ver:
                self.verify_rc = vb.RC_REFUSED
                self.last_verify_rc = vb.RC_REFUSED
                msg = (
                    "REFUSED: plan includes media group(s) (%s); provide ga100-media-sweep-v1 JSON path "
                    "matching plan.media_sweep to verify" % ", ".join(plan_media)
                )
                self.verify_output = [msg]
                self.log(msg)
                return False

        # If the burned plan flipped DEVIDA -> 0x20B5 and SPI still holds the stock 0x20C2 CMP VBIOS,
        # FWSEC pauses in normal recovery mode (BAR1 < 128 GiB / FB held in reset) until the A100 VBIOS is flashed.
        if self.plan_targets_a100_devid(use_plan_path):
            rec = ca.probe_bench_a100_recovery(self.cimp, self.profile, eff_live, self.cards)
            if rec.get("ok") and rec.get("in_recovery_mode"):
                self.a100_recovery_state = rec
                self.verify_rc = None
                self.verify_output = [
                    "A100 RECOVERY MODE READY (10de:20b5 detected on %s; BAR1=%.1f GiB, subsys=%s)"
                    % (rec.get("bdf") or "bench", float(rec.get("bar1_gib") or 0.0), rec.get("pci_subsys") or "-"),
                    "This is EXPECTED after burning a100_devid -> 0x20B5: SPI still holds the 0x20C2 CMP VBIOS,",
                    "so FWSEC holds HBM/FB in reset until the signed A100 0x20B5 VBIOS is flashed.",
                    "Next steps: 1) Press [F] Flash A100 VBIOS + Patch InfoROM  2) Press [C] Cold Cycle  3) Press [V] Verify.",
                ]
                self.log("A100 RECOVERY MODE READY (10de:20b5): press [F] to flash A100 VBIOS + InfoROM, then [C] and [V].")
                return False
            if rec.get("ok") and rec.get("a100_vbios_active"):
                self.a100_recovery_state = rec
            elif rec.get("ok") and rec.get("is_20b5") and not rec.get("bar1_known"):
                self.a100_recovery_state = None
                self.log("Note: 10de:20b5 detected on %s but BAR1 size could not be read from lspci -vv; continuing to cold verify." % (rec.get("bdf") or "bench"))

        # Clear any prior after-snapshot receipt before starting a fresh verification capture (T14)
        self.after_info = None
        self.after_snap_path = ""
        self.verify_rc = None
        self.verify_output = []
        out_dir = _profile_plans_dir(self.cimp, self.profile)
        try:
            os.makedirs(out_dir, mode=0o700, exist_ok=True)
        except OSError:
            out_dir = os.path.dirname(use_plan_path) or "."
        after_path = os.path.join(out_dir, "%s-postburn-%s.json" % (self.card_label, time.strftime("%Y%m%dT%H%M%S")))
        buf = io.StringIO()
        argv = [
            "verify", "--card", self.card_label, "--plan", use_plan_path, "--snapshot", use_snap_path,
            "--capture", "--after", after_path,
        ]
        for g in allow_ver:
            argv.extend(["--allow-group", g])
        if mko_ver.get("nvdec") is not None:
            argv.extend(["--media-keep-off-nvdec", str(mko_ver["nvdec"])])
        if mko_ver.get("nvjpg_ofa") is not None:
            argv.extend(["--media-keep-off-nvjpg-ofa", str(mko_ver["nvjpg_ofa"])])
        if ms_ver:
            argv.extend(["--media-sweep", ms_ver])
        args = cb.build_parser().parse_args(argv)
        args.profile = self.profile
        try:
            with redirect_stdout(buf), redirect_stderr(buf):
                rc = cb.cmd_verify(self.cimp, args)
        except SystemExit as e:
            err_txt = str(e)
            low_err = err_txt.lower()
            is_dsov_zero = ("dsov=0" in low_err or "dsov!=1" in low_err or "not a cold boot" in low_err)
            is_refusal = ("refused" in low_err or is_dsov_zero)
            self.verify_rc = vb.RC_REFUSED if is_refusal else vb.RC_FAULT
            self.last_verify_rc = self.verify_rc
            try:
                _invalidate_verified_post_burn_snapshot(
                    self,
                    rejected_path=(after_path if os.path.isfile(after_path) else ""),
                    reason="verify_systemexit",
                )
            except Exception:
                pass
            summary = _summarize_capture_error(err_txt, 96)
            if was_verify_owed:
                try:
                    with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                        _call_with_supported_kwargs(
                            cp.record_verify_attempt,
                            self.cimp, self.profile,
                            verify_rc=self.verify_rc,
                            after_boot_id=cur_bid,
                            dsov=(0 if is_dsov_zero else -1),
                            card_label=self._abandon_card_label(vr_before),
                            detail=summary,
                            cfg=eff_live,
                            plan_sha256=verify_plan_sha,
                            snapshot_sha256=verify_snap_sha,
                            burn_boot_id=vr_burn_bid,
                            live_macs=live_macs,
                        )
                except _conflict_exc_types(self.cimp) as e:
                    self._record_bench_conflict(e)
                except (SystemExit, OSError, ValueError):
                    pass
                self._get_verify_required()
            self.verify_output = [
                _sanitize_single_line(ln) for ln in (buf.getvalue().splitlines() + err_txt.splitlines())
                if _sanitize_single_line(ln)
            ]
            if is_refusal:
                if summary.upper().startswith("REFUSED:"):
                    summary = summary[8:].strip()
                self.log("Cold verify refused: %s" % (summary or "refused"))
            else:
                self.log("Cold verify failed: %s" % (summary or "system exit"))
            return False
        except (subprocess.TimeoutExpired, OSError) as e:
            err_txt = str(e)
            self.verify_rc = vb.RC_FAULT
            self.last_verify_rc = self.verify_rc
            summary = _summarize_capture_error(err_txt, 96)
            if was_verify_owed:
                try:
                    with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                        _call_with_supported_kwargs(
                            cp.record_verify_attempt,
                            self.cimp, self.profile,
                            verify_rc=self.verify_rc,
                            after_boot_id=cur_bid,
                            dsov=-1,
                            card_label=self._abandon_card_label(vr_before),
                            detail=summary,
                            cfg=eff_live,
                            plan_sha256=verify_plan_sha,
                            snapshot_sha256=verify_snap_sha,
                            burn_boot_id=vr_burn_bid,
                            live_macs=live_macs,
                        )
                except _conflict_exc_types(self.cimp) as e:
                    self._record_bench_conflict(e)
                except (SystemExit, OSError, ValueError):
                    pass
                self._get_verify_required()
            self.verify_output = [
                _sanitize_single_line(ln) for ln in (buf.getvalue().splitlines() + err_txt.splitlines())
                if _sanitize_single_line(ln)
            ]
            self.log("Cold verify failed: %s" % (summary or type(e).__name__))
            return False
        except Exception as e:
            self.verify_output = [
                _sanitize_single_line(ln) for ln in (buf.getvalue().splitlines() + str(e).splitlines())
                if _sanitize_single_line(ln)
            ]
            for _wln in self.verify_output:
                if _wln.startswith("WARNING:"):
                    self.log(_wln)
            raise
        self.verify_rc = rc
        self.last_verify_rc = rc
        self.verify_output = buf.getvalue().splitlines()
        for _wln in self.verify_output:
            _sw = _sanitize_single_line(_wln)
            if _sw.startswith("WARNING:"):
                self.log(_sw)
        dsov_ok = False
        if os.path.isfile(after_path):
            def _mark_refused_capture(orig_path: str) -> str:
                ref_path = re.sub(r"\.json$", "-refused.json", orig_path)
                if ref_path == orig_path:
                    ref_path = orig_path + "-refused.json"
                try:
                    os.replace(orig_path, ref_path)
                    os.chmod(ref_path, 0o600)
                    return ref_path
                except OSError:
                    return orig_path

            try:
                with open(after_path) as _af:
                    raw_obj = json.load(_af)
                dsov = int(str(raw_obj.get("regs", {}).get("DSOV", "0x0")), 0)
            except (OSError, ValueError) as e:
                self.after_snap_path = _mark_refused_capture(after_path)
                self.after_info = None
                self.verify_rc = vb.RC_REFUSED
                self.last_verify_rc = vb.RC_REFUSED
                if was_verify_owed:
                    try:
                        with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                            _call_with_supported_kwargs(
                                cp.record_verify_attempt,
                                self.cimp, self.profile,
                                verify_rc=vb.RC_REFUSED,
                                after_boot_id=cur_bid,
                                dsov=0,
                                card_label=self._abandon_card_label(vr_before),
                                detail="unreadable after-snapshot DSOV",
                                cfg=eff_live,
                                plan_sha256=verify_plan_sha,
                                snapshot_sha256=verify_snap_sha,
                                burn_boot_id=vr_burn_bid,
                                live_macs=live_macs,
                            )
                    except _conflict_exc_types(self.cimp) as e:
                        self._record_bench_conflict(e)
                    except (SystemExit, OSError, ValueError):
                        pass
                    self._get_verify_required()
                try:
                    _invalidate_verified_post_burn_snapshot(
                        self, rejected_path=after_path, reason="verify_dsov_unreadable"
                    )
                except Exception:
                    pass
                self.verify_output.append("REFUSED: could not read DSOV from after-snapshot: %s" % e)
                self.log("REFUSED: could not read DSOV from after-snapshot.")
                return False
            if dsov != 1:
                self.after_snap_path = _mark_refused_capture(after_path)
                self.after_info = None
                self.verify_rc = vb.RC_REFUSED
                self.last_verify_rc = vb.RC_REFUSED
                try:
                    _invalidate_verified_post_burn_snapshot(
                        self, rejected_path=self.after_snap_path or after_path, reason="verify_dsov_not_1"
                    )
                except Exception:
                    pass
                dsov_s = "0" if dsov == 0 else ("%#x" % dsov)
                if was_verify_owed:
                    try:
                        with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                            _call_with_supported_kwargs(
                                cp.record_verify_attempt,
                                self.cimp, self.profile,
                                verify_rc=vb.RC_REFUSED,
                                after_boot_id=cur_bid,
                                dsov=dsov,
                                card_label=self._abandon_card_label(vr_before),
                                detail="after-snapshot DSOV=%s" % dsov_s,
                                cfg=eff_live,
                                plan_sha256=verify_plan_sha,
                                snapshot_sha256=verify_snap_sha,
                                burn_boot_id=vr_burn_bid,
                                live_macs=live_macs,
                            )
                    except _conflict_exc_types(self.cimp) as e:
                        self._record_bench_conflict(e)
                    except (SystemExit, OSError, ValueError):
                        pass
                    self._get_verify_required()
                self.verify_output.append(
                    "REFUSED: after-snapshot DSOV=%s (expected 0x1; not a cold boot)" % dsov_s
                )
                self.log("REFUSED: after-snapshot has DSOV=%s (expected 0x1; not a cold boot)." % dsov_s)
                return False
            dsov_ok = True
            self.after_snap_path = after_path
            try:
                self.after_info = cp.inspect_snapshot(after_path)
            except (OSError, ValueError):
                self.after_info = None
            _rc_media_unv_chk = getattr(vb, "RC_MEDIA_UNVERIFIED", 7)
            if rc not in (vb.RC_OK, _rc_media_unv_chk):
                try:
                    _invalidate_verified_post_burn_snapshot(
                        self, rejected_path=after_path, reason="verify_rc_%s" % rc
                    )
                except Exception as _inv_exc:
                    self.log("WARNING: failed to invalidate diagnostic record: %s" % _inv_exc)

        rc_media_unv = getattr(vb, "RC_MEDIA_UNVERIFIED", 7)
        rc_media_part_unv = getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8)
        # Record cold DSOV=1 verify failures (rc 1/3/5) on burnstate so Stage 7 [A] can unlock
        if (
            was_verify_owed
            and dsov_ok
            and rc in (vb.RC_REFUSED, vb.RC_FAULT, vb.RC_WRONG_CARD)
            and cur_bid
            and (not self.burn_boot_id or cur_bid != self.burn_boot_id)
            and (not vr_burn_bid or cur_bid != vr_burn_bid)
        ):
            try:
                with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                    _call_with_supported_kwargs(
                        cp.record_verify_attempt,
                        self.cimp, self.profile,
                        verify_rc=rc,
                        after_boot_id=cur_bid,
                        dsov=1,
                        card_label=self._abandon_card_label(vr_before),
                        detail=_first_verify_reason(self.verify_output)[:80],
                        cfg=eff_live,
                        plan_sha256=verify_plan_sha,
                        snapshot_sha256=verify_snap_sha,
                        burn_boot_id=vr_burn_bid,
                        live_macs=live_macs,
                    )
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
            except (SystemExit, OSError, ValueError):
                pass
            self._get_verify_required()

        # Snapshot the exact matched vr entry's own rc BEFORE clear_verify_required removes it
        # (so remaining entries for other cards never bleed into this card's PARTIAL verdict label).
        matched_vr_rc = vr_before.get("rc") if active_vr else None
        matched_vr_corrupt = bool(vr_before.get("corrupt")) if active_vr else False

        # Clear verify_required ONLY when DSOV==1, cur_bid != burn_boot_id, rc in (0, 6, 7, 8), and plan/snap SHAs match
        cleared_vr = False
        if (
            dsov_ok
            and rc in (vb.RC_OK, vb.RC_PARTIAL, rc_media_unv, rc_media_part_unv)
            and cur_bid
            and (not self.burn_boot_id or cur_bid != self.burn_boot_id)
            and (not vr_burn_bid or cur_bid != vr_burn_bid)
        ):
            try:
                with _bench_locked(self.cimp, self.profile, cfg=eff_live, live_macs=live_macs):
                    after_die_sha = (
                        cp.snapshot_die_id_sha256(after_path)
                        or _snapshot_die_id_sha256(self.snap_path, self.info)
                    )
                    cleared_vr = bool(_clear_verify_required_safe(
                        self.cimp, self.profile, self.card_label, rc,
                        plan_sha256=verify_plan_sha, snapshot_sha256=verify_snap_sha, after_boot_id=cur_bid,
                        cfg=eff_live, live_macs=live_macs,
                        die_id_sha256=after_die_sha, snapshot_path=self.snap_path, after_snapshot_path=after_path,
                    ))
            except _conflict_exc_types(self.cimp) as e:
                self._record_bench_conflict(e)
                cleared_vr = False
            except (SystemExit, OSError, ValueError):
                cleared_vr = False
            self._get_verify_required()
            self._get_suspect()
            if cleared_vr:
                self.verify_persist_failed = False

        if dsov_ok and rc in (vb.RC_OK, rc_media_unv):
            if (not was_verify_owed) or cleared_vr:
                self.after_boot_id = cur_bid
                try:
                    _bs_now = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=eff_live)
                    if isinstance(_bs_now, dict):
                        _lv_now = (_bs_now.get("last_verified_by_card") or {}).get(self.card_label)
                        _lva_now = str((_lv_now or {}).get("at") or _bs_now.get("last_verified_at") or "").strip()
                        if _lva_now:
                            self.last_verified_at = _lva_now
                except Exception:
                    pass
                try:
                    _persist_verified_post_burn_snapshot(self, after_path)
                except Exception as _pers_exc:
                    self.log("WARNING: failed to save verified post-burn diagnostic record: %s" % _pers_exc)
            else:
                try:
                    _invalidate_verified_post_burn_snapshot(
                        self, rejected_path=after_path, reason="verify_not_cleared"
                    )
                except Exception as _inv_exc:
                    self.log("WARNING: failed to invalidate un-cleared diagnostic record: %s" % _inv_exc)

        if was_verify_owed and rc in (vb.RC_OK, vb.RC_PARTIAL, rc_media_unv, rc_media_part_unv) and not cleared_vr:
            self.verify_clear_refused = True
            self.verify_clear_refused_reason = "plan/snapshot SHA did not match owed burnstate"
            self.done_stages.discard(7)
            ok_ab, _why_ab = self.can_abandon_verify_required()
            if ok_ab:
                ab_card = self._abandon_card_label()
                refuse_msg = (
                    "VERIFY CLEAR REFUSED: plan/snapshot SHA did not match owed burnstate; "
                    "verify_required still active (use matching files or Stage 7 [A] ABANDON %s)" % ab_card
                )
            else:
                refuse_msg = (
                    "VERIFY CLEAR REFUSED: plan/snapshot SHA did not match owed burnstate; "
                    "verify_required still active (run Stage 7 [V] with the matching burned plan/snapshot)"
                )
            self.verify_output.append(refuse_msg)
            self.log(refuse_msg)
            return False

        if rc == vb.RC_OK:
            self.done_stages.add(7)
            self.last_burn_rc_for_verify = None
            self.last_burn_is_legacy_unknown = False
            self.burn_rc = None
            self.burn_note = ""
            self.pending_burn_lock_hint = ""
            self._clear_last_burn_record()
            if self._is_suspect():
                msg = (
                    "COLD VERIFY COMPLETE (all targets matched), BUT CARD MARKED SUSPECT after burn fault "
                    "-> review journal & press Stage 7 [S] AckSuspect."
                )
            else:
                msg = "COLD VERIFY COMPLETE: all targets matched + fuseplan no-op OK!"
            plan_grps_ok = cm.plan_test_groups(use_plan_path, include_ecc=True)
            if "ecc" in plan_grps_ok:
                self.media_test_groups = plan_grps_ok
                self.media_test_offer_pending = True
            self.log(msg)
            return True
        if rc == rc_media_unv:
            if self._is_suspect():
                msg = (
                    "REGISTERS AT TARGET; ENGINES NOT VERIFIED (rc=7), CARD MARKED SUSPECT after burn fault "
                    "-> run functional NVDEC / NVJPG / OFA media test, press [S] AckSuspect & [K] AckMedia ([U] disabled)."
                )
            else:
                msg = (
                    "REGISTERS AT TARGET; ENGINES NOT VERIFIED (rc=7) -> run functional NVDEC / NVJPG / OFA "
                    "media decode test, then press [K] AckMedia (MEDIA OK %s; [U] disabled)." % self.card_label
                )
            self.media_test_groups = cm.infer_test_groups(
                plan_path=use_plan_path, after_snap_path=after_path,
                mf_record=self._get_media_functional_owed(), include_ecc=True,
            )
            self.media_test_offer_pending = True
            self._save_last_burn(note=msg, verify_rc=rc)
            self.log(msg)
            return False
        if rc == rc_media_part_unv:
            pc = _parse_partial_counts(self.verify_output)
            if active_vr and matched_vr_rc is not None:
                if isinstance(matched_vr_rc, int) and not isinstance(matched_vr_rc, bool):
                    self.last_burn_rc_for_verify = matched_vr_rc
                    self.last_burn_is_legacy_unknown = False
                    eff_burn_rc = matched_vr_rc
                elif matched_vr_rc == "unknown" and not matched_vr_corrupt:
                    self.last_burn_rc_for_verify = None
                    self.last_burn_is_legacy_unknown = True
                    eff_burn_rc = None
                else:
                    self.last_burn_rc_for_verify = None
                    self.last_burn_is_legacy_unknown = False
                    eff_burn_rc = None
            else:
                eff_burn_rc = self._effective_last_burn_rc()
            if _is_clean_partial_burn_rc(eff_burn_rc) and not self._is_suspect():
                if pc:
                    msg = (
                        "[PARTIAL; MEDIA ENGINES NOT VERIFIED] (%d of %d rows on card, no fault) -> "
                        "run functional media test & press [K] AckMedia; [U] disabled (load verified snap in Stage 1 [L] for a separate extended plan + sweep)."
                    ) % pc
                else:
                    msg = (
                        "[PARTIAL; MEDIA ENGINES NOT VERIFIED] (rc=8, no fault) -> "
                        "run functional media test & press [K] AckMedia; [U] disabled (load verified snap in Stage 1 [L] for a separate extended plan + sweep)."
                    )
            else:
                rc_lbl = str(eff_burn_rc) if eff_burn_rc is not None else "unknown"
                if pc:
                    msg = (
                        "[PARTIAL AFTER FAULT (rc=%s); MEDIA ENGINES NOT VERIFIED] %d of %d rows on card; "
                        "card suspect; [U] disabled; no retries without owner review ([S] AckSuspect & [K] AckMedia)."
                    ) % (rc_lbl, pc[0], pc[1])
                else:
                    msg = (
                        "[PARTIAL AFTER FAULT (rc=%s); MEDIA ENGINES NOT VERIFIED] "
                        "card suspect; [U] disabled; no retries without owner review ([S] AckSuspect & [K] AckMedia)."
                    ) % rc_lbl
            self.media_test_groups = cm.infer_test_groups(
                plan_path=use_plan_path, after_snap_path=after_path,
                mf_record=self._get_media_functional_owed(), include_ecc=True,
            )
            self.media_test_offer_pending = True
            self._save_last_burn(note=msg, verify_rc=rc)
            self.log(msg)
            return False
        if rc == vb.RC_PARTIAL:
            pc = _parse_partial_counts(self.verify_output)
            if active_vr and matched_vr_rc is not None:
                if isinstance(matched_vr_rc, int) and not isinstance(matched_vr_rc, bool):
                    self.last_burn_rc_for_verify = matched_vr_rc
                    self.last_burn_is_legacy_unknown = False
                    eff_burn_rc = matched_vr_rc
                    fault_tag = "rc=%d" % matched_vr_rc
                elif matched_vr_rc == "unknown" and not matched_vr_corrupt:
                    self.last_burn_rc_for_verify = None
                    self.last_burn_is_legacy_unknown = True
                    eff_burn_rc = None
                    fault_tag = "legacy burn, exit code not recorded"
                else:
                    self.last_burn_rc_for_verify = None
                    self.last_burn_is_legacy_unknown = False
                    eff_burn_rc = None
                    fault_tag = "rc=%s" % (matched_vr_rc if matched_vr_rc else "unknown")
            else:
                eff_burn_rc = self._effective_last_burn_rc()
                fault_tag = self._format_fault_burn_tag()
                # Nothing owed, no burn result, no journaled doubt, and the chip shows 0 rows: there was no burn, so no fault.
                self.verify_no_burn = bool(
                    not was_verify_owed and eff_burn_rc is None and not self.last_burn_is_legacy_unknown
                    and pc and pc[0] == 0 and not self.burn_note
                    and not (self.persisted_burn_note and self.persisted_burn_card == self.card_label)
                )
            if self._partial_without_fault() and not self._is_suspect():
                if self.verify_no_burn:
                    msg = "NOTHING PROGRAMMED (verified on cold boot): 0 of %d rows on the card. Press [4] then [G] to hunt a hold." % pc[1]
                    note = ""
                elif pc:
                    msg = "PARTIAL VERIFIED (%d of %d rows on card, no fault) -> press [U] to reload snap & plan rest." % pc
                    note = "PARTIAL verified (%d of %d rows on silicon, no fault) -> Stage 7 [U] to reload snap & plan rest." % pc
                else:
                    msg = "PARTIAL VERIFIED (rc=6, no fault) -> press [U] to reload post-burn snap & plan rest."
                    note = "PARTIAL verified (rc=6, no fault) -> Stage 7 [U] to reload post-burn snap & plan rest."
            else:
                if pc:
                    msg = "[PARTIAL AFTER FAULT (%s)] %d of %d rows on card; card suspect; no retries without owner review." % (
                        fault_tag, pc[0], pc[1])
                    note = "PARTIAL AFTER FAULT (%s): %d of %d rows on silicon; card SUSPECT -> Stage 7 [U]/[S]." % (
                        fault_tag, pc[0], pc[1])
                else:
                    msg = "[PARTIAL AFTER FAULT (%s)] card suspect; no retries without owner review." % fault_tag
                    note = "PARTIAL AFTER FAULT (%s): card SUSPECT -> Stage 7 [U]/[S]." % fault_tag
            had_lb = bool(self.burn_note or (self.persisted_burn_note and self.persisted_burn_card == self.card_label))
            self.burn_note = note
            if had_lb:
                self._save_last_burn(note=note, rc=eff_burn_rc)
            self.log(msg)
            return False
        reason = _first_verify_reason(self.verify_output)
        if was_verify_owed and dsov_ok and rc in (vb.RC_REFUSED, vb.RC_FAULT, vb.RC_WRONG_CARD):
            if self.can_abandon_verify_required()[0]:
                ab_card = self._abandon_card_label()
                self.log(
                    "Cold verify rc=%d (%s) -> verify_required still active; press [A] ABANDON %s or ./cimp burn resolve --card %s"
                    % (rc, (reason[:60] if reason else "failed"), ab_card, ab_card)
                )
            else:
                self.log("Cold verify rc=%d (%s) -> verify_required still active; run Stage 7 [C] then [V]." % (
                    rc, (reason[:60] if reason else "failed")))
        elif rc == vb.RC_REFUSED:
            self.log(reason[:110] if reason else "Cold verify REFUSED (rc=1); inspect output.")
        else:
            self.log("Cold verify rc=%d: %s" % (rc, reason[:85] if reason else "inspect output"))
        return False

    def can_abandon_verify_required(self) -> tuple[bool, str]:
        """Return (True, empty) when Stage 7 [A] owner-only abandon of verify_required is permitted."""
        if self._refresh_bench_conflict():
            return False, self._bench_conflict_refusal()
        if self.hunt_alive():
            return False, "REFUSED: hunt is running; cannot abandon verify_required."
        if self._controller_lock_busy():
            return False, "REFUSED: controller bench lock busy (another cimp hunt or burn is active)."
        vr = self._get_verify_required()
        if vr is None:
            return False, "REFUSED: no persisted cold verify_required marker is active."
        if _is_raw_corrupt_vr(vr):
            return False, _CORRUPT_BURNSTATE_MSG
        if _is_conflict_sentinel(vr):
            return False, "REFUSED: bench identity conflict: %s" % vr.get("conflict")
        bs = _load_burnstate_safe(self.cimp, self.profile, self.card_label, cfg=self.eff)
        if str(bs.get("armed_boot_id") or "").strip() or self._armed_or_cold_cycle_required():
            return False, self._no_cold_advice(
                "REFUSED: bench is still armed; run Stage 7 [C] cold power cycle before abandoning verify.")
        cycled_bid = str(bs.get("cycled_boot_id") or bs.get("last_cold_cycle_boot_id") or "").strip()
        burn_bid = str(vr.get("burn_boot_id") or self.burn_boot_id or "").strip()
        if not self.cold_cycled or not cycled_bid or (burn_bid and cycled_bid == burn_bid):
            return False, self._no_cold_advice(
                "REFUSED: no cold cycle recorded since burn; run Stage 7 [C] first before abandoning verify.")
        target_card = str(vr.get("card") or self.card_label or "").strip()
        if hasattr(cp, "can_abandon_verify_entry"):
            return cp.can_abandon_verify_entry(bs, vr, card_label=target_card)
        vr_rc = vr.get("rc")
        vr_psha = str(vr.get("plan_sha256") or "").strip()
        vr_ssha = str(vr.get("snapshot_sha256") or "").strip()
        has_burned_pair = bool(vr_psha or vr_ssha)
        is_unbounded = bool(vr.get("corrupt")) and not has_burned_pair
        if not is_unbounded:
            if vr_rc in ("pending", "unknown") or bool(vr.get("corrupt")):
                lvr, lv_bid, lv_dsov = _vr_verify_meta(bs, vr)
                has_cold_attempt = (
                    isinstance(lvr, int)
                    and not isinstance(lvr, bool)
                    and lv_dsov == 1
                    and bool(lv_bid)
                    and (not burn_bid or lv_bid != burn_bid)
                )
                if not has_cold_attempt:
                    return (
                        False,
                        "REFUSED: run Stage 7 [V] cold verify on the new boot first "
                        "(burned plan/snapshot pair requires a recorded cold DSOV=1 verify attempt before abandoning).",
                    )
            elif not self._has_cold_verify_fail_for_abandon(vr, bs=bs):
                return (
                    False,
                    "REFUSED: run Stage 7 [V] cold verify on the new boot first "
                    "(owner-only abandon requires a recorded cold DSOV=1 verify with rc 1, 3, or 5, "
                    "or an unrecoverable corrupt burn state without a burned pair).",
                )
        return True, ""

    def abandon_verify_required(self, typed_token: str) -> tuple[bool, str]:
        """Stage 7 [A] owner-only escape: replace verify_required with persisted suspect (journaled)."""
        ok_can, why_can = self.can_abandon_verify_required()
        if not ok_can:
            self.log(why_can)
            return False, why_can
        vr = self._get_verify_required() or {}
        vr_card = str(vr.get("card") or "").strip()
        active_card = (self.card_label or "").strip()
        target_card = vr_card or active_card
        if vr_card and active_card and active_card != vr_card and typed_token != ("ABANDON " + vr_card):
            msg = (
                "REFUSED: owed verify_required belongs to card %r (active card is %r); "
                "confirmation must match exact 'ABANDON %s'." % (vr_card, active_card, vr_card)
            )
            self.log(msg)
            return False, msg
        try:
            with _bench_locked(self.cimp, self.profile, cfg=self.eff):
                ok, msg = cp.abandon_verify_required(
                    self.cimp, self.profile, target_card, typed_token,
                    source="tui",
                    cfg=self.eff,
                )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            ok, msg = False, self._bench_conflict_refusal()
        except SystemExit as e:
            msg = str(e)
            self.log(msg)
            return False, msg
        except (OSError, ValueError) as e:
            ok, msg = False, "REFUSED: could not abandon verify_required: %s" % e
        self._get_verify_required()
        self._get_suspect()
        if ok:
            self.verify_persist_failed = False
            self.verify_clear_refused = False
            self.verify_clear_refused_reason = ""
            self.suspect_acked = False
            self._invalidate_preburn()
            if not self._verify_owed() and "run Stage 7 [V]" in str(self.burn_note or ""):
                self.burn_note = ""
                self._clear_last_burn_record()
            self.log(msg or "verify_required abandoned; card marked SUSPECT (ack via Stage 7 [S]).")
        else:
            self.log(msg or "REFUSED: exact ABANDON %s confirmation required." % target_card)
        return ok, msg

    def ack_suspect(self, typed_token: str) -> tuple[bool, str]:
        """Stage 7 [S] / [U]: acknowledge & journal persisted suspect marker, clearing Stages 4-6 block."""
        if self._refresh_bench_conflict():
            msg = self._bench_conflict_refusal()
            self.log(msg)
            return False, msg
        if self.hunt_alive():
            msg = "REFUSED: hunt is running; cannot acknowledge suspect."
            self.log(msg)
            return False, msg
        if self._controller_lock_busy():
            msg = "REFUSED: controller bench lock busy (another cimp hunt or burn is active)."
            self.log(msg)
            return False, msg
        sp = self._get_suspect()
        if sp is None:
            msg = "No persisted SUSPECT marker is active."
            self.log(msg)
            return False, msg
        if isinstance(sp, dict) and _is_conflict_sentinel(sp):
            msg = "REFUSED: bench identity conflict: %s" % sp.get("conflict")
            self.log(msg)
            return False, msg
        if isinstance(sp, dict) and sp.get("corrupt"):
            self.log(_CORRUPT_BURNSTATE_MSG)
            return False, _CORRUPT_BURNSTATE_MSG
        target_card = str(sp.get("card") or self.card_label or "").strip() if isinstance(sp, dict) else self.card_label
        sp_bid = str(sp.get("burn_boot_id") or "").strip() if isinstance(sp, dict) else ""
        try:
            with _bench_locked(self.cimp, self.profile, cfg=self.eff):
                ok, msg = cp.ack_suspect(
                    self.cimp, self.profile, target_card, typed_token, source="tui", cfg=self.eff,
                )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            ok, msg = False, self._bench_conflict_refusal()
        except SystemExit as e:
            msg = str(e)
            self.log(msg)
            return False, msg
        except (OSError, ValueError) as e:
            ok, msg = False, "REFUSED: could not acknowledge suspect: %s" % e
        self._get_suspect()
        if ok:
            self.suspect_acked = True
            if sp_bid:
                self._acked_suspect_boot_ids.add(sp_bid)
                if not self.last_verified_burn_boot_id:
                    self.last_verified_burn_boot_id = sp_bid
            self.verify_clear_refused = False
            self.verify_clear_refused_reason = ""
            if self.verify_rc not in (vb.RC_OK, vb.RC_PARTIAL):
                self.verify_rc = None
                self.after_snap_path = ""
                try:
                    _invalidate_verified_post_burn_snapshot(self)
                except Exception:
                    pass
                self.after_info = None
            if not self._is_suspect() and not self._verify_owed():
                if self.verify_rc != vb.RC_PARTIAL:
                    self._clear_last_burn_record()
                    self.burn_note = ""
        self.log(msg or ("SUSPECT acknowledged and cleared." if ok else "REFUSED: exact SUSPECT required."))
        return ok, msg

    _MEDIA_RESULT_UNSET = object()

    def _load_owed_plan_verified(self, mf: dict | None) -> tuple[str, str, dict | None]:
        """Read candidate plan bytes ONCE and return (path, sha256, doc) ONLY when non-empty mf plan_sha256 matches."""
        want = str((mf or {}).get("plan_sha256") or "").strip().lower()
        if not want:
            return "", "", None
        mf_plan = str((mf or {}).get("plan_path") or "").strip()
        return cm.load_verified_plan_bytes([mf_plan, self.plan_path or ""], want)

    def _plan_path_matching_sha(self, mf: dict | None, want_sha: str) -> str:
        """Return a plan path ONLY if its bytes SHA-256 matches non-empty want_sha."""
        want = (want_sha or "").strip().lower()
        if not want:
            return ""
        mf_plan = str((mf or {}).get("plan_path") or "").strip()
        matched_path, _sha, doc = cm.load_verified_plan_bytes([mf_plan, self.plan_path or ""], want)
        return matched_path if doc is not None else ""

    def media_test_covers_owed(self, res=_MEDIA_RESULT_UNSET) -> bool:
        """Return True only when res passed with live die and verified owed-plan bytes covering all owed media groups."""
        cur = self.media_test_result if res is self._MEDIA_RESULT_UNSET else res
        if not isinstance(cur, dict):
            return False
        if cur.get("pass") is not True or cur.get("driver_not_loaded"):
            return False
        if cur.get("live_die_verified") is not True:
            return False
        if cur.get("plan_bytes_verified") is False:
            return False
        mf = self._get_media_functional_owed()
        if not isinstance(mf, dict) or _is_conflict_sentinel(mf) or mf.get("corrupt"):
            return False
        mf_die = str(mf.get("die_id_sha256") or "").strip().lower()
        res_die = str(cur.get("die_id_sha256") or "").strip().lower()
        if not mf_die or not res_die or mf_die != res_die:
            return False
        mf_plan_sha = str(mf.get("plan_sha256") or "").strip().lower()
        if not mf_plan_sha:
            return False
        _matched_path, verified_sha, plan_doc = self._load_owed_plan_verified(mf)
        if not verified_sha or plan_doc is None or verified_sha != mf_plan_sha:
            return False
        res_plan_sha = str(cur.get("plan_sha256") or "").strip().lower()
        if not res_plan_sha or res_plan_sha != verified_sha:
            return False
        owed_media = cm.plan_test_groups_from_doc(plan_doc, include_ecc=False)
        if not owed_media:
            return False
        tested = set(cur.get("groups") or [])
        if not all(g in tested for g in owed_media):
            return False
        if "nvdec" in owed_media:
            req_nv = cm.expected_nvdec_engines_from_doc(plan_doc)
            if isinstance(cur.get("expect_min_nvdec"), int) and cur["expect_min_nvdec"] < req_nv:
                return False
            rep = cur.get("report")
            if isinstance(rep, dict) and isinstance(rep.get("nvdec"), dict):
                n_nv = rep["nvdec"].get("num_nvdecs")
                if isinstance(n_nv, int) and not isinstance(n_nv, bool) and n_nv < req_nv:
                    return False
        return True

    def run_media_functional_test(
        self,
        *,
        groups: list[str] | tuple[str, ...] | str | None = None,
        target: str = "bench",
        bdf: str = "",
        temp_driver: bool = False,
        driver_dir: str = "",
        skip_ofa: bool = False,
        allow_ecc_disabled: bool = False,
        fetch_ffmpeg: bool = False,
        confirm_fetch_ffmpeg=None,
        mock_json: str = "",
    ) -> dict:
        """Run in-app NVDEC / NVJPG / OFA / HBM2e ECC functional test and save 0600 receipt."""
        self.media_test_offer_pending = False
        self.media_test_result = None
        self.media_test_receipt_path = ""
        self.media_test_receipt_sha256 = ""
        if self._refresh_bench_conflict():
            msg = self._bench_conflict_refusal()
            self.log(msg)
            return {"pass": False, "driver_not_loaded": False, "groups": [], "errors": [msg], "report": {}}
        if self.hunt_alive():
            msg = "REFUSED: hunt is running; stop hunt before running media/ECC functional tests."
            self.log(msg)
            return {"pass": False, "driver_not_loaded": False, "groups": [], "errors": [msg], "report": {}}
        if self._controller_lock_busy():
            msg = "REFUSED: controller bench lock busy (another cimp hunt or burn is active)."
            self.log(msg)
            return {"pass": False, "driver_not_loaded": False, "groups": [], "errors": [msg], "report": {}}
        if temp_driver and (self._verify_owed() or self.has_active_hold()):
            msg = "REFUSED: cannot temporarily load GPU driver while a hold is up or cold verify is owed."
            self.log(msg)
            return {"pass": False, "driver_not_loaded": True, "groups": [], "errors": [msg], "report": {}}

        mf = self._get_media_functional_owed()
        mf_dict = mf if isinstance(mf, dict) and not _is_conflict_sentinel(mf) and not mf.get("corrupt") else None
        mf_die = str((mf_dict or {}).get("die_id_sha256") or "").strip().lower()

        snap_candidates = []
        if mf_dict and mf_dict.get("snapshot_path"):
            snap_candidates.append(str(mf_dict.get("snapshot_path")))
        for sp in (self.after_snap_path, self.snap_path):
            if sp and sp not in snap_candidates:
                snap_candidates.append(sp)
        snap_for_test = ""
        for sp in snap_candidates:
            if not sp or not os.path.isfile(sp):
                continue
            try:
                sp_die = cp.verified_die_id_sha256(sp)
            except (OSError, ValueError):
                sp_die = ""
            if mf_die:
                if sp_die and sp_die.strip().lower() == mf_die:
                    snap_for_test = sp
                    break
            elif sp_die:
                snap_for_test = sp
                break
        if not snap_for_test and not mf_die:
            for sp in snap_candidates:
                if sp and os.path.isfile(sp):
                    snap_for_test = sp
                    break

        plan_bytes_verified = False
        plan_sha = ""
        verified_plan_doc = None
        if mf_dict is not None:
            _matched_plan, verified_sha, verified_plan_doc = self._load_owed_plan_verified(mf_dict)
            if verified_sha and verified_plan_doc is not None:
                plan_bytes_verified = True
                plan_sha = verified_sha
            else:
                plan_bytes_verified = False
                plan_sha = ""
                self.log(
                    "MEDIA/ECC TEST: owed plan file missing or SHA-256 mismatch; running diagnostic-only "
                    "(plan_sha256 omitted; will not clear media_functional_owed)."
                )
        else:
            want_self_sha = (self.plan_sha or "").strip().lower()
            if self.plan_path and os.path.isfile(self.plan_path):
                if want_self_sha:
                    _mp, vsha, vdoc = cm.load_verified_plan_bytes([self.plan_path], want_self_sha)
                    if vsha and vdoc is not None:
                        plan_bytes_verified = True
                        plan_sha = vsha
                        verified_plan_doc = vdoc
                else:
                    try:
                        with open(self.plan_path, "rb") as _pfh:
                            raw_p = _pfh.read()
                        vdoc = json.loads(raw_p.decode("utf-8"))
                        if isinstance(vdoc, dict):
                            plan_bytes_verified = True
                            plan_sha = hashlib.sha256(raw_p).hexdigest().lower()
                            verified_plan_doc = vdoc
                    except (OSError, UnicodeDecodeError, ValueError):
                        pass

        if groups is None or (isinstance(groups, str) and not groups.strip()):
            if plan_bytes_verified and verified_plan_doc is not None:
                plan_grps = cm.plan_test_groups_from_doc(verified_plan_doc, include_ecc=True)
                use_groups = list(self.media_test_groups) or plan_grps or list(cm.DEFAULT_MEDIA_GROUPS)
            else:
                use_groups = list(self.media_test_groups) or cm.infer_test_groups(
                    plan_path="",
                    after_snap_path=snap_for_test or self.after_snap_path,
                    mf_record=mf_dict,
                    include_ecc=True,
                )
        else:
            try:
                use_groups = cm.parse_groups(groups)
            except ValueError as e:
                msg = "REFUSED: %s" % e
                self.log(msg)
                return {"pass": False, "driver_not_loaded": False, "groups": [], "errors": [msg], "report": {}}

        if plan_bytes_verified and verified_plan_doc is not None:
            expect_min_nvdec = cm.expected_nvdec_engines_from_doc(verified_plan_doc)
        else:
            expect_min_nvdec = cm.expected_nvdec_engines(
                plan_path="",
                after_snap_path=snap_for_test or self.after_snap_path,
            )

        tgt = (target or "bench").strip()
        is_local = (tgt.lower() == "local")
        ext_host = "" if (is_local or tgt.lower() == "bench") else tgt
        use_bdf = (bdf or self.card_cfg.get("bdf") or "").strip()
        log_dir = str(self.eff.get("log_dir") or "")

        try:
            res = cm.run_media_test(
                self.cimp, self.profile,
                card_label=self.card_label,
                groups=use_groups,
                bdf=use_bdf,
                local=is_local,
                host=ext_host,
                temp_driver=bool(temp_driver),
                driver_dir=driver_dir,
                skip_ofa=bool(skip_ofa),
                allow_ecc_disabled=bool(allow_ecc_disabled),
                expect_min_nvdec=expect_min_nvdec,
                auto_fetch_ffmpeg=bool(fetch_ffmpeg),
                confirm_fetch_ffmpeg=confirm_fetch_ffmpeg,
                mock_json=mock_json,
                eff=self.eff,
                cards=self.cards,
                snapshot_path=snap_for_test,
                plan_sha256=plan_sha if plan_bytes_verified else "",
                save_receipt_dir="" if mock_json else log_dir,
                log=self.log,
            )
        except (ValueError, OSError) as e:
            msg = "Media/ECC test error: %s" % e
            self.log(msg)
            return {"pass": False, "driver_not_loaded": False, "groups": use_groups, "errors": [msg], "report": {}}

        res["plan_bytes_verified"] = bool(plan_bytes_verified)
        res["expect_min_nvdec"] = int(expect_min_nvdec)
        if not plan_bytes_verified:
            res["plan_sha256"] = ""

        self.media_test_result = res
        self.media_test_groups = list(res.get("groups") or use_groups)
        self.media_test_receipt_path = str(res.get("receipt_path") or "")
        self.media_test_receipt_sha256 = str(res.get("receipt_sha256") or "")
        if res.get("pass"):
            rcpt_note = (" (receipt %s)" % os.path.basename(self.media_test_receipt_path)) if self.media_test_receipt_path else ""
            if res.get("live_die_verified") and (mf_dict is None or plan_bytes_verified):
                self.log("MEDIA/ECC TEST PASS [%s]: 0 new Xids (live die verified)%s" % (",".join(self.media_test_groups), rcpt_note))
            elif mf_dict is not None and not plan_bytes_verified:
                self.log("MEDIA/ECC DIAGNOSTIC PASS [%s]: 0 new Xids (owed plan bytes unverified; will not clear media_functional_owed)%s" % (
                    ",".join(self.media_test_groups), rcpt_note
                ))
            else:
                self.log("MEDIA/ECC DIAGNOSTIC PASS [%s]: 0 new Xids (standalone, die not live-verified; [K] manual ack available)%s" % (
                    ",".join(self.media_test_groups), rcpt_note
                ))
        elif res.get("driver_not_loaded"):
            _ds = (res.get("report") or {}).get("driver_state") or {}
            _bl = list(_ds.get("cmdline_module_blacklist") or [])
            if _bl:
                self.log(
                    "MEDIA/ECC TEST BLOCKED: kernel module_blacklist= blocks %s (boot with modprobe.blacklist= or normal NVIDIA entry)."
                    % ", ".join(_bl)
                )
            else:
                self.log("MEDIA/ECC TEST: nvidia driver not loaded on target (pci-stub); test on NVIDIA host or use guarded TEMP DRIVER.")
        else:
            first_e = (res.get("errors") or ["failed"])[0]
            self.log("MEDIA/ECC TEST FAIL [%s]: %s" % (",".join(self.media_test_groups), _sanitize_single_line(first_e)[:120]))
        return res

    def ack_media_functional(self, typed_token: str) -> tuple[bool, str]:
        """Stage 7 [K]: acknowledge & journal functional media engine verification (exact 'MEDIA OK <card>')."""
        if self._refresh_bench_conflict():
            msg = self._bench_conflict_refusal()
            self.log(msg)
            return False, msg
        if self.hunt_alive():
            msg = "REFUSED: hunt is running; cannot acknowledge media verification."
            self.log(msg)
            return False, msg
        if self._controller_lock_busy():
            msg = "REFUSED: controller bench lock busy (another cimp hunt or burn is active)."
            self.log(msg)
            return False, msg
        mf = self._get_media_functional_owed()
        if mf is None:
            msg = "No persisted media_functional_owed marker is active."
            self.log(msg)
            return False, msg
        if isinstance(mf, dict) and _is_conflict_sentinel(mf):
            msg = "REFUSED: bench identity conflict: %s" % mf.get("conflict")
            self.log(msg)
            return False, msg
        if isinstance(mf, dict) and mf.get("corrupt"):
            if mf.get("unsupported_format"):
                msg = cp._format_unsupported_format_refusal(mf.get("unsupported_format"), mf.get("paths"))
                self.log(msg)
                return False, msg
            self.log(_CORRUPT_BURNSTATE_MSG)
            return False, _CORRUPT_BURNSTATE_MSG
        target_card = str(mf.get("card") or self.card_label or "").strip() if isinstance(mf, dict) else self.card_label
        try:
            lm = self._last_live_macs or None
            want_die = (
                str((mf or {}).get("die_id_sha256") or "").strip().lower()
                or _snapshot_die_id_sha256(self.snap_path, self.info)
            )
            with _bench_locked(self.cimp, self.profile, cfg=self.eff, live_macs=lm):
                m_rcpt = None
                if self.media_test_covers_owed() and self.media_test_receipt_path:
                    m_rcpt = {
                        "path": self.media_test_receipt_path,
                        "sha256": self.media_test_receipt_sha256,
                        "groups": list((self.media_test_result or {}).get("groups") or []),
                    }
                ok, msg = _call_with_supported_kwargs(
                    cp.ack_media_functional,
                    self.cimp, self.profile, target_card, typed_token,
                    source="tui", cfg=self.eff, die_id_sha256=want_die,
                    media_receipt=m_rcpt, live_macs=lm,
                )
        except _conflict_exc_types(self.cimp) as e:
            self._record_bench_conflict(e)
            ok, msg = False, self._bench_conflict_refusal()
        except SystemExit as e:
            msg = str(e)
            self.log(msg)
            return False, msg
        except (OSError, ValueError) as e:
            ok, msg = False, "REFUSED: could not acknowledge media_functional_owed: %s" % e
        self._get_media_functional_owed()
        if ok:
            if not self._is_media_functional_owed():
                self.media_acked_card = target_card or self.card_label or "default"
            if not self._is_suspect() and not self._verify_owed() and not self._is_media_functional_owed():
                if self.verify_rc in (getattr(vb, "RC_MEDIA_UNVERIFIED", 7), getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8)):
                    self._clear_last_burn_record()
                    self.burn_note = ""
        self.log(msg or ("MEDIA OK acknowledged and cleared." if ok else "REFUSED: exact MEDIA OK %s required." % target_card))
        return ok, msg

    def use_verified_postburn_snapshot(self, confirm_suspect: bool = False) -> bool:
        """One-key post-PARTIAL reload (T4): promote verified cold post-burn snap as Pass 2 baseline."""
        if self._verify_owed():
            self.log(self._verify_owed_replace_refusal())
            return False
        rc_media_unv = getattr(vb, "RC_MEDIA_UNVERIFIED", 7)
        rc_media_part_unv = getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8)
        if self.verify_rc == rc_media_unv:
            self.log(
                "REFUSED: [U] is disabled after rc=7 (REGISTERS AT TARGET; ENGINES NOT VERIFIED): "
                "all planned rows are already at target; run functional media tests instead of re-planning."
            )
            return False
        if self.verify_rc == rc_media_part_unv:
            self.log(
                "REFUSED: [U] is disabled after rc=8 (PARTIAL; MEDIA ENGINES NOT VERIFIED): "
                "no Green-only resume after partial media burn; run functional media tests and plan remaining "
                "media rows in a separate extended pass with a verified sweep."
            )
            return False
        ok_mf, why_mf = self._check_media_functional_not_owed()
        if not ok_mf:
            self.log(why_mf)
            return False
        if self.verify_rc != vb.RC_PARTIAL:
            self.log("REFUSED: [U] is for verified PARTIAL burns (run [C] ColdCycle then [V] Verify first).")
            return False
        if not self.after_snap_path or not os.path.isfile(self.after_snap_path) or not self.after_info:
            self.log("REFUSED: verified cold post-burn snapshot missing; re-run [V] Capture & Verify.")
            return False
        try:
            with open(self.after_snap_path, encoding="utf-8") as fh:
                raw_obj = json.load(fh)
            dsov = int(str(raw_obj.get("regs", {}).get("DSOV", "0x0")), 0)
        except (OSError, ValueError) as e:
            self.log("REFUSED: post-burn snapshot unreadable: %s" % e)
            return False
        if dsov != 1:
            self.log("REFUSED: post-burn snapshot has DSOV!=1; not a verified cold boot.")
            return False
        need_suspect = self.partial_requires_suspect_confirm() or self._is_suspect()
        if need_suspect and not confirm_suspect:
            eff_rc = self._effective_last_burn_rc()
            rc_lbl = str(eff_rc) if eff_rc is not None else "unknown"
            self.log(
                "REFUSED: prior burn fault/unknown (rc=%s) makes this card suspect; "
                "confirm SUSPECT after owner review before reloading." % rc_lbl
            )
            return False
        if self._is_suspect():
            ok_ack, _msg_ack = self.ack_suspect("SUSPECT")
            if not ok_ack:
                return False

        new_snap = self.after_snap_path
        if not self.load_snapshot(new_snap):
            return False

        # Update profile card identity (gpc, smc, die_dump, snapshot_sha256) so Pass 2 hunt does not hit IDENTITY MISMATCH
        smc_note = "profile identity not updated"
        try:
            data = self.cimp.load_file() or {
                "version": self.cimp.VERSION,
                "default_profile": self.profile,
                "profiles": {},
            }
            prof = dict((data.get("profiles") or {}).get(self.profile, {}))
            cards = dict(prof.get("cards", {}) or {})
            c = dict(cards.get(self.card_label, {}))
            s = self.info["summary"]
            c.setdefault("tag", "card %s" % self.card_label)
            c["gpc"] = s["gpc_disable"]
            snap_sm_now, snap_sm_ceiling = s.get("snap_sm_now"), s.get("snap_sm_ceiling")
            wrote_new_smc = isinstance(snap_sm_now, int) and isinstance(snap_sm_ceiling, int)
            if wrote_new_smc:
                c["smc"] = "SM now=%d ceiling=%d" % (snap_sm_now, snap_sm_ceiling)
            c["die_dump"] = os.path.basename(os.path.abspath(new_snap))
            c["snapshot_sha256"] = self.info["snap_sha"]
            c["plan_local"] = os.path.dirname(os.path.abspath(new_snap))
            cards[self.card_label] = c
            prof["cards"] = cards
            prof.setdefault("card", self.card_label)
            data.setdefault("profiles", {})[self.profile] = prof
            data.setdefault("default_profile", self.profile)
            data["version"] = self.cimp.VERSION
            self.cimp.save_file(data)
            self.reload_profile()
            # Set only after the save landed, so a failed write never reports "updated".
            smc_note = ("profile identity updated to %s" % c["smc"]) if wrote_new_smc else \
                "profile identity kept (the snapshot carries no printed SM counts)"
        except (SystemExit, OSError, ValueError) as e:
            self.log("Loaded post-burn snap, but profile identity update failed: %s" % str(e).splitlines()[0][:80])

        # Clear Pass 1 verify/burn state cleanly for Pass 2
        self.clear_verify_receipt()
        self.burn_rc = None
        self.last_burn_rc_for_verify = None
        self._clear_last_burn_record()
        self.arm_check_ok = None
        self.plan_synced = False
        self.prehunt_brief = None
        self.prehunt_paths = None
        self.done_stages.discard(3)
        self.done_stages.discard(6)
        self.stage = 2
        self.brief_scroll = 0
        rem = len((self.preview or {}).get("plan", {}).get("records", []) or []) if (self.preview or {}).get("state") == "ok" else 0
        self.log(
            "Reloaded post-burn snap (%s); %s, %d rows left. Lock & sync Pass 2 in Stage 2->3."
            % (os.path.basename(new_snap), smc_note, rem)
        )
        return True

    # -- HBM Memory Repair & Triage overlay actions (read-only until explicit kit export)

    def hbm_has_inputs(self) -> bool:
        return bool(self.hbm_log_files or self.hbm_addrs)

    def _hbm_refresh_comparison(self) -> None:
        """Pair baseline and active HBM report strictly by the card identity inside the captures."""
        base_lines = bp.format_report_lines(self.hbm_report) if self.hbm_report else []
        self.hbm_comparison = None
        self.hbm_comparison_error = ""
        if self.hbm_baseline_report is not None and self.hbm_report is not None:
            try:
                self.hbm_comparison = bp.compare_reports(self.hbm_baseline_report, self.hbm_report)
            except ValueError as e:
                self.hbm_comparison = None
                self.hbm_comparison_error = str(e)
        if self.hbm_comparison is not None:
            self.hbm_report_lines = bp.format_comparison_lines(self.hbm_comparison) + [""] + base_lines
        else:
            self.hbm_report_lines = base_lines

    def hbm_run_triage(self) -> dict | None:
        if not self.hbm_has_inputs():
            self.hbm_report = None
            self.hbm_report_from_receipt = False
            self.hbm_report_lines = []
            self.hbm_comparison = None
            self.hbm_comparison_error = ""
            self.hbm_error = ""
            return None

        # Standalone log/address import NEVER blindly stamps the currently selected card's die_id_sha256
        # or label; bind a die ONLY with durable corroboration (matching GPU UUID in imported files).
        sel_die = self._warm_start_die_id_sha256() or None
        card_cfg = getattr(self, "card_cfg", None) or {}
        snap_p = (str(getattr(self, "snap_path", "") or "") or str(card_cfg.get("snapshot_local") or "")).strip()
        snap_meta = None
        if snap_p and os.path.isfile(snap_p):
            try:
                snap_meta = mr._load_snapshot_metadata(snap_p)
                if not sel_die and snap_meta.get("die_id_sha256"):
                    sel_die = snap_meta.get("die_id_sha256")
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
                snap_meta = None

        try:
            log_lines: list[str] = []
            for p in self.hbm_log_files:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    log_lines.extend(fh.read().splitlines())
            diag_lines: list[str] = []
            for p in self.hbm_diag_files:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    diag_lines.extend(fh.read().splitlines())
            per_file_buses: set[str] = set()
            per_file_bdfs: set[str] = set()
            per_file_uuids: set[str] = set()
            for p in self.hbm_log_files:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    f_txt = fh.read()
                f_tg = mr.parse_memtest_tested_gpu(f_txt)
                if f_tg.get("mixed_gpus"):
                    raise ValueError(
                        "REFUSED: workload log %s mixes multiple tested GPUs (%s); load logs from one GPU at a time"
                        % (os.path.basename(p), ", ".join("Bus=0x%s" % b for b in f_tg.get("tested_buses") or []))
                    )
                if f_tg.get("ambiguous"):
                    raise ValueError(
                        "REFUSED: multi-GPU workload log %s does not identify which GPU was tested"
                        % os.path.basename(p)
                    )
                if f_tg.get("pass_before_header"):
                    raise ValueError(
                        "REFUSED: pass banner precedes test-start header in %s"
                        % os.path.basename(p)
                    )
                if f_tg.get("bus_dev"):
                    per_file_buses.add(f_tg["bus_dev"])
                for b in f_tg.get("explicit_full_bdfs") or []:
                    per_file_bdfs.add(b)
                for u in f_tg.get("explicit_uuids") or []:
                    per_file_uuids.add(u)

            log_text = "\n".join(log_lines)
            tested_gpu = mr.parse_memtest_tested_gpu(log_text) if log_lines else {}
            if tested_gpu.get("mixed_gpus") or len(per_file_buses) > 1:
                buses = sorted(set(tested_gpu.get("tested_buses") or []) | per_file_buses)
                raise ValueError(
                    "REFUSED: imported workload logs mix multiple GPUs (%s); press [C] to clear and load logs from a single GPU only"
                    % ", ".join("Bus=0x%s" % b for b in buses)
                )
            if tested_gpu.get("ambiguous"):
                raise ValueError("REFUSED: multi-GPU workload log does not identify which GPU was tested")
            if tested_gpu.get("pass_before_header"):
                raise ValueError(
                    "REFUSED: pass banner precedes test-start header for Bus=0x%s"
                    % (tested_gpu.get("bus_dev") or "?")
                )
            if len(per_file_bdfs) > 1:
                raise ValueError(
                    "REFUSED: imported workload logs reference multiple PCI BDFs (%s); load logs from one GPU only"
                    % ", ".join(sorted(per_file_bdfs))
                )
            if len(per_file_uuids) > 1:
                raise ValueError(
                    "REFUSED: imported workload logs reference multiple GPU UUIDs (%s); load logs from one GPU only"
                    % ", ".join(sorted(per_file_uuids))
                )
            tested_bd = tested_gpu.get("bus_dev") if isinstance(tested_gpu, dict) else None

            # Resolve workload GPU identity strictly from workload log_lines FIRST
            # (NEVER let a foreign HBM_DIAG file override the tested workload's BDF or UUID).
            wl_uuids = list(tested_gpu.get("explicit_uuids") or []) if isinstance(tested_gpu, dict) else []
            wl_bdfs = list(tested_gpu.get("explicit_full_bdfs") or []) if isinstance(tested_gpu, dict) else []
            if not tested_bd and not wl_uuids and not wl_bdfs and log_lines:
                for raw in log_lines:
                    lb, lu = mr._extract_line_full_bdfs_and_uuids(raw)
                    for b in lb:
                        if b not in wl_bdfs:
                            wl_bdfs.append(b)
                    for u in lu:
                        if u not in wl_uuids:
                            wl_uuids.append(u)

            imp_uuid = wl_uuids[0] if len(wl_uuids) == 1 else None
            imp_bdf = wl_bdfs[0] if len(wl_bdfs) == 1 else None
            if imp_bdf and tested_bd and mr._bdf_bus_dev(imp_bdf) != tested_bd:
                raise ValueError(
                    "REFUSED: workload log full PCI BDF %s conflicts with tested Bus=0x%s"
                    % (imp_bdf, tested_bd)
                )

            snap_uuid = snap_meta.get("gpu_uuid") if snap_meta else None
            die_corroborated = bool(sel_die and imp_uuid and snap_uuid and imp_uuid == snap_uuid)
            bound_die = sel_die if die_corroborated else None

            other_bdfs = set(tested_gpu.get("other_index_full_bdfs") or []) if isinstance(tested_gpu, dict) else set()
            other_uuids = set(tested_gpu.get("other_index_uuids") or []) if isinstance(tested_gpu, dict) else set()
            dup_bd_listed = bool(tested_gpu.get("duplicate_bus_dev_listed")) if isinstance(tested_gpu, dict) else False
            if imp_bdf and imp_bdf in other_bdfs:
                raise ValueError(
                    "REFUSED: workload target PCI BDF %s belongs to an unselected inventory adapter"
                    % imp_bdf
                )
            if imp_uuid and imp_uuid in other_uuids:
                raise ValueError(
                    "REFUSED: workload target GPU UUID %s belongs to an unselected inventory adapter"
                    % imp_uuid
                )

            bdf_cfg = str(card_cfg.get("bdf") or "").strip() or None
            if bdf_cfg:
                try:
                    bdf_cfg = bp.parse_bdf(bdf_cfg)["canonical"]
                except ValueError:
                    bdf_cfg = None
            # When two adapters share the workload's short Bus=0xBB:DD or the selected TUI profile BDF
            # is explicitly listed as an unselected adapter, the TUI profile CANNOT identify which adapter ran.
            cfg_is_excluded = bool(bdf_cfg and bdf_cfg in other_bdfs)
            cfg_matches_wl = bool(
                bdf_cfg
                and (not cfg_is_excluded)
                and (not dup_bd_listed or bool(imp_bdf and imp_bdf == bdf_cfg))
                and ((not tested_bd) or mr._bdf_bus_dev(bdf_cfg) == tested_bd)
                and ((not imp_bdf) or imp_bdf == bdf_cfg)
            )

            # Apply the same CLI target-attribution filter (including unselected-adapter exclusions!) to Stage 2 HBM_DIAG!
            diag_info = {
                "has_any_diag": False,
                "target_diag_lines": [],
                "foreign_diag_lines": [],
                "unattributed_diag_lines": [],
                "attribution_blocked": False,
            }
            effective_diag_lines: list[str] | None = None
            accepted_diag_bdfs: set[str] = set()
            accepted_diag_uuids: set[str] = set()
            if diag_lines:
                filter_bdf = imp_bdf or (bdf_cfg if cfg_matches_wl else None)
                diag_info = mr.filter_hbm_diag_lines_for_target(
                    "\n".join(diag_lines),
                    target_bdf=filter_bdf,
                    target_bus_dev=tested_bd,
                    target_gpu_uuid=imp_uuid,
                    host_bdfs=(other_bdfs | ({imp_bdf} if imp_bdf else set())),
                    excluded_bdfs=other_bdfs,
                    excluded_uuids=other_uuids,
                    ambiguous_bus_dev=dup_bd_listed,
                )
                has_workload_id = bool(tested_bd or imp_bdf or imp_uuid)
                any_diag_has_id = any(
                    any(_x is not None for _x in (lb, lu, lbd, lidx))
                    for raw in diag_lines
                    if bp.R_HBM_DIAG.search(raw)
                    for (lb, _hd, _hf, lu, lbd, lidx) in [mr._extract_diag_line_gpu_identity(raw)]
                )
                if has_workload_id or any_diag_has_id or diag_info["foreign_diag_lines"]:
                    effective_diag_lines = list(diag_info["target_diag_lines"]) if diag_info["target_diag_lines"] else None
                    for dl in (effective_diag_lines or []):
                        lb, hd, hf, lu, _lbd, _lidx = mr._extract_diag_line_gpu_identity(dl)
                        if lb and hd and hf:
                            accepted_diag_bdfs.add(lb)
                        if lu:
                            accepted_diag_uuids.add(lu)
                else:
                    # Legacy manual single-GPU paste where neither workload nor HBM_DIAG carries any GPU tag
                    effective_diag_lines = list(diag_lines)
                    diag_info["attribution_blocked"] = False

            if len(accepted_diag_bdfs) > 1:
                raise ValueError(
                    "REFUSED: accepted HBM_DIAG lines span multiple PCI BDFs (%s)"
                    % ", ".join(sorted(accepted_diag_bdfs))
                )
            diag_bdf = next(iter(accepted_diag_bdfs)) if len(accepted_diag_bdfs) == 1 else None
            diag_uuid = next(iter(accepted_diag_uuids)) if len(accepted_diag_uuids) == 1 else None
            if imp_bdf and diag_bdf and imp_bdf != diag_bdf:
                raise ValueError("REFUSED: workload BDF %s conflicts with HBM_DIAG BDF %s" % (imp_bdf, diag_bdf))
            if imp_uuid and diag_uuid and imp_uuid != diag_uuid:
                raise ValueError("REFUSED: workload UUID %s conflicts with HBM_DIAG UUID %s" % (imp_uuid, diag_uuid))
            rep_bdf = imp_bdf or diag_bdf or (bdf_cfg if (die_corroborated and cfg_matches_wl) else None)
            rep_uuid = imp_uuid or diag_uuid
            rep_label = self.card_label if (die_corroborated and cfg_matches_wl) else None

            parsed_logs = bp.parse_log_lines(log_lines) if log_lines else {"tested_mb": None}
            inferred_vram, cap_source = mr._infer_geom_gib(
                parsed_logs,
                tested_gpu=tested_gpu if log_lines else None,
                mem_text=log_text,
                explicit_vram_gib=(self.hbm_vram_gib if self._hbm_vram_manual else None),
                snap_meta=(snap_meta if die_corroborated else None),
            )
            cap_verified = inferred_vram is not None and inferred_vram > 0

            rep = bp.run_triage(
                log_lines=log_lines if log_lines else None,
                diag_lines=effective_diag_lines,
                addrs=list(self.hbm_addrs) if self.hbm_addrs else None,
                vram_gib=inferred_vram if cap_verified else self.hbm_vram_gib,
                is_physical=self.hbm_is_physical,
                die_id_sha256=bound_die,
                gpu_uuid=rep_uuid,
                bdf=rep_bdf,
                card_label=rep_label,
            )
        except (OSError, ValueError) as e:
            self.hbm_report = None
            self.hbm_report_from_receipt = False
            self.hbm_report_lines = []
            self.hbm_ifttt = None
            self.hbm_comparison = None
            self.hbm_comparison_error = ""
            self.hbm_error = str(e)
            self.log("HBM triage error: %s" % str(e).splitlines()[0][:90])
            return None

        rep["capacity_verified"] = cap_verified
        rep["capacity_source"] = cap_source
        rep["vram_gib_inferred"] = inferred_vram
        if tested_bd:
            rep["workload_bus_dev"] = tested_bd
        if other_bdfs:
            rep["excluded_bdfs"] = sorted(other_bdfs)
        if other_uuids:
            rep["excluded_uuids"] = sorted(other_uuids)
        if dup_bd_listed:
            rep["workload_ambiguous_bus_dev"] = True
        if diag_info["attribution_blocked"]:
            rep["diag_attribution_blocked"] = True
            rep.setdefault("warnings", []).append(
                "Excluded %d foreign and %d unattributed HBM_DIAG line(s); physical page mapping and retirement advice withheld until target-GPU allocation is captured."
                % (len(diag_info["foreign_diag_lines"]), len(diag_info["unattributed_diag_lines"]))
            )
        elif diag_info["foreign_diag_lines"]:
            rep.setdefault("warnings", []).append(
                "Excluded %d HBM_DIAG line(s) belonging to other GPU(s)." % len(diag_info["foreign_diag_lines"])
            )
        if sel_die and not die_corroborated:
            rep["snapshot_context"] = {
                "snapshot_file": (snap_meta.get("snapshot_file") if snap_meta else (os.path.basename(snap_p) if snap_p else "")),
                "snapshot_die_id_sha256": sel_die,
                "snapshot_active_gib": (snap_meta.get("active_gib") if snap_meta else None),
                "corroborated": False,
                "binding_status": "uncorroborated_selected_card",
                "reason": (
                    "Imported standalone log has no durable GPU UUID matching the selected card snapshot; "
                    "card_identity.die_id_sha256 was NOT bound to avoid mixing cards across slot reuse."
                ),
            }
            rep.setdefault("warnings", []).append(
                "Selected card snapshot (%s) is uncorroborated for this standalone log import; "
                "card_identity.die_id_sha256 was NOT attached." % sel_die[:16]
            )

        dev_health = mr.evaluate_device_health(
            rep,
            capacity_verified=cap_verified,
            geom_gib=inferred_vram,
            nsmi_present=False,
            dmesg_capture_complete=None,
            dev_id=(tested_gpu.get("dev_id") if isinstance(tested_gpu, dict) else None)
            or (snap_meta.get("devida") if (snap_meta and die_corroborated) else None),
            snapshot_already_at_ceiling=(snap_meta.get("already_at_ceiling") if (snap_meta and die_corroborated) else None),
            snapshot_unlockable_gib=(snap_meta.get("unlockable_gib") if (snap_meta and die_corroborated) else None),
        )
        rep["device_health"] = dev_health
        self.hbm_report = rep
        self.hbm_report_from_receipt = False
        self.hbm_ifttt = mr.compute_ifttt_next_step(
            rep,
            card_geom_gib=inferred_vram,
            capacity_verified=cap_verified,
            device_health=dev_health,
        )
        rep["ifttt"] = self.hbm_ifttt
        self._hbm_refresh_comparison()
        self.hbm_error = ""
        self.hbm_scroll = 0
        self.log("HBM triage: %s (%s, %d event(s))" % (
            rep.get("verdict", "?"), rep.get("address_space", "?"), int(rep.get("event_count", 0))))
        return rep

    def hbm_save_receipt(self, path: str) -> tuple[bool, str]:
        if not self.hbm_report:
            msg = "REFUSED: run HBM triage ([L]/[A]) or open a receipt ([O]) before saving."
            self.hbm_error = msg
            self.log(msg)
            return False, msg
        try:
            saved = bp.save_receipt(self.hbm_report, path)
        except (ValueError, OSError) as e:
            msg = str(e)
            self.hbm_error = msg
            self.log("HBM save receipt failed: %s" % msg.splitlines()[0][:90])
            return False, msg
        cid = self.hbm_report.get("card_identity") if isinstance(self.hbm_report.get("card_identity"), dict) else {}
        is_bound = bool(cid.get("die_id_sha256") or cid.get("gpu_uuid"))
        if self.hbm_report.get("operation_ok") is False:
            self.hbm_error = str(self.hbm_report.get("operation_error") or "Saved failed-operation evidence (NOT a verified clean receipt).")
            msg = "Saved failed-operation HBM evidence (0600, NOT clean) -> %s" % _display_path(saved)
        elif is_bound:
            self.hbm_error = ""
            msg = "Saved card-bound HBM receipt (0600) -> %s" % _display_path(saved)
        else:
            self.hbm_error = ""
            msg = "Saved unbound HBM triage receipt (0600) -> %s" % _display_path(saved)
        self.log(msg)
        return True, msg

    def hbm_open_receipt(self, path: str) -> bool:
        try:
            rep = bp.load_receipt(path)
            _ = bp.format_report_lines(rep)
        except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as e:
            self.hbm_error = "Cannot open HBM receipt (kept prior capture): %s" % e
            self.log(self.hbm_error)
            return False
        self.hbm_log_files = []
        self.hbm_diag_files = []
        self.hbm_addrs = []
        self.hbm_report = rep
        self.hbm_report_from_receipt = True
        self.hbm_show_snippet = False
        self.hbm_show_topo = False
        rep_geom = rep.get("vram_gib_inferred") if "vram_gib_inferred" in rep else rep.get("vram_gib")
        rep_cap_ok = rep.get("capacity_verified") if "capacity_verified" in rep else None
        rep_dh = rep.get("device_health") if isinstance(rep.get("device_health"), dict) else None
        if rep_cap_ok is True and isinstance(rep_geom, (int, float)) and float(rep_geom) in (64.0, 80.0):
            self.hbm_vram_gib = float(rep_geom)
            self._hbm_vram_manual = False
            self._hbm_vram_source = "from verified HBM receipt"
        self.hbm_ifttt = mr.compute_ifttt_next_step(
            rep,
            card_geom_gib=rep_geom,
            capacity_verified=rep_cap_ok,
            device_health=rep_dh,
        )
        self.hbm_export_info = None
        if rep.get("operation_ok") is False:
            self.hbm_error = str(rep.get("operation_error") or "Opened failed-operation evidence (NOT a verified clean receipt).")
        else:
            self.hbm_error = ""
        self.hbm_scroll = 0
        self._hbm_refresh_comparison()
        cid = rep.get("card_identity") or {}
        die_tag = (cid.get("die_id_sha256") or "")[:16] or (cid.get("gpu_uuid") or "unbound")
        self.log("Opened saved HBM receipt (%s, verdict=%s)" % (die_tag, rep.get("verdict", "?")))
        return True

    def hbm_load_baseline(self, path: str) -> bool:
        try:
            base = bp.load_receipt(path)
            _ = bp.format_report_lines(base)
        except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as e:
            self.hbm_error = "Cannot load HBM baseline receipt (kept prior state): %s" % e
            self.log(self.hbm_error)
            return False
        cand_cmp = None
        if self.hbm_report is not None:
            try:
                cand_cmp = bp.compare_reports(base, self.hbm_report)
            except ValueError as e:
                msg = str(e)
                self.hbm_comparison_error = msg
                self.hbm_error = "HBM baseline REFUSED (kept prior baseline): %s" % msg
                self.log("HBM baseline REFUSED: %s" % msg.splitlines()[0][:90])
                return False
        self.hbm_baseline_report = base
        self.hbm_baseline_path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
        self.hbm_show_snippet = False
        self.hbm_error = ""
        self.hbm_comparison_error = ""
        self.hbm_scroll = 0
        if cand_cmp is not None:
            self.hbm_comparison = cand_cmp
            self.hbm_report_lines = bp.format_comparison_lines(cand_cmp) + [""] + bp.format_report_lines(self.hbm_report)
        else:
            self._hbm_refresh_comparison()
        self.log("Loaded card-bound HBM baseline: %s" % os.path.basename(self.hbm_baseline_path))
        return True

    def hbm_load_log(self, path: str) -> bool:
        p = os.path.abspath(os.path.expanduser(str(path or "").strip()))
        if not p or not os.path.isfile(p):
            self.hbm_error = "Memtest log not found: %s" % (p or "(empty)")
            self.log(self.hbm_error)
            return False
        if p not in self.hbm_log_files:
            self.hbm_log_files.append(p)
        self.hbm_show_snippet = False
        self.hbm_export_info = None
        return self.hbm_run_triage() is not None

    def hbm_add_addr(self, raw_addr: str) -> bool:
        s = str(raw_addr or "").strip()
        if not s:
            return False
        try:
            val = bp.parse_u64(s)
            if val < 0:
                raise ValueError("address must be non-negative")
        except ValueError as e:
            self.hbm_error = "Invalid hex offset/address %r: %s" % (s, e)
            self.log(self.hbm_error)
            return False
        norm = "%#x" % val
        if norm not in self.hbm_addrs:
            self.hbm_addrs.append(norm)
        self.hbm_show_snippet = False
        self.hbm_export_info = None
        return self.hbm_run_triage() is not None

    def hbm_load_diag(self, path: str) -> bool:
        p = os.path.abspath(os.path.expanduser(str(path or "").strip()))
        if not p or not os.path.isfile(p):
            self.hbm_error = "HBM_DIAG dmesg log not found: %s" % (p or "(empty)")
            self.log(self.hbm_error)
            return False
        # HBM_DIAG maps logical Vulkan/CUDA offsets -> physical pages, so disable --physical automatically
        self.hbm_is_physical = False
        if p not in self.hbm_diag_files:
            self.hbm_diag_files.append(p)
        self.hbm_show_snippet = False
        self.hbm_export_info = None
        if self.hbm_has_inputs():
            return self.hbm_run_triage() is not None
        self.hbm_error = ""
        self.log("Loaded HBM_DIAG log %s; press [L] or [A] to load memtest errors." % os.path.basename(p))
        return True

    def hbm_toggle_vram_gib(self) -> float:
        self._hbm_vram_manual = True
        self.hbm_vram_gib = 80.0 if self.hbm_vram_gib < 72.0 else 64.0
        self._hbm_vram_source = "manual override"
        self.hbm_export_info = None
        if self.hbm_has_inputs():
            self.hbm_run_triage()
        self.log("HBM VRAM geometry set to %.0f GiB." % self.hbm_vram_gib)
        return self.hbm_vram_gib

    def hbm_toggle_physical(self) -> bool:
        if not self.hbm_is_physical and self.hbm_diag_files:
            self.hbm_error = "Cannot combine --physical with HBM_DIAG log (press [C] to clear diag log first)."
            self.log("REFUSED: " + self.hbm_error)
            return False
        self.hbm_is_physical = not self.hbm_is_physical
        self.hbm_export_info = None
        if self.hbm_has_inputs():
            self.hbm_run_triage()
        self.log("HBM address mode: %s" % (
            "PHYSICAL (--physical)" if self.hbm_is_physical else "VULKAN/CUDA LOGICAL OFFSET"))
        return True

    def hbm_clear(self) -> None:
        self.hbm_log_files = []
        self.hbm_diag_files = []
        self.hbm_addrs = []
        self.hbm_is_physical = False
        self.hbm_report = None
        self.hbm_report_from_receipt = False
        self.hbm_report_lines = []
        self.hbm_baseline_report = None
        self.hbm_baseline_path = ""
        self.hbm_comparison = None
        self.hbm_comparison_error = ""
        self.hbm_error = ""
        self.hbm_export_info = None
        self.hbm_show_snippet = False
        self.hbm_show_topo = False
        self.hbm_topo_report = None
        self.hbm_topo_lines = []
        self.hbm_ifttt = None
        self.hbm_last_receipt_path = ""
        self.hbm_scroll = 0
        self.log("Cleared HBM triage inputs.")

    def hbm_load_topo(
        self,
        snapshot_path: str = "",
        *,
        fbp_disable: str | int | None = None,
        fbp_defective: str | int | None = None,
    ) -> bool:
        """Decode read-only GA100 6-stack HBM2e topology from active snapshot or explicit masks."""
        try:
            if fbp_disable is not None and fbp_defective is not None:
                topo = ht.decode_hbm_topology(
                    fbp_disable=fbp_disable,
                    fbp_defective=fbp_defective,
                )
            else:
                ver_after = str(getattr(self, "after_snap_path", "") or "").strip()
                sp = (
                    snapshot_path
                    or (ver_after if (ver_after and os.path.isfile(ver_after) and getattr(self, "verify_rc", None) == 0) else "")
                    or self.snap_path
                    or str(self.card_cfg.get("snapshot_local") or "")
                ).strip()
                if not sp:
                    self.hbm_error = "No snapshot loaded for HBM topology; provide a snapshot JSON or FBP_DIS/FBP_DEF masks."
                    return False
                topo = ht.load_snapshot_topo(sp)
            self.hbm_topo_report = topo
            self.hbm_topo_lines = ht.format_topo_lines(topo)
            self.hbm_show_topo = True
            self.hbm_show_snippet = False
            self.hbm_scroll = 0
            self.hbm_error = ""
            summ = topo["summary"]
            if not self._hbm_vram_manual and summ.get("active_gib") in (64, 80):
                self.hbm_vram_gib = float(summ["active_gib"])
                self._hbm_vram_source = "from HBM stack topology"
            self.log("Loaded HBM stack topology: %d/%d GiB (%d/12 active FBPs)" % (
                summ["active_gib"], summ["unlock_ceiling_gib"], summ["active_fbp_count"]
            ))
            return True
        except (OSError, ValueError, json.JSONDecodeError) as e:
            self.hbm_error = "HBM topology decode failed: %s" % e
            self.log("HBM topology error: %s" % str(e).splitlines()[0][:90])
            return False

    def hbm_toggle_topo(self, snapshot_path: str = "") -> bool:
        if self.hbm_show_topo:
            self.hbm_show_topo = False
            self.hbm_scroll = 0
            return True
        return self.hbm_load_topo(snapshot_path=snapshot_path)

    def hbm_run_memtest(
        self,
        *,
        target_mode: str = "bench",
        host: str = "",
        driver_dir: str = "",
        vk_dir: str = "",
        memtest_bin: str = "",
        fetch: bool = False,
        duration: float = mr.DEFAULT_DURATION_S,
        mock_log: str = "",
        mock_nsmi: str = "",
        mock_dmesg: str = "",
        stream_cb=None,
    ) -> tuple[bool, str]:
        """Run E2E memtest_vulkan, save 0600 receipt, auto-load into HBM viewer, and refresh IFTTT verdict."""
        base_dir = (
            self.card_cfg.get("plan_local")
            or os.path.dirname(self.plan_path or self.snap_path or "")
            or os.path.join(os.path.expanduser("~"), ".cache", "cimp", "hbm-receipts")
        )
        os.makedirs(base_dir, exist_ok=True)
        ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        lbl = (self.card_label or "card").strip() or "card"
        receipt_path = os.path.join(base_dir, "%s-memtest-%s.receipt.json" % (lbl, ts))

        ver_after = str(getattr(self, "after_snap_path", "") or "").strip()
        snap_p = (
            ver_after if (ver_after and os.path.isfile(ver_after) and getattr(self, "verify_rc", None) == 0)
            else (self.snap_path or str(self.card_cfg.get("snapshot_local") or ""))
        ).strip()
        if (not snap_p or not os.path.isfile(snap_p)) and self.card_cfg.get("plan_local") and self.card_cfg.get("die_dump"):
            cand_s = os.path.join(str(self.card_cfg["plan_local"]), str(self.card_cfg["die_dump"]))
            if os.path.isfile(cand_s):
                snap_p = cand_s
        if snap_p and not os.path.isfile(snap_p):
            snap_p = ""

        bdf = str(
            self.card_cfg.get("bdf")
            or self.eff.get("bdf")
            or ((self.info or {}).get("bdf") if isinstance(getattr(self, "info", None), dict) else "")
            or ""
        ).strip()
        if not bdf and snap_p:
            try:
                with open(snap_p, "r", encoding="utf-8") as _sfh:
                    bdf = str((json.load(_sfh) or {}).get("bdf") or "").strip()
            except Exception:
                pass
        if not bdf and target_mode == "bench" and not mock_log and self.cimp is not None:
            try:
                ds = cm.probe_target_driver_state(self.cimp, self.profile, eff=self.eff, cards=self.cards)
                if isinstance(ds, dict) and ds.get("ok") and ds.get("bdf"):
                    bdf = str(ds["bdf"]).strip()
            except Exception:
                pass

        is_local = (target_mode == "local")
        is_temp = (target_mode == "bench")
        use_host = host.strip()
        ssh_cmd = None
        ssh_env = None
        if is_temp and not use_host:
            use_host = str(self.eff.get("bench_host") or "").strip()
            if use_host and hasattr(self.cimp, "bench_env"):
                try:
                    _gen, env, batch = self.cimp.bench_env(self.profile, self.eff, self.cards)
                    ssh_cmd = ["ssh"] + list(batch) + ["cimp-bench"]
                    ssh_env = dict(env)
                except Exception:
                    ssh_cmd = None
                    ssh_env = None
            elif use_host and hasattr(self.cimp, "ssh_base"):
                try:
                    ssh_cmd = list(self.cimp.ssh_base(self.eff))
                except Exception:
                    ssh_cmd = None

        try:
            res = mr.run_mem_e2e(
                card_label=lbl,
                bdf=bdf,
                local=is_local,
                host=use_host,
                temp_driver=is_temp,
                driver_dir=driver_dir,
                vk_dir=vk_dir,
                memtest_bin=memtest_bin,
                fetch=fetch,
                duration=duration,
                snapshot=snap_p,
                save_receipt=receipt_path,
                mock_log=mock_log,
                mock_nsmi=mock_nsmi,
                mock_dmesg=mock_dmesg,
                vram_gib=(self.hbm_vram_gib if (self._hbm_vram_manual and mock_log) else None),
                ssh_cmd=ssh_cmd,
                ssh_env=ssh_env,
                stream_cb=stream_cb,
            )
        except (OSError, ValueError, RuntimeError, mr.LockBusyError) as e:
            msg = "memtest_vulkan run failed: %s" % e
            self.hbm_error = msg
            self.log(msg[:90])
            return False, msg

        if not res.get("ok"):
            err_detail = str(res.get("error") or "memtest_vulkan operation failed")
            rep_fail = res.get("report")
            if isinstance(rep_fail, dict) and rep_fail.get("verdict"):
                self.hbm_report = rep_fail
                self.hbm_report_from_receipt = False
                self.hbm_report_lines = bp.format_report_lines(rep_fail)
            self.hbm_ifttt = res.get("ifttt")
            self.hbm_last_receipt_path = ""
            self.hbm_show_topo = False
            self.hbm_show_snippet = False
            self.hbm_error = err_detail
            self.hbm_scroll = 0
            ev_p = res.get("evidence_path") or ""
            msg = "memtest_vulkan FAILED: %s%s" % (
                err_detail,
                (" (evidence: %s)" % _display_path(ev_p)) if ev_p else "",
            )
            self.log(msg[:96])
            return False, msg

        saved = res.get("receipt_path") or ""
        switched_note = ""
        if not self._explicit_card_label:
            live_die = str(((res.get("report") or {}).get("card_identity") or {}).get("die_id_sha256") or "").strip().lower()
            if live_die:
                resolved_lbl, resolve_why = self._resolve_card_label_from_die(live_die)
                if resolved_lbl and resolved_lbl != self.card_label:
                    old_lbl = self.card_label
                    if saved and os.path.isfile(saved):
                        sb = os.path.basename(saved)
                        if sb.startswith(old_lbl + "-"):
                            cand_r = os.path.join(os.path.dirname(saved), resolved_lbl + "-" + sb[len(old_lbl) + 1:])
                            if not os.path.exists(cand_r):
                                try:
                                    os.replace(saved, cand_r)
                                    saved = cand_r
                                except OSError:
                                    pass
                    self._switch_active_card_label(resolved_lbl)
                    switched_note = "Auto-identified card by live HBM Die ID -> %s (die=%s, %s)" % (resolved_lbl, live_die[:12], resolve_why)
        self.hbm_last_receipt_path = saved
        if not (saved and os.path.isfile(saved) and self.hbm_open_receipt(saved)):
            self.hbm_report = res["report"]
            self.hbm_report_from_receipt = False
            self.hbm_report_lines = bp.format_report_lines(res["report"])
        if switched_note:
            self.log(switched_note)
        self.hbm_ifttt = res["ifttt"]
        self.hbm_show_topo = False
        self.hbm_show_snippet = False
        self.hbm_error = ""
        self.hbm_scroll = 0
        msg = "memtest_vulkan done: %s | IFTTT=%s (receipt: %s)" % (
            res["report"].get("verdict", "?"),
            res["ifttt"].get("code", "?"),
            _display_path(saved),
        )
        self.log(msg)
        return True, msg

    def _hbm_export_identity_conflict(self, bdf: str = "", gpu_uuid: str | None = None) -> tuple[str | None, dict]:
        """Check whether exporting the active HBM report conflicts with the selected card or target args."""
        rep = self.hbm_report or {}
        cid = rep.get("card_identity") if isinstance(rep.get("card_identity"), dict) else {}
        rep_die = str(cid.get("die_id_sha256") or "").strip().lower()
        rep_uuid = str(cid.get("gpu_uuid") or "").strip()
        rep_bdf = str(cid.get("bdf") or "").strip()
        rep_label = str(cid.get("card_label") or "").strip()
        sel_die = self._warm_start_die_id_sha256()

        # 1. Refuse whenever active capture's die_id_sha256 conflicts with the currently selected card's die
        #    (catches both different-slot and reused-slot cross-card exports).
        if rep_die and sel_die and rep_die != sel_die:
            return (
                "REFUSED: active HBM capture belongs to die=%s, which conflicts with selected card die=%s "
                "(refusing cross-card export even if sharing the same PCI slot); switch to the matching card "
                "or export via CLI."
                % (rep_die[:16], sel_die[:16]),
                {},
            )

        req_bdf_raw = str(bdf or "").strip()
        req_bdf_canon = ""
        if req_bdf_raw:
            try:
                req_bdf_canon = bp.parse_bdf(req_bdf_raw)["canonical"]
            except ValueError as e:
                return "REFUSED: %s" % e, {}

        rep_bdf_canon = ""
        if rep_bdf:
            try:
                rep_bdf_canon = bp.parse_bdf(rep_bdf)["canonical"]
            except ValueError:
                rep_bdf_canon = rep_bdf

        sel_bdf_raw = str(self.card_cfg.get("bdf") or "").strip()
        sel_bdf_canon = ""
        sel_bdf_error = ""
        if sel_bdf_raw:
            try:
                sel_bdf_canon = bp.parse_bdf(sel_bdf_raw)["canonical"]
            except ValueError as e:
                sel_bdf_canon = ""
                sel_bdf_error = str(e)

        req_uuid_raw = str(gpu_uuid or "").strip()
        req_uuid_canon = ""
        if req_uuid_raw:
            try:
                req_uuid_canon = bp.parse_gpu_uuid(req_uuid_raw)["canonical"]
            except ValueError as e:
                return "REFUSED: %s" % e, {}

        rep_uuid_canon = ""
        if rep_uuid:
            try:
                rep_uuid_canon = bp.parse_gpu_uuid(rep_uuid)["canonical"]
            except ValueError:
                rep_uuid_canon = rep_uuid

        if rep_uuid_canon and req_uuid_canon and req_uuid_canon != rep_uuid_canon:
            return (
                "REFUSED: target GPU UUID %s conflicts with saved capture GPU UUID %s; refusing cross-card export."
                % (req_uuid_canon, rep_uuid_canon),
                {},
            )

        eff_uuid = req_uuid_canon or rep_uuid_canon or None
        die_verified_match = bool(rep_die and sel_die and rep_die == sel_die)

        # Preserve UUID-bound exports across verified slot moves (UUID follows silicon, not PCI slot);
        # otherwise refuse any discrepancy between requested BDF and saved capture BDF.
        allow_uuid_slot_move = bool(
            eff_uuid is not None
            and die_verified_match
            and sel_bdf_canon
            and req_bdf_canon == sel_bdf_canon
        )
        if rep_bdf_canon and req_bdf_canon and req_bdf_canon != rep_bdf_canon and not allow_uuid_slot_move:
            return (
                "REFUSED: target PCI BDF %s conflicts with saved capture PCI BDF %s; refusing cross-card export."
                % (req_bdf_canon, rep_bdf_canon),
                {},
            )
        rep_tested_bd = str(rep.get("workload_bus_dev") or "").strip().lower()
        if rep_tested_bd and req_bdf_canon and mr._bdf_bus_dev(req_bdf_canon) != rep_tested_bd and not allow_uuid_slot_move:
            return (
                "REFUSED: target PCI BDF %s (Bus=0x%s) conflicts with workload tested Bus=0x%s; refusing cross-card export."
                % (req_bdf_canon, mr._bdf_bus_dev(req_bdf_canon), rep_tested_bd),
                {},
            )
        rep_excl_bdfs = {str(b).strip().lower() for b in (rep.get("excluded_bdfs") or []) if b}
        if req_bdf_canon and req_bdf_canon.lower() in rep_excl_bdfs:
            return (
                "REFUSED: target PCI BDF %s belongs to an explicitly unselected adapter in the workload inventory; refusing cross-card export."
                % req_bdf_canon,
                {},
            )
        rep_excl_uuids = {str(u).strip() for u in (rep.get("excluded_uuids") or []) if u}
        if eff_uuid and eff_uuid in rep_excl_uuids:
            return (
                "REFUSED: target GPU UUID %s belongs to an explicitly unselected adapter in the workload inventory; refusing cross-card export."
                % eff_uuid,
                {},
            )

        eff_bdf = req_bdf_canon or rep_bdf_canon or ""

        # 2. For an opened saved receipt (`hbm_report_from_receipt`), enforce strict slot/identity checks:
        if self.hbm_report_from_receipt:
            # Refuse conflicting selected card label unless cryptographic die ID proves same silicon.
            if (not die_verified_match) and rep_label and self.card_label and rep_label != self.card_label:
                return (
                    "REFUSED: opened HBM receipt belongs to card %r, which conflicts with selected card %r; "
                    "switch to the matching card or export via CLI."
                    % (rep_label, self.card_label),
                    {},
                )
            # Refuse conflicting selected card BDF when not a verified UUID-bound move.
            if (not die_verified_match) and rep_bdf_canon and sel_bdf_canon and sel_bdf_canon != rep_bdf_canon:
                return (
                    "REFUSED: opened HBM receipt PCI BDF %s conflicts with selected card PCI BDF %s."
                    % (rep_bdf_canon, sel_bdf_canon),
                    {},
                )
            # Before a saved capture becomes a SLOT-ONLY kit (no GPU UUID), REQUIRE verified die-ID evidence
            # AND confirm the card has NOT moved PCI slots (even when die matches, exporting the old slot
            # would target whichever card now occupies that slot!).
            if eff_uuid is None:
                if not rep_die:
                    return (
                        "REFUSED: opened HBM receipt has neither GPU UUID nor die_id_sha256 to verify the "
                        "card occupying slot %s; refusing slot-only export (use CLI `--gpu-uuid`)."
                        % (eff_bdf or "(none)"),
                        {},
                    )
                if not die_verified_match:
                    return (
                        "REFUSED: opened HBM receipt (die=%s) has no GPU UUID and no matching snapshot is "
                        "loaded for selected card %r; load the matching card snapshot to confirm silicon "
                        "identity before exporting a slot-only kit (or export via CLI with `--gpu-uuid`)."
                        % (rep_die[:16], self.card_label or "(none)"),
                        {},
                    )
                if sel_bdf_error:
                    return (
                        "REFUSED: selected card current PCI BDF %r is invalid (%s); cannot verify current slot "
                        "for slot-only export from a saved capture (fix the card PCI BDF or export via CLI with `--gpu-uuid`)."
                        % (sel_bdf_raw, sel_bdf_error),
                        {},
                    )
                if not sel_bdf_canon:
                    return (
                        "REFUSED: selected card has no current PCI BDF configured; refusing slot-only export from a "
                        "saved capture without a verified current slot (configure the card PCI BDF, export via CLI "
                        "with `--gpu-uuid`, or re-capture in the current slot).",
                        {},
                    )
                if rep_bdf_canon and rep_bdf_canon != sel_bdf_canon:
                    return (
                        "REFUSED: saved capture PCI BDF %s disagrees with selected current PCI BDF %s and "
                        "no GPU UUID is present; refusing slot-only export so the kit cannot match a different "
                        "card occupying %s (export via CLI with `--gpu-uuid` or re-capture in the current slot)."
                        % (rep_bdf_canon, sel_bdf_canon, rep_bdf_canon),
                        {},
                    )
                if req_bdf_canon and req_bdf_canon != sel_bdf_canon:
                    return (
                        "REFUSED: requested slot-only PCI BDF %s disagrees with selected current PCI BDF %s."
                        % (req_bdf_canon, sel_bdf_canon),
                        {},
                    )

        # Preserve the receipt's own label; never stamp a different selected card's label onto an opened receipt.
        eff_label = rep_label if (self.hbm_report_from_receipt or rep_label) else self.card_label
        return None, {
            "bdf": eff_bdf,
            "gpu_uuid": eff_uuid,
            "card_label": eff_label or None,
        }

    def hbm_export_kit(
        self,
        export_dir: str,
        bdf: str = "",
        allow_large_blacklist: bool = False,
        gpu_uuid: str | None = None,
    ) -> tuple[bool, str]:
        if not self.hbm_report:
            msg = "REFUSED: load a memtest log ([L]), open a receipt ([O]), or add a hex offset ([A]) before exporting."
            self.hbm_error = msg
            self.log(msg)
            return False, msg
        conflict_msg, resolved_id = self._hbm_export_identity_conflict(bdf=bdf, gpu_uuid=gpu_uuid)
        if conflict_msg:
            self.hbm_error = conflict_msg
            self.hbm_export_info = None
            self.log("HBM export " + conflict_msg[:90])
            return False, conflict_msg
        out_dir = os.path.abspath(os.path.expanduser(str(export_dir or "").strip()))
        try:
            res = bp.export_retirement_kit(
                self.hbm_report,
                export_dir=out_dir,
                bdf=resolved_id["bdf"],
                gpu_uuid=resolved_id["gpu_uuid"],
                card_label=resolved_id["card_label"],
                allow_large_blacklist=allow_large_blacklist,
            )
        except (ValueError, OSError) as e:
            msg = str(e)
            self.hbm_error = msg
            self.hbm_export_info = None
            self.log("HBM export REFUSED: %s" % msg.splitlines()[0][:90])
            return False, msg
        self.hbm_export_info = res
        self.hbm_error = ""
        target_tag = ("UUID %s" % res["gpu_uuid"]) if res.get("gpu_uuid") else ("BDF %s" % (res.get("bdf") or "?"))
        msg = "Exported retirement kit (%d 64KiB page(s), %s) -> %s" % (
            res["retired_page_count_64k"], target_tag, _display_path(res["export_dir"]))
        self.log(msg)
        return True, msg


# ------------------------------------------------------------------ factored UI tick (testable)

def _ui_tick(st: UIState, poll_live: bool | None = None, on_beep=None) -> None:
    """One refresh tick: updates Watch and auto-advances Stage 4 -> 5 ONLY on a live session Goldilocks hold."""
    if getattr(st, "demo_mode", False):
        dc = getattr(st, "demo_controller", None)
        if dc is not None and hasattr(dc, "tick"):
            dc.tick()
        st.refresh_watch(poll_live=False)
        return
    eff_poll_live = poll_live
    if st._live_temp_blocked_by_hold() or (
        (st.watch_snap.get("phase") or ("", ""))[0] == "HOLD"
        and not st._watch_snap_is_stale_pre_cycle()
    ):
        eff_poll_live = False
    st.refresh_watch(poll_live=eff_poll_live)
    active_dir, hold_since = st._active_session_run_dir()
    if (
        st.stage == 4
        and active_dir
        and not st._auto_advanced_hold
        and is_goldilocks_hold(st.watch_snap, run_dir=active_dir, session_start_t=hold_since)
    ):
        st._auto_advanced_hold = True
        st.goldilocks_seen = True
        st.done_stages.add(4)
        if on_beep:
            on_beep()
        st.stage = 5
        st.brief_scroll = 0
        st._invalidate_preburn()  # an earlier check says nothing about this hold
        st.log("GOLDILOCKS HIT! Auto-advancing to Stage 5 & verifying options/controller/brief...")
        if not st.hunt_alive() and not st.detached_hunt_active():
            st.run_preburn_verification()


# ------------------------------------------------------------------ Stage 6 / 5 / 7 direct TTY screens

def _flush_tty() -> None:
    try:
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (termios.error, OSError, ValueError):
        pass


def _flush_modal_input() -> None:
    """Flush curses and TTY typeahead before sensitive Stage 7 confirmation modals."""
    try:
        curses.flushinp()
    except (curses.error, AttributeError):
        pass
    _flush_tty()


def _stage6_plan_allows_burn_all(st: UIState) -> tuple[bool, str]:
    """Return (True, '') when the locked Stage 6 plan has pending FF records or column writes (Green, Yellow, Red, or combined)."""
    brief_src = st.preburn_brief or st.prehunt_brief or {}
    n_ff = len(brief_src.get("records") or ())
    n_col = len(brief_src.get("column_writes") or ())
    if (n_ff + n_col) == 0 and st.plan_path and os.path.isfile(st.plan_path):
        try:
            with open(st.plan_path, encoding="utf-8") as _pf:
                _pd = json.load(_pf)
            if isinstance(_pd, dict):
                n_ff = len(_pd.get("records") or ())
                n_col = len(_pd.get("column_writes") or ())
        except (OSError, ValueError):
            pass
    if (n_ff + n_col) == 0:
        return False, "REFUSED: [A] BurnAll has 0 pending FF records or column writes in the locked plan."
    return True, ""


def run_interactive_burn_screen(
    st: UIState,
    test_row_only: bool = False,
    burn_all: bool = False,
    burn_all_confirmed: bool = False,
) -> int:
    """Print crisp ANSI checklist and hand the real TTY directly to `cimp burn run` (--step default, or continuous BurnAll)."""
    if burn_all and test_row_only:
        msg = "REFUSED: burn_all and test_row_only are mutually exclusive."
        print(msg)
        st.log(msg)
        return vb.RC_REFUSED
    if burn_all and not burn_all_confirmed:
        msg = "REFUSED: Stage 6 BurnAll requires explicit BURN ALL confirmation."
        print(msg)
        st.log(msg)
        return vb.RC_REFUSED
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("REFUSED: Stage 6 interactive burn requires a real TTY.")
        return vb.RC_REFUSED
    ok, why = st.preburn_ready_for_stage6()
    if not ok:
        msg = why if why.startswith("REFUSED:") else ("REFUSED: %s" % why)
        print(msg)
        st.log(msg)
        return vb.RC_REFUSED
    ok_v, why_v = st._check_verify_not_owed()
    if not ok_v:
        print(why_v)
        st.log(why_v)
        return vb.RC_REFUSED
    ok_pp, why_pp = st._check_partial_pending_not_owed()
    if not ok_pp:
        print(why_pp)
        st.log(why_pp)
        return vb.RC_REFUSED
    ok_s, why_s = st._check_not_suspect()
    if not ok_s:
        print(why_s)
        st.log(why_s)
        return vb.RC_REFUSED
    ok_mf, why_mf = st._check_media_functional_not_owed()
    if not ok_mf:
        print(why_mf)
        st.log(why_mf)
        return vb.RC_REFUSED
    ok_abp, why_abp = st._check_plan_not_abandoned()
    if not ok_abp:
        print(why_abp)
        st.log(why_abp)
        return vb.RC_REFUSED
    ok_gate, why_gate, gate = st._enforce_bench_gate(
        action="burn",
        allow_cached=False,
        require_reach=True,
        check_owed=True,
        check_armed=True,
        check_verify=True,
        check_suspect=True,
        check_replan=True,
        check_extended=True,
        plan_sha=st.plan_sha,
        snap_sha=st.snap_sha,
        snap_path=st.snap_path,
    )
    if not ok_gate:
        print(why_gate)
        st.log(why_gate)
        return vb.RC_REFUSED
    eff_live = gate.get("eff_live") or st.eff
    live_macs = gate.get("live_macs") or []
    blocked, why_b = st.persisted_boot_blocked(cfg=eff_live, live_macs=live_macs)
    if blocked:
        print(why_b)
        st.log(why_b)
        return vb.RC_REFUSED

    st._used_direct_tty = True
    st.last_cycle_cleared_arm_check = False
    st.suspect_acked = False
    st.last_clean_refusal_rc = None
    st.last_burn_rc_for_verify = None
    st.last_burn_is_legacy_unknown = False
    st.burn_rc = None
    st.burn_note = ""
    st.pending_burn_lock_hint = ""
    st._clear_last_burn_record()
    st.clear_verify_receipt()
    try:
        _invalidate_verified_post_burn_snapshot(st, reason="new_burn_started", raise_on_error=True)
    except Exception as exc:
        st.log("REFUSED: failed to invalidate prior verified post-burn diagnostic record before burn (%s)" % exc)
        return vb.RC_REFUSED

    bold = "\033[1m"
    cyan = "\033[36;1m"
    green = "\033[32;1m"
    yellow = "\033[33;1m"
    red = "\033[31;1m"
    dim = "\033[2m"
    rst = "\033[0m"

    ext_groups = st.allowed_optin_groups(require_preburn_brief=True)
    ext_ordered = cb._ordered_extended_groups(ext_groups)
    mko_burn = st.selected_media_keep_off(require_preburn_brief=True)
    ms_burn = st.selected_media_sweep_path(require_preburn_brief=True)

    print("\033[2J\033[H", end="")
    print(cyan + "=" * 78 + rst)
    _s6_mode = "BURN ALL (--no-step)" if burn_all else ("TEST ROW 1 ONLY" if test_row_only else "STEP-BY-STEP GO <row>")
    print(bold + ("  CiMP AIO  |  STAGE 6: INTERACTIVE OTP FUSE BURN (%s)" % _s6_mode) + rst)
    print(cyan + "=" * 78 + rst)
    print("  Profile:     %s   Card: %s   Bench: %s" % (st.profile, st.card_label, st.eff.get("bench_host")))
    print("  Repo HEAD:   %s" % st.repo_head)
    print("  Plan SHA:    %s" % st.plan_sha)
    print("  Snap SHA:    %s" % st.snap_sha)
    if ext_ordered:
        if mko_burn or ms_burn:
            ms_bn = os.path.basename(ms_burn) if ms_burn else "<sweep>"
            ms_meta = st._plan_file_media_sweep() if hasattr(st, "_plan_file_media_sweep") else {}
            ms_mode = str((ms_meta or {}).get("mode") or "").strip()
            mode_tag = ""
            if ms_mode == "owner_attestation":
                mode_tag = " [mode=owner_attestation: owner attestation, NOT a parsed probe log]"
            elif ms_mode == "log":
                mode_tag = " [mode=log: parsed probe log]"
            elif ms_mode:
                mode_tag = " [mode=%s]" % ms_mode
            print(yellow + "  Opt-in Ext:  %s (--allow-group)  media_keep_off: set from sweep %s (values not shown; the record words below encode them)%s" % (
                ", ".join(ext_ordered), ms_bn, mode_tag) + rst)
        else:
            print(yellow + "  Opt-in Ext:  %s (--allow-group)" % ", ".join(ext_ordered) + rst)
    red_ordered = cb._ordered_red_groups(ext_groups)
    if red_ordered:
        print(red + "  RED Tier:    %s (--allow-group)" % ", ".join(red_ordered) + rst)
    if st.preburn_paths:
        print("  Brief:       %s" % st.preburn_paths[1])
    print(dim + "-" * 78 + rst)

    brief_src = st.preburn_brief or st.prehunt_brief or {}
    col_ws = brief_src.get("column_writes") or []
    recs = brief_src.get("records") or []
    pre_recs = [r for r in recs if not vb._is_pure_red_ff(r)]
    red_recs = [r for r in recs if vb._is_pure_red_ff(r)]
    ff_num = 0
    if pre_recs:
        print(bold + "  Planned Green/Yellow FF records (%d; burn first, row 1 is TEST ROW):" % len(pre_recs) + rst)
        for r in pre_recs:
            tag = (yellow + "  <-- TEST ROW (verify read-back before row 2)" + rst) if ff_num == 0 else ""
            ff_num += 1
            print("    %2d. [ ] row %3d  %s  c%d b%2d  %s -> %s  %s%s" % (
                ff_num, r["row"], r["record"], r["chain"], r["block"],
                r["old"], r["new"], ",".join(r["fields"]), tag))
    if col_ws:
        print(red + "  Planned one-shot column writes (%d; delta-only, irreversible, ECC before remap):" % len(col_ws) + rst)
        for i, cw in enumerate(col_ws):
            print("    C%d. [ ] row %3d  bit %2d  wdata=%s  %s -> %s  %s (%s)" % (
                i + 1, cw["row"], cw["bit"], cw["delta_mask"], cw["before"], cw["after"],
                cw.get("field") or cw.get("name") or cw["group"], cw["group"]))
    if red_recs:
        red_hdr = "  Planned Red FF records (%d; burn last, DEVIDA dead last%s):" % (
            len(red_recs), "; row 1 is TEST ROW" if ff_num == 0 else ""
        )
        print(red + red_hdr + rst)
        for r in red_recs:
            tag = (yellow + "  <-- TEST ROW (verify read-back before row 2)" + rst) if ff_num == 0 else ""
            ff_num += 1
            print("    %2d. [ ] row %3d  %s  c%d b%2d  %s -> %s  %s%s" % (
                ff_num, r["row"], r["record"], r["chain"], r["block"],
                r["old"], r["new"], ",".join(r["fields"]), tag))
    print(dim + "-" * 78 + rst)
    print(yellow + "  SAFETY: vfi_burn.py now owns this terminal directly under /run/lock/vfi-pico.lock." + rst)
    if test_row_only and not recs and col_ws:
        msg_tr = "REFUSED: [X] TestRow1 is not supported on column-write-only plans (burning half a column pair leaves rows asymmetric)."
        print(msg_tr)
        st.log(msg_tr)
        return vb.RC_REFUSED
    if burn_all:
        ok_ba, why_ba = _stage6_plan_allows_burn_all(st)
        if not ok_ba:
            msg_ba = why_ba or "REFUSED: [A] BurnAll requires a valid locked plan."
            print(msg_ba)
            st.log(msg_ba)
            return vb.RC_REFUSED
    all_rows = [r["row"] for r in pre_recs] + [cw["row"] for cw in col_ws] + [r["row"] for r in red_recs]
    if test_row_only and recs:
        all_rows = [recs[0]["row"]]
    if burn_all:
        n_target = len(all_rows)
        _tiers = []
        _pgs = list((st.preburn_brief or st.prehunt_brief or {}).get("groups") or ())
        if any(g in cp.PROVEN_GROUPS for g in _pgs):
            _tiers.append("Green")
        if any(g in cp.EXTENDED_GROUPS for g in _pgs):
            _tiers.append("Yellow")
        if any(g in cp.RED_GROUPS for g in _pgs) or col_ws:
            _tiers.append("Red")
        _tier_lbl = "+".join(_tiers) if _tiers else "locked plan"
        print(yellow + ("  MODE: BURN ALL (continuous %s; vfi_burn checks read-back & controller health after every row)." % _tier_lbl) + rst)
        if n_target:
            print("  Exact word to type on vfi_burn TTY:  BURN %d   (one-time pre-arm confirm; no per-row GO prompts; Ctrl-C stops cleanly).\n" % n_target)
        else:
            print("  Type BURN <n> once on the vfi_burn TTY to arm and burn all rows continuously.\n")
    elif all_rows:
        n_target = 1 if test_row_only else len(all_rows)
        r_first = all_rows[0]
        r_last = all_rows[0] if test_row_only else all_rows[-1]
        go_hint = ("GO %d" % r_first) if r_first == r_last else ("GO %d .. GO %d" % (r_first, r_last))
        print("  Exact words to type:  BURN %d   then   %s   (typos re-prompt; STOP or Ctrl-C stops cleanly).\n" % (
            n_target, go_hint))
    else:
        print("  Type BURN <n> and GO <row> for each row yourself. STOP or Ctrl-C stops cleanly between rows.\n")

    st._disable_live_temp()
    try:
        cur_bid = read_bench_boot_id(st.cimp, st.profile, st.eff, st.cards, st.session_sshpass)
        st._note_boot_id(cur_bid)
    except KeyboardInterrupt:
        print(yellow + "  BURN CANCELLED before touching bench (Ctrl-C); hold unchanged." + rst)
        st.log("Burn cancelled before touching bench (Ctrl-C); hold unchanged.")
        return vb.RC_REFUSED

    argv = [
        "run", "--card", st.card_label, "--plan", st.plan_path, "--snapshot", st.snap_path,
        "--plan-sha256", st.plan_sha, "--snapshot-sha256", st.snap_sha,
        "--no-step" if burn_all else "--step",
    ]
    if not st.plan_synced:
        argv.append("--sync-plan")
    if test_row_only:
        argv.append("--test-row-only")
    for g in ext_groups:
        argv.extend(["--allow-group", g])
    if mko_burn.get("nvdec") is not None:
        argv.extend(["--media-keep-off-nvdec", str(mko_burn["nvdec"])])
    if mko_burn.get("nvjpg_ofa") is not None:
        argv.extend(["--media-keep-off-nvjpg-ofa", str(mko_burn["nvjpg_ofa"])])
    if ms_burn:
        argv.extend(["--media-sweep", ms_burn])
    args = cb.build_parser().parse_args(argv)
    args.profile = st.profile
    if burn_all and burn_all_confirmed:
        args._ui_burn_all_confirmed = True
    _jbase = st.hunt_log_dir if (st.hunt_log_dir and os.path.isdir(st.hunt_log_dir)) else st.cimp.profile_dir(st.profile)
    args.rc4_journal_out = os.path.join(_jbase, "burn-rc4-journal-%s-%d.jsonl" % (time.strftime("%Y%m%dT%H%M%S"), os.getpid()))
    args.rc4_journal_path = ""

    st._disable_live_temp()

    _flush_tty()
    caught_exc = False
    err_msg = ""
    try:
        with cb._preserve_tty_termios():
            rc = cb.cmd_run(st.cimp, args)
    except SystemExit as e:
        caught_exc = True
        err_msg = str(e).strip()
        rc = vb.RC_REFUSED
    except KeyboardInterrupt:
        caught_exc = True
        err_msg = "interrupted by Ctrl-C"
        rc = vb.RC_ABORTED
    except (subprocess.TimeoutExpired, OSError) as e:
        caught_exc = True
        err_msg = str(e).strip()
        rc = vb.RC_FAULT
    _flush_tty()

    def _safe_print(*_pa, **_pkw) -> None:
        try:
            print(*_pa, **_pkw)
        except OSError:
            pass

    bs_after = _load_burnstate_safe(st.cimp, st.profile, st.card_label, cfg=eff_live, live_macs=live_macs)
    armed_after = str(bs_after.get("armed_boot_id") or "").strip()

    if not armed_after and (rc == vb.RC_REFUSED or caught_exc):
        rc = vb.RC_REFUSED
        if caught_exc and err_msg == "interrupted by Ctrl-C":
            detail = "Burn cancelled before touching bench (Ctrl-C); hold unchanged."
            _safe_print("\n" + cyan + "=" * 78 + rst)
            _safe_print(yellow + "  %s" % detail + rst)
            _safe_print(cyan + "=" * 78 + rst)
            st.log(detail)
        else:
            detail = err_msg or "Burn refused before touching bench; hold unchanged."
            _safe_print("\n" + cyan + "=" * 78 + rst)
            _safe_print(red + "  BURN REFUSED: %s" % detail + rst)
            _safe_print(cyan + "=" * 78 + rst)
            st.log(
                "Burn refused before touching bench; hold unchanged."
                if not err_msg
                else "Burn refused before touching bench; hold unchanged (%s)." % err_msg.splitlines()[0][:80]
            )
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return vb.RC_REFUSED

    burn_err_line = ""
    if caught_exc and err_msg == "interrupted by Ctrl-C":
        rc = 130
    elif caught_exc and rc != vb.RC_ABORTED and err_msg:
        burn_err_line = red + "  BURN ERROR: %s" % err_msg + rst

    st.burn_rc = rc
    if armed_after and not _is_bad_sentinel_bid(armed_after):
        st.burn_boot_id = armed_after
    elif cur_bid:
        st.burn_boot_id = cur_bid
    elif armed_after:
        st.burn_boot_id = armed_after
    st.window_consumed = True
    st.window_consumed_by = "burn"
    st.require_cold_cycle = True
    st.cold_cycled = False
    st.cycle_boot_id = ""
    st._invalidate_preburn()
    st.clear_verify_receipt()
    try:
        _invalidate_verified_post_burn_snapshot(st, reason="burn_executed")
    except Exception:
        pass

    vr_existing = bs_after.get("verify_required") if isinstance(bs_after.get("verify_required"), dict) else None
    outcome_rc = rc
    if vr_existing and isinstance(vr_existing.get("rc"), int) and not isinstance(vr_existing.get("rc"), bool):
        if not _is_clean_partial_burn_rc(vr_existing["rc"]):
            outcome_rc = vr_existing["rc"]
    persist_err_msg = ""
    if _burn_rc_requires_verify(outcome_rc):
        st.last_burn_rc_for_verify = outcome_rc
        outcome_bid = st.burn_boot_id if (st.burn_boot_id and not _is_bad_sentinel_bid(st.burn_boot_id)) else (cur_bid or "")
        try:
            with _bench_locked(st.cimp, st.profile, cfg=eff_live, live_macs=live_macs):
                _call_with_supported_kwargs(
                    cp.record_burn_outcome,
                    st.cimp, st.profile, st.card_label, outcome_bid, outcome_rc,
                    plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
                    plan_path=str(st.plan_path or ""), snapshot_path=str(st.snap_path or ""),
                    cfg=eff_live, live_macs=live_macs,
                )
        except (SystemExit, ValueError, OSError) as e:
            st.verify_persist_failed = True
            persist_err_msg = (
                "ERROR: could not persist verify-owed state (%s); do not continue! %s"
                % (e, cp.burn_fault_note(outcome_rc) or "Run Stage 7 [C] then [V].")
            )
            _safe_print(red + bold + "  " + persist_err_msg + rst)
            st.log(persist_err_msg)
        st._get_verify_required()

    if burn_err_line:
        _safe_print(burn_err_line)
    _safe_print("\n" + cyan + "=" * 78 + rst)
    pp_epi = st._get_partial_pending()
    if pp_epi:
        st.burn_note = "BURN STOPPED (rc=%d). %s" % (rc, cp.format_partial_pending_warning(pp_epi[0]))
        _safe_print(red + bold + "  " + st.burn_note + rst)
    elif rc == vb.RC_OK and test_row_only:
        st.burn_note = "TEST ROW BURNED (rc=0). Inspect read-back; cold-cycle before remaining rows."
        _safe_print(yellow + "  " + st.burn_note + rst)
    elif rc == vb.RC_OK:
        st.done_stages.add(6)
        st.burn_note = "BURN COMPLETE (rc=0). Cold power cycle required before verification (Stage 7)."
        _safe_print(green + "  " + st.burn_note + rst)
    elif rc == vb.RC_REFUSED:
        st.burn_note = "Refused before arming (rc=1; nothing was programmed); cold-cycle via Stage 7 [C] if marked armed."
        _safe_print(red + "  " + st.burn_note + rst)
    elif rc == vb.RC_PARTIAL:
        st.burn_note = "PARTIAL BURN (rc=6). Inspect read-back/journal; cold cycle required before verify."
        _safe_print(yellow + "  " + st.burn_note + rst)
    elif rc == vb.RC_ABORTED:
        verify_recorded = bool(st._verify_owed())
        if armed_after or verify_recorded:
            st.burn_note = (
                "STOPPED CLEANLY / ABORTED (rc=2, CONSERVATIVE ARMED HOLD, verify owed, no fault) -> "
                "run Stage 7 [C] then [V] to verify partial progress"
            )
            _safe_print(yellow + "  BURN STOPPED CLEANLY (rc=2): operator cancelled at BURN N or stopped at GO <row>." + rst)
            _safe_print(
                red + bold
                + "  CONSERVATIVE ARMED HOLD: treat the controller as armed until [C] cold-cycles the bench (do not touch the card)."
                + rst
            )
            _safe_print(
                yellow
                + "  Burnstate conservatively recorded armed + cold verify owed (rc=2 covers both pre-arm cancel and mid-burn stop)."
                + rst
            )
            _safe_print("  NO HARDWARE FAULT. Any rows reported 'burned' above passed in-session read-back;")
            _safe_print("  only cold verify ([V]) confirms them on silicon; remaining rows were NOT touched.")
            _safe_print("  Next: press Enter -> Stage 7 [C] Cold Power Cycle -> [V] Verify to see exact rows on silicon.")
        else:
            st.burn_note = "STOPPED CLEANLY / ABORTED (rc=2, no fault, burnstate clear) -> verify via Stage 7 [C] then [V] if unsure"
            _safe_print(yellow + "  BURN STOPPED CLEANLY (rc=2): operator cancelled at BURN N or stopped at GO <row> (no armed/verify marker recorded)." + rst)
            _safe_print("  NO HARDWARE FAULT. Any rows reported 'burned' above passed in-session read-back;")
            _safe_print("  only cold verify ([V]) confirms them on silicon; remaining rows were NOT touched.")
            _safe_print("  Next: press Enter -> Stage 7 [C] Cold Power Cycle -> [V] Verify to see exact rows on silicon.")
    elif rc == vb.RC_WINDOW:
        st.burn_note = "WINDOW CLOSED / NOT READY (rc=4; nothing programmed). Cold-cycle via Stage 7 [C], then hunt a fresh window in Stage 4."
        _safe_print(red + "  " + st.burn_note + rst)
        try:
            rc4_bid = st.burn_boot_id if (st.burn_boot_id and not _is_bad_sentinel_bid(st.burn_boot_id)) else (cur_bid or "")
            rc4_jpath = str(getattr(args, "rc4_journal_path", "") or "").strip()
            ok_vc, msg_vc = st.record_rc4_closed_window(
                burn_boot_id=rc4_bid,
                journal_path=rc4_jpath,
                plan_sha=st.plan_sha,
                snap_sha=st.snap_sha,
            )
            if ok_vc and msg_vc:
                _safe_print(yellow + "  " + msg_vc + rst)
                st.log(msg_vc)
            elif msg_vc:
                _safe_print(dim + "  " + msg_vc + rst)
                st.log(msg_vc)
        except Exception as e:
            st.log("Skipped rc=4 floor update (%s)." % e)
    elif rc == vb.RC_WRONG_CARD:
        st.burn_note = (
            "WRONG CARD detected (rc=5; nothing programmed): "
            "cold-cycle via Stage 7 [C], then verify physical card / load matching snapshot in Stage 1."
        )
        _safe_print(red + "  " + st.burn_note + rst)
    elif cp.burn_fault_note(rc):
        st.burn_note = cp.burn_fault_note(rc)
        _safe_print(red + "  " + st.burn_note + rst)
        _safe_print(red + bold + "  CONTROLLER MAY STILL BE ARMED; DO NOT TOUCH THE CARD! Leave the power on for now, even if the" + rst)
        _safe_print(red + bold + "  burner above says to cold-boot: a cold boot applies a half-written row for good." + rst)
    else:
        st.burn_note = "BURN STOPPED/FAULT (rc=%d). Cold cycle required before retrying or verifying." % rc
        _safe_print(red + "  " + st.burn_note + rst)
    if persist_err_msg:
        _safe_print(red + bold + "  " + persist_err_msg + rst)
    _safe_print(cyan + "=" * 78 + rst)
    st._save_last_burn()
    st.log(st.burn_note)
    if persist_err_msg:
        st.log(persist_err_msg)
    try:
        input("\nPress Enter to return to CiMP AIO UI... ")
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    return rc


def run_interactive_arm_check_screen(st: UIState) -> int:
    """Suspend curses and run non-destructive `cimp burn arm-check`. Consumes this held window (B2)."""
    ok_pf, why_pf = st._check_local_bench_preflight(check_extended=True)
    if not ok_pf:
        print(why_pf)
        st.log(why_pf)
        return vb.RC_REFUSED
    if st.hunt_alive():
        st.log("REFUSED: hunt is running; cannot arm-check.")
        return vb.RC_REFUSED
    if st._controller_lock_busy():
        st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
        return vb.RC_REFUSED
    if not st.plan_path or not st.snap_path:
        st.log("REFUSED: lock plan and snapshot in Stage 3 before arm-check.")
        return vb.RC_REFUSED
    if st.window_consumed:
        st.log(st._no_cold_advice("REFUSED: held window was already consumed; cold-cycle (Stage 7 [C]) and hunt a fresh hold."))
        return vb.RC_REFUSED
    if st.require_cold_cycle:
        st.log(st._no_cold_advice("REFUSED: cold power cycle required (Stage 7 [C]) before arm-check."))
        return vb.RC_REFUSED
    ok_abp, why_abp = st._check_plan_not_abandoned()
    if not ok_abp:
        st.log(why_abp)
        return vb.RC_REFUSED
    ok_v, why_v = st._check_verify_not_owed()
    if not ok_v:
        st.log(why_v)
        return vb.RC_REFUSED
    ok_s, why_s = st._check_not_suspect()
    if not ok_s:
        st.log(why_s)
        return vb.RC_REFUSED
    ok_pp, why_pp = st._check_partial_pending_not_owed()
    if not ok_pp:
        st.log(why_pp)
        return vb.RC_REFUSED
    ok_mf, why_mf = st._check_media_functional_not_owed()
    if not ok_mf:
        st.log(why_mf)
        return vb.RC_REFUSED
    ok_lk, why_lk = st._check_plan_lock_current()
    if not ok_lk:
        st.log(why_lk + " before arm-check.")
        return vb.RC_REFUSED
    ok_gate, why_gate, gate = st._enforce_bench_gate(
        action="arm-check",
        allow_cached=False,
        require_reach=True,
        check_owed=True,
        check_armed=True,
        check_verify=True,
        check_suspect=True,
        check_replan=True,
        check_extended=True,
        check_media_owed=True,
        plan_sha=st.plan_sha,
        snap_sha=st.snap_sha,
        snap_path=st.snap_path,
    )
    if not ok_gate:
        print(why_gate)
        st.log(why_gate)
        return vb.RC_REFUSED
    eff_live = gate.get("eff_live") or st.eff
    live_macs = gate.get("live_macs") or []
    blocked, why_b = st.persisted_boot_blocked(cfg=eff_live, live_macs=live_macs)
    if blocked:
        st.log(why_b)
        return vb.RC_REFUSED
    st._used_direct_tty = True
    st.last_cycle_cleared_arm_check = False
    st.clear_verify_receipt()
    print("\033[2J\033[H", end="")
    print("=== CiMP AIO: Non-Destructive Silicon arm-check (PROGRAM/FUSEWDATA blocked) ===")
    print("Note: arm-check arms the controller and consumes this hold window.")
    print("After arm-check, cold-cycle (Stage 7 [C]) and hunt a fresh hold before burning.\n")

    st._disable_live_temp()
    try:
        cur_bid = read_bench_boot_id(st.cimp, st.profile, st.eff, st.cards, st.session_sshpass)
        st._note_boot_id(cur_bid)
    except KeyboardInterrupt:
        print("ARM-CHECK CANCELLED before starting (Ctrl-C); hold unchanged.")
        st.log("arm-check cancelled before starting (Ctrl-C); hold unchanged.")
        return vb.RC_REFUSED

    ext_groups = st.allowed_optin_groups(require_preburn_brief=False)
    mko_arm = st.selected_media_keep_off(require_preburn_brief=False)
    ms_arm = st.selected_media_sweep_path(require_preburn_brief=False)
    argv = [
        "arm-check", "--card", st.card_label, "--plan", st.plan_path, "--snapshot", st.snap_path,
        "--plan-sha256", st.plan_sha, "--snapshot-sha256", st.snap_sha, "--sync-plan",
    ]
    for g in ext_groups:
        argv.extend(["--allow-group", g])
    if mko_arm.get("nvdec") is not None:
        argv.extend(["--media-keep-off-nvdec", str(mko_arm["nvdec"])])
    if mko_arm.get("nvjpg_ofa") is not None:
        argv.extend(["--media-keep-off-nvjpg-ofa", str(mko_arm["nvjpg_ofa"])])
    if ms_arm:
        argv.extend(["--media-sweep", ms_arm])
    args = cb.build_parser().parse_args(argv)
    args.profile = st.profile
    st._disable_live_temp()

    _flush_tty()
    caught_exc = False
    err_msg = ""
    try:
        with cb._preserve_tty_termios():
            rc = cb.cmd_arm_check(st.cimp, args)
    except SystemExit as e:
        caught_exc = True
        err_msg = str(e).strip()
        rc = vb.RC_REFUSED
    except KeyboardInterrupt:
        caught_exc = True
        err_msg = "interrupted by Ctrl-C"
        rc = vb.RC_ABORTED
    except (subprocess.TimeoutExpired, OSError) as e:
        caught_exc = True
        err_msg = str(e).strip()
        rc = vb.RC_FAULT
    _flush_tty()

    bs_after = _load_burnstate_safe(st.cimp, st.profile, st.card_label, cfg=eff_live, live_macs=live_macs)
    armed_after = str(bs_after.get("armed_boot_id") or "").strip()

    if not armed_after and (rc == vb.RC_REFUSED or caught_exc):
        rc = vb.RC_REFUSED
        detail = err_msg or "arm-check refused before touching bench; hold unchanged."
        print("ARM-CHECK REFUSED: %s" % detail)
        st.log(
            "arm-check refused before touching bench; hold unchanged."
            if not err_msg
            else "arm-check refused before touching bench; hold unchanged (%s)." % err_msg.splitlines()[0][:80]
        )
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return vb.RC_REFUSED

    if caught_exc and rc == vb.RC_ABORTED:
        print("\nARM-CHECK INTERRUPTED (Ctrl-C): controller may be armed; cold-cycle before burning.")
    elif caught_exc and err_msg:
        print("ARM-CHECK ERROR: %s" % err_msg)

    st.window_consumed = True
    st.window_consumed_by = "arm-check"
    st.require_cold_cycle = True
    st.cold_cycled = False
    st.cycle_boot_id = ""
    st.burn_rc = None
    st.last_clean_refusal_rc = None
    if armed_after and not _is_bad_sentinel_bid(armed_after):
        st.burn_boot_id = armed_after
    elif cur_bid:
        st.burn_boot_id = cur_bid
    elif armed_after:
        st.burn_boot_id = armed_after
    st._invalidate_preburn()
    st.clear_verify_receipt()
    st.arm_check_ok = (rc == vb.RC_OK)
    if rc == vb.RC_REFUSED:
        msg = "Refused before arming (rc=1; nothing was programmed); cold-cycle via Stage 7 [C] if marked armed."
        print(msg)
        st.log(msg)
    else:
        msg = "arm-check %s (rc=%d); window consumed -> cold-boot before burning." % ("PASS" if rc == vb.RC_OK else "FAILED", rc)
        st.log(msg)
    try:
        input("\nPress Enter to return to CiMP AIO UI... ")
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    return rc


def run_cold_ipmi_cycle_screen(st: UIState) -> bool:
    """Suspend curses and run a real cold power cycle via tools/runner/cycle.sh + boot_id verification."""
    ok_pf, why_pf = st._check_local_bench_preflight(check_extended=True, for_cycle=True)
    if not ok_pf:
        print(why_pf)
        st.log(why_pf)
        return False
    if st.hunt_alive():
        st.log("REFUSED: hunt is running; stop hunt before cold power cycle.")
        return False
    if st._controller_lock_busy():
        st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
        return False
    st._used_direct_tty = True
    print("\033[2J\033[H", end="")
    print("=== CiMP AIO: Cold Power Cycle (Normal Boot, No Glitch) ===\n")
    try:
        ok_lk, why_lk = probe_bench_locks_free(st.cimp, st.profile, st.eff, st.cards, st.session_sshpass)
    except KeyboardInterrupt:
        st.log("Cold power cycle cancelled (Ctrl-C).")
        return False
    armed_unreachable = False
    if not ok_lk:
        ssh_unreach = ("rc=255" in why_lk or "probe failed" in why_lk or "ssh unreachable" in why_lk.lower())
        # Same rule as `./cimp cycle`: only a persisted, valid armed marker unlocks the cached-NIC offline cycle.
        pa = st._persisted_armed_boot_id()
        armed_unreachable = ssh_unreach and bool(pa) and pa not in cp._SENTINEL_ARMED
        if armed_unreachable:
            print("NOTE: bench unreachable (%s) while armed; trying an offline IPMI cold cycle (needs this bench's "
                  "cached NICs and recorded BMC)." % why_lk)
        elif ssh_unreach and pa == "__corrupt__":
            msg_c = (
                "REFUSED: burnstate file is unreadable/corrupt and bench is unreachable (%s); power on the bench first, "
                "then cold-cycle via Stage 7 [C] or ./cimp cycle (preserves/sets verify_required until Stage 7 [V] or "
                "clear-verify); never delete bench-burnstate.json by hand" % why_lk
            )
            print(msg_c)
            try:
                input("\nPress Enter to return to CiMP AIO UI... ")
            except (EOFError, KeyboardInterrupt, OSError):
                pass
            st.log(msg_c)
            return False
        else:
            print("REFUSED: %s" % why_lk)
            vr_cur = st._get_verify_required()
            burn_lock_busy = ("rc=10" in why_lk or "vfi-burn.lock" in why_lk or "bench burn lock busy" in why_lk.lower())
            if burn_lock_busy and isinstance(vr_cur, dict) and vr_cur.get("rc") == "pending":
                sess_parts: list[str] = []
                wpid = vr_cur.get("wrapper_pid")
                wtty = str(vr_cur.get("tty") or "").strip()
                wtmux = str(vr_cur.get("tmux_pane") or "").strip()
                if wpid is not None and str(wpid).strip():
                    sess_parts.append("pid=%s" % wpid)
                if wtty:
                    sess_parts.append("tty=%s" % wtty)
                if wtmux:
                    sess_parts.append("tmux_pane=%s" % wtmux)
                sess_s = (" (%s)" % ", ".join(sess_parts)) if sess_parts else ""
                hint_stop = (
                    "An earlier burn session%s may still be waiting at a GO prompt: "
                    "answer STOP in that terminal (do not kill the burner blindly)" % sess_s
                )
                st.pending_burn_lock_hint = hint_stop
                print("HINT: %s" % hint_stop)
                log_msg = "Cold cycle refused: %s. %s" % (why_lk, hint_stop)
            else:
                log_msg = "Cold cycle refused: %s" % why_lk
            try:
                input("\nPress Enter to return to CiMP AIO UI... ")
            except (EOFError, KeyboardInterrupt, OSError):
                pass
            st.log(log_msg)
            return False

    # Cached NICs only for an armed bench whose lock probe found SSH unreachable (same rule as `./cimp cycle`).
    ok_pre, why_pre, pre_gate = st._enforce_bench_gate(
        action="cycle",
        allow_cached=armed_unreachable,
        require_reach=True,
        check_owed=False,
        check_armed=False,
        check_verify=False,
        check_suspect=False,
        check_replan=False,
        check_extended=True,
    )
    if not ok_pre:
        print(why_pre)
        st.log(why_pre)
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False
    pre_eff = pre_gate.get("eff_live") or st.eff
    pre_live_macs = pre_gate.get("live_macs") or []

    pp_list_cyc = st._get_partial_pending()
    force_partial_cyc = bool(pp_list_cyc)
    pp_entry_cyc = dict(pp_list_cyc[0]) if force_partial_cyc else None
    pp_card_cyc = str((pp_entry_cyc or {}).get("card") or st.card_label or "default").strip() or "default"
    need_discard = (not force_partial_cyc) and st.has_active_hold() and not st._armed_or_cold_cycle_required()
    eff_off, off_over_cap, off_note = _offwait_info(st.eff)
    if force_partial_cyc:
        want = "FORCE CYCLE PARTIAL %s" % pp_card_cyc
        print("WARNING: " + cp.format_partial_pending_warning(pp_entry_cyc, include_force_hint=False))
        prompt = "Type exact %r to force cold power cycle (anything else cancels): " % want
    elif need_discard:
        print("WARNING: an unburned hold is currently active on the bench.")
        prompt = "Type DISCARD HOLD to power-cycle and drop this hold (anything else cancels): "
        want = "DISCARD HOLD"
    else:
        prompt = "Type CYCLE to confirm cold power cycle via cycle.sh (anything else cancels): "
        want = "CYCLE"
    fault_cyc = "" if force_partial_cyc else st._burn_fault_uncycled()
    if fault_cyc:
        print("WARNING: " + fault_cyc)
    print("-" * 78)
    print("  What this does:")
    if force_partial_cyc:
        print("    - WARNING: a half-taken / partial fuse row is pending; a cold boot applies it permanently.")
        print("    - Do NOT cold-boot on your own; keep the window and journal and stop for an owner decision.")
    if off_over_cap:
        print("    - %s" % off_note)
    else:
        print("    - Powers the bench host fully OFF for %s," % off_note)
        print("      then boots cleanly into the default entry with NO glitch.")
    print("    - Verifies /proc/sys/kernel/random/boot_id actually changed after power-on.")
    print("    - Clears any persisted armed burnstate marker once the cold boot is verified")
    print("      (preserves any owed cold-verify requirement until Stage 7 [V] completes).")
    if force_partial_cyc:
        print("  Reversible? NO if a partial fuse record is applied by the cold boot.")
    elif fault_cyc:
        print("  Reversible? NO if a row is half written: the cold boot applies it for good.")
    else:
        print("  Reversible? Yes (no fuses written; drops any live hold on the bench).")
    print("  Cancel: press empty Enter (or anything other than %r) to cancel safely." % want)
    print("-" * 78)
    print("Target: %s  power=%s%s  offwait=%s" % (
        st.eff.get("bench_host"), st.eff.get("power"),
        ("  ipmi_host=%s" % st.eff.get("ipmi_host")) if st.eff.get("power") == "ipmi" else "", off_note))
    # Recorded BMC LAN MAC checked before the typed confirmation: another MAC at ipmi_host may be another machine.
    try:
        bmc_pre_ok, bmc_pre_msg = cp.bmc_recorded_mac_check(st.cimp, st.profile, st.eff)
    except KeyboardInterrupt:
        bmc_pre_ok, bmc_pre_msg = False, "Cold power cycle cancelled (Ctrl-C) before the confirmation; bench untouched."
    if bmc_pre_msg:
        print(bmc_pre_msg)
        st.log(bmc_pre_msg)
    if not bmc_pre_ok:
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False
    if force_partial_cyc and not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("REFUSED: forcing a cold cycle with partial_pending requires an interactive terminal (TTY).")
        st.log("Cold cycle refused (non-TTY with partial_pending).")
        return False
    _flush_tty()
    try:
        ans = input(prompt)
    except (EOFError, KeyboardInterrupt, OSError):
        ans = ""
    if ans != want:
        st.log("Cold power cycle cancelled%s." % (" (partial_pending unchanged)" if force_partial_cyc else ""))
        return False

    try:
        lock_fd = st.cimp.acquire_controller_lock(st.profile)
    except _conflict_exc_types(st.cimp) as e:
        st._record_bench_conflict(e)
        msg = st._bench_conflict_refusal()
        print(msg)
        st.log(msg)
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False
    except SystemExit as e:
        print("REFUSED: %s" % e)
        st.log("Cold cycle refused: %s" % e)
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False

    before_bid = ""
    after_bid = ""
    bmc_mac = ""
    rc = 1
    ok = False
    prev_burn_rc = None
    had_prior_burn = False
    was_arm_check_only = False
    post_gate_refused = False
    try:
        with _bench_locked(st.cimp, st.profile, cfg=pre_eff, live_macs=pre_live_macs or None):
            try:
                before_bid = read_bench_boot_id(st.cimp, st.profile, pre_eff, st.cards, st.session_sshpass)
                gen, env, _batch = _bench_ssh_env(st.cimp, st.profile, pre_eff, st.cards, st.session_sshpass)
            except SystemExit as e:
                print("REFUSED: %s" % e)
                st.log("Cold cycle refused: %s" % e)
                return False
            except KeyboardInterrupt:
                print("\nCYCLE INTERRUPTED (Ctrl-C) before starting.")
                st.cold_cycled = False
                st.cycle_boot_id = ""
                st.log("Cold power cycle interrupted (Ctrl-C).")
                return False
            env["BENCH_CONF"] = gen["bench_conf"]
            try:
                bmc_ok, bmc_msg, bmc_mac = cp.bmc_cycle_precheck(st.cimp, st.profile, st.eff, offline=armed_unreachable)
            except KeyboardInterrupt:
                print("\nCYCLE INTERRUPTED (Ctrl-C) before starting.")
                st.cold_cycled = False
                st.cycle_boot_id = ""
                st.log("Cold power cycle interrupted (Ctrl-C).")
                return False
            if bmc_msg:
                print(bmc_msg)
                st.log(bmc_msg)
            if not bmc_ok:
                _flush_tty()
                try:
                    input("\nPress Enter to return to CiMP AIO UI... ")
                except (EOFError, KeyboardInterrupt, OSError):
                    pass
                return False
            if force_partial_cyc:
                cp.append_burnstate_journal(st.cimp, st.profile, {
                    "event": "force_cycle_partial",
                    "card": pp_card_cyc,
                    "source": "tui",
                    "typed": ans,
                    "partial_pending": pp_entry_cyc or {},
                    "before_boot_id": before_bid,
                    "ts": cp._utc_now_iso(),
                })
            cycle_sh = os.path.join(TOOLS, "runner", "cycle.sh")
            try:
                p = subprocess.run(["bash", cycle_sh], env=env, start_new_session=True)
                rc = p.returncode
            except KeyboardInterrupt:
                print("\nCYCLE INTERRUPTED (Ctrl-C): bench state unknown; cold cycle not confirmed.")
                rc = 130
            except (OSError, subprocess.TimeoutExpired) as e:
                print("CYCLE ERROR: %s" % e)
                rc = 1

            if rc == 0:
                try:
                    after_bid = read_bench_boot_id(st.cimp, st.profile, pre_eff, st.cards, st.session_sshpass)
                except KeyboardInterrupt:
                    print("\nBOOT_ID CHECK INTERRUPTED (Ctrl-C): cold cycle not confirmed.")
                    rc = 130
                    after_bid = ""

            ref_burn_bid = "" if _is_bad_sentinel_bid(st.burn_boot_id) else st.burn_boot_id
            bs_disk = _load_burnstate_safe(st.cimp, st.profile, st.card_label, cfg=pre_eff, live_macs=pre_live_macs or None)
            disk_armed_bid = str(bs_disk.get("armed_boot_id") or "").strip() if isinstance(bs_disk, dict) else ""
            if _is_bad_sentinel_bid(disk_armed_bid):
                disk_armed_bid = ""
            have_ref = bool(before_bid or ref_burn_bid or disk_armed_bid)
            bid_changed = (
                bool(after_bid)
                and have_ref
                and (not before_bid or after_bid != before_bid)
                and (not ref_burn_bid or after_bid != ref_burn_bid)
                and (not disk_armed_bid or after_bid != disk_armed_bid)
            )
            ok = (rc == 0) and bid_changed
            if ok:
                ok_post, why_post, post_gate = st._enforce_bench_gate(
                    action="cycle-post",
                    allow_cached=False,
                    require_reach=True,
                    check_owed=False,
                    check_armed=False,
                    check_verify=False,
                    check_suspect=False,
                    check_replan=False,
                    check_extended=True,
                )
                if not ok_post:
                    print(why_post)
                    st.log(why_post)
                    ok = False
                    post_gate_refused = True
            if ok:
                post_eff = post_gate.get("eff_live") or st.eff
                post_live_macs = post_gate.get("live_macs") or []
                bs_pre_cyc = _load_burnstate_safe(st.cimp, st.profile, st.card_label, cfg=post_eff, live_macs=post_live_macs)
                pre_reason = str(bs_pre_cyc.get("reason") or "").strip() if isinstance(bs_pre_cyc, dict) else ""
                prev_burn_rc = st._effective_last_burn_rc()
                had_prior_burn = bool(
                    st.burn_note
                    or (st.persisted_burn_note and st.persisted_burn_card == st.card_label)
                    or st.burn_rc is not None
                )
                vr_pre_cyc = cp._extract_vr_list(bs_pre_cyc) if (isinstance(bs_pre_cyc, dict) and hasattr(cp, "_extract_vr_list")) else []
                pre_verify_owed = bool(vr_pre_cyc or st.verify_persist_failed)
                was_arm_check_only = bool(
                    not pre_verify_owed
                    and (
                        pre_reason == "arm-check"
                        or (st.arm_check_ok is not None and pre_reason in ("", "arm-check"))
                        or (st.window_consumed and pre_reason in ("", "arm-check") and not had_prior_burn)
                    )
                )
                if st.hunt_log_dir:
                    st._cleared_runs.add(os.path.basename(st.hunt_log_dir.rstrip("/")))
                if st.detached_hunt_run_dir:
                    st._cleared_runs.add(os.path.basename(st.detached_hunt_run_dir.rstrip("/")))
                if st._adopted_hunt_run_dir:
                    st._cleared_runs.add(os.path.basename(st._adopted_hunt_run_dir.rstrip("/")))
                if st.watch_snap.get("run"):
                    st._cleared_runs.add(str(st.watch_snap["run"]))
                try:
                    _record_cold_cycle_safe(
                        st.cimp, st.profile, after_bid,
                        card_label=st.card_label, cfg=post_eff, cycled_live_macs=post_live_macs,
                        clear_partial_pending_entries=bool(force_partial_cyc),
                    )
                except _conflict_exc_types(st.cimp) as e:
                    st._record_bench_conflict(e, live=True)
                    msg = st._bench_conflict_refusal()
                    print(msg)
                    st.log(msg)
                    ok = False
                    post_gate_refused = True
                except (SystemExit, ValueError, OSError) as e:
                    msg = "REFUSED: could not persist cold-cycle receipt: %s" % e
                    print(msg)
                    st.log(msg)
                    ok = False
                    post_gate_refused = True
    except _conflict_exc_types(st.cimp) as e:
        st._record_bench_conflict(e)
        msg = st._bench_conflict_refusal()
        print(msg)
        st.log(msg)
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False
    except SystemExit as e:
        print("REFUSED: %s" % e)
        st.log("Cold cycle refused: %s" % e)
        _flush_tty()
        try:
            input("\nPress Enter to return to CiMP AIO UI... ")
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        return False
    finally:
        os.close(lock_fd)
    if ok:
        try:
            cp.record_bmc_identity(st.cimp, st.profile, st.eff, bmc_mac)
        except OSError as e:
            st.log("WARNING: could not record the BMC LAN MAC in anchor-cache.json (%s)" % e)
        st._note_boot_id(after_bid)
        st.cold_cycled = True
        st.cycle_boot_id = after_bid
        st.last_capture_tainted = False
        st.burn_boot_id = ""
        st.burn_rc = None
        st.arm_check_ok = None
        st.window_consumed = False
        st.require_cold_cycle = False
        st.goldilocks_seen = False
        st._auto_advanced_hold = False
        st.live_temp_hold_optin = False
        st.hunt_proc = None
        st.hunt_log_dir = ""
        st.hunt_stop_file = ""
        st.detached_hunt_run_dir = ""
        st.detached_hunt_pid = None
        st._detached_hunt_starttime = None
        st._detached_hunt_boot_id = ""
        st._adopted_hunt_run_dir = ""
        st._adopted_hunt_t = 0.0
        st.last_hunt_rc = None
        st.last_hunt_summary = ""
        st._hunt_exit_reported = False
        now_t = time.time()
        st._last_cycle_t = now_t
        st.session_start_t = now_t
        st.watch_snap = {}
        st._last_watched_run = ""
        st.clear_verify_receipt()
        st.suspect_acked = False
        st.pending_burn_lock_hint = ""
        st._invalidate_preburn()
        st._init_watch()

        # Preserve verify_required, suspect & last_burn_rc_for_verify across [C], and rewrite stale armed burn_note
        vr_after = st._get_verify_required()
        st._get_suspect()
        verify_still_owed = bool(vr_after is not None or st.verify_persist_failed)
        clean_refusal = (not verify_still_owed) and (prev_burn_rc in (vb.RC_REFUSED, vb.RC_WINDOW, vb.RC_WRONG_CARD))
        arm_check_cleared = (not verify_still_owed) and (not clean_refusal) and was_arm_check_only
        if clean_refusal:
            st.last_cycle_cleared_arm_check = False
            st.last_clean_refusal_rc = prev_burn_rc
            st.last_burn_rc_for_verify = None
            st.last_burn_is_legacy_unknown = False
            st._clear_last_burn_record()
            st.burn_note = (
                "Prior burn refused (rc=%d); nothing was programmed. "
                "Cold cycle verified -> press [G] in Stage 4 for a fresh hold." % prev_burn_rc
            ) if prev_burn_rc != vb.RC_WRONG_CARD else WRONG_CARD_NEXT
        elif arm_check_cleared:
            st.last_cycle_cleared_arm_check = True
            st.last_clean_refusal_rc = None
            st.last_burn_rc_for_verify = None
            st.last_burn_is_legacy_unknown = False
            st.burn_rc = None
            st.burn_note = ""
            st.verify_rc = None
            st.verify_output = []
            st._clear_last_burn_record()
        else:
            st.last_cycle_cleared_arm_check = False
            st.last_clean_refusal_rc = None
            if prev_burn_rc is not None and st.last_burn_rc_for_verify is None:
                st.last_burn_rc_for_verify = prev_burn_rc
            if verify_still_owed or had_prior_burn:
                eff_rc = st._effective_last_burn_rc()
                if eff_rc is None:
                    eff_rc = prev_burn_rc
                rc_lbl = str(eff_rc) if eff_rc is not None else "?"
                st.burn_note = "Earlier burn (rc=%s); cold cycle verified -> run Stage 7 [V]" % rc_lbl
                st._save_last_burn(note=st.burn_note, rc=eff_rc)

        print("\nCOLD CYCLE VERIFIED: boot_id changed (%s -> %s)." % (before_bid[:12] or "none", after_bid[:12]))
        if verify_still_owed:
            print("NEXT: cold verify is still owed -> run Stage 7 [V] Capture cold post-burn snap & verify.")
            st.log("Cold power cycle verified (boot_id changed); cold verify owed -> run Stage 7 [V].")
        elif clean_refusal and prev_burn_rc == vb.RC_WRONG_CARD:
            print("NEXT: " + WRONG_CARD_NEXT)
            st.log("Cold power cycle verified (boot_id changed). " + WRONG_CARD_NEXT)
        elif clean_refusal:
            print("NEXT: Nothing was programmed; press [G] in Stage 4 for a fresh hold.")
            st.log("Cold power cycle verified (boot_id changed). Nothing was programmed; press [G] in Stage 4 for a fresh hold.")
        elif arm_check_cleared:
            print("NEXT: Cold boot verified; arm-check cleared (no fuse verify owed). Press [G] in Stage 4 for a fresh hold.")
            st.log("Cold boot verified; arm-check cleared (no fuse verify owed).")
        else:
            st.log("Cold power cycle verified (boot_id changed).")
    else:
        st.cold_cycled = False
        st.cycle_boot_id = ""
        if not post_gate_refused:
            print("\nCOLD CYCLE NOT CONFIRMED: rc=%d, boot_id before=%s after=%s." % (
                rc, before_bid[:12] or "none", after_bid[:12] or "none"))
            st.log("Cold power cycle NOT confirmed (rc=%d, boot_id unchanged)." % rc)
    _flush_tty()
    try:
        input("\nPress Enter to return to CiMP AIO UI... ")
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    return ok


# ------------------------------------------------------------------ curses rendering engine

def _safe_add(win, y: int, x: int, text: str, attr: int = 0, max_w: int | None = None) -> None:
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x >= w:
        return
    max_len = w - x - (1 if y == h - 1 else 0)
    if max_w is not None:
        max_len = min(max_len, max_w)
    if max_len <= 0:
        return
    try:
        win.addnstr(y, x, _sanitize_single_line(text) if ("\n" in str(text) or "\r" in str(text)) else str(text), max_len, attr)
    except curses.error:
        pass


def _init_colors() -> dict[str, int]:
    c = {
        "hdr": curses.A_BOLD | curses.A_REVERSE,
        "bar": curses.A_REVERSE,
        "title": curses.A_BOLD,
        "dim": curses.A_DIM,
        "green": curses.A_BOLD,
        "yellow": curses.A_BOLD,
        "red": curses.A_BOLD,
        "cyan": curses.A_BOLD,
        "magenta": curses.A_BOLD,
        "sel": curses.A_REVERSE | curses.A_BOLD,
    }
    if not curses.has_colors():
        return c
    try:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_RED, -1)
        curses.init_pair(5, curses.COLOR_CYAN, -1)
        curses.init_pair(6, curses.COLOR_MAGENTA, -1)
        curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_BLUE)
        c["hdr"] = curses.color_pair(1)  # black text: no A_BOLD, many terminals draw it as grey
        c["green"] = curses.color_pair(2) | curses.A_BOLD
        c["yellow"] = curses.color_pair(3) | curses.A_BOLD
        c["red"] = curses.color_pair(4) | curses.A_BOLD
        c["cyan"] = curses.color_pair(5) | curses.A_BOLD
        c["magenta"] = curses.color_pair(6) | curses.A_BOLD
        curses.init_pair(8, curses.COLOR_BLACK, curses.COLOR_YELLOW)
        curses.init_pair(9, curses.COLOR_BLACK, curses.COLOR_GREEN)
        curses.init_pair(10, curses.COLOR_WHITE, curses.COLOR_RED)
        c["sel"] = curses.color_pair(7) | curses.A_BOLD
        c["key"] = curses.color_pair(8)
        c["pill_green"] = curses.color_pair(9)
        c["pill_yellow"] = curses.color_pair(8)
        c["pill_red"] = curses.color_pair(10) | curses.A_BOLD
        c["pill_cyan"] = curses.color_pair(1)
    except curses.error:
        pass
    return c


_PASTE_SWALLOWED = -2

STAGE2_EXPLAIN: dict[str, tuple[str, str, str]] = {
    "compute": ("[CORE GREEN]", "green", "Unlocks all healthy SM/GPC compute units on this die."),
    "memory": ("[CORE GREEN]", "green", "Unlocks full HBM2e memory capacity (80 GB on 10-FBP cards)."),
    "pcie": ("[CORE GREEN]", "green", "Unlocks native PCIe Gen4 x16 link speed."),
    "sys_pipe": ("[YELLOW OPT-IN]", "yellow", "Enables MIG hardware partitioning (7x on retail A100 VBIOS, up to 8 slices on CMP)."),
    "nvdec": ("[YELLOW OPT-IN]", "yellow", "Enables hardware video decode engines (5x NVDEC; decode-test after burn)."),
    "nvjpg_ofa": ("[YELLOW OPT-IN]", "yellow", "Enables hardware JPEG decode + Optical Flow Accelerator."),
    "speed_select": ("[A100 REQUIRED]", "red", "Clears CMP speed-select throttle; required before DEVIDA=0x20B5."),
    "reconfig": ("[A100 REQUIRED]", "red", "Clears per-GPC TPC_RECONFIG overrides for native unlocked SM layout; required before 0x20B5."),
    "col_fp64": ("[A100 RECOMMENDED]", "yellow", "One-shot col: sets the DP speed-select undo bit (r6/r7 b27) to lift the FP64 rate cap (per the Allspark guide)."),
    "col_ecc": ("[A100 RECOMMENDED]", "yellow", "One-shot col: sets OPT_ECC_EN (paired with InfoROM EEN/ECC patch for HW HBM2e ECC)."),
    "col_row_remap": ("[A100 RECOMMENDED]", "yellow", "One-shot col: enables HW HBM2e row remapping (needs OPT_ECC_EN; refused if r6/7 b29=1)."),
    "a100_devid": ("[A100 FINAL STEP]", "red", "Flips PCI ID 0x20C2->0x20B5; burn LAST (2-shot) after [K] Backup, then flash VBIOS."),
    "nvlink": ("[OPT-IN HARDWARE]", "cyan", "Unmasks NVLink disable bits (needs NVLink bridge + U11 mod on 8 GB cards; skip for standalone PCIe)."),
    "col_opengl": ("[SKIP ON GA100]", "cyan", "Workstation OpenGL fuse; unused on headless GA100/A100 (leave OFF)."),
    "pcie_magic_d": ("[LOCKED SAFE]", "red", "Undocumented PCIe MAGIC_BITS_D bits (19/22/26/28); not needed for Gen4 or A100 (kept locked)."),
}


def _draw_hotkey_bar(scr, row: int, w: int, hotkeys: str, col: dict[str, int]) -> None:
    """Render the bottom hotkey bar preserving exact text while highlighting [KEY] pills."""
    text = (" " + hotkeys).ljust(max(1, w - 1))[:max(1, w - 1)]
    _safe_add(scr, row, 0, text, col["bar"])
    key_attr = col.get("key", col["bar"] | curses.A_BOLD)
    for m in re.finditer(r"\[[^\]]+\]", text):
        if m.start() < w - 1:
            _safe_add(scr, row, m.start(), m.group(0), key_attr, max(1, w - 1 - m.start()))


def _set_bracketed_paste(enabled: bool) -> None:
    """Enable or disable xterm bracketed-paste mode when stdout is a TTY."""
    seq = "\x1b[?2004h" if enabled else "\x1b[?2004l"
    try:
        if not sys.stdout.isatty():
            return
        try:
            fd = sys.stdout.fileno()
        except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
            fd = -1
        if fd >= 0:
            os.write(fd, seq.encode("ascii"))
        else:
            sys.stdout.write(seq)
            sys.stdout.flush()
    except (OSError, ValueError):
        pass


def _consume_bracketed_paste(
    scr,
    *,
    idle_s: float = 0.25,
    total_s: float = 5.0,
    restore_timeout: int = 1000,
) -> tuple[bool, list[int]]:
    """After reading ESC (27), detect ESC[200~ ... ESC[201~ paste bursts with idle + total timeouts.

    Returns (True, payload_bytes) if a bracketed paste was consumed, or (False, []) if plain ESC/other sequence.
    """
    try:
        scr.nodelay(True)
    except Exception:
        return False, []
    target = [ord("["), ord("2"), ord("0"), ord("0"), ord("~")]
    buf: list[int] = []
    try:
        for idx in range(len(target)):
            wait_until = time.monotonic() + 0.03
            if _tty_gone(scr):
                return False, []
            try:
                c = scr.getch()
            except (curses.error, OSError):
                return False, []
            while c == -1 and time.monotonic() < wait_until:
                if _tty_gone(scr):
                    return False, []
                time.sleep(0.002)
                try:
                    c = scr.getch()
                except (curses.error, OSError):
                    return False, []
            if c == -1:
                break
            buf.append(c)
            if c != target[idx]:
                break
        if buf == target:
            end_seq = [27, ord("["), ord("2"), ord("0"), ord("1"), ord("~")]
            raw: list[int] = []
            saw_end = False
            start_t = time.monotonic()
            last_rx = start_t
            for _ in range(65536):
                if _tty_gone(scr):
                    break
                try:
                    c = scr.getch()
                except (curses.error, OSError):
                    break
                if c == -1:
                    if _tty_gone(scr):
                        break
                    now = time.monotonic()
                    if (now - last_rx) >= idle_s or (now - start_t) >= total_s:
                        break
                    time.sleep(0.002)
                    continue
                last_rx = time.monotonic()
                raw.append(c)
                if len(raw) >= 6 and raw[-6:] == end_seq:
                    del raw[-6:]
                    saw_end = True
                    break
                if (last_rx - start_t) >= total_s:
                    break
            if not saw_end:
                try:
                    curses.flushinp()
                except Exception:
                    pass
            return True, raw
        for c in reversed(buf):
            try:
                curses.ungetch(c)
            except Exception:
                pass
        return False, []
    finally:
        try:
            scr.nodelay(False)
            scr.timeout(restore_timeout)
        except Exception:
            pass


def _read_key_no_paste(scr) -> int:
    """Read one key from curses; swallow terminal bracketed-paste bursts (ESC[200~ ... ESC[201~) safely."""
    ch = scr.getch()
    if ch != 27:
        return ch
    rt = 250 if _is_native_curses_window(scr) else 1000
    is_paste, _payload = _consume_bracketed_paste(scr, restore_timeout=rt)
    return _PASTE_SWALLOWED if is_paste else ch


def _live_temp_status_str(st: UIState) -> str:
    if not st.live_temp_enabled:
        return "OFF"
    if st.hunt_alive() or st.detached_hunt_active():
        return "PAUSED(hunt)"
    if st._live_temp_blocked_by_arm():
        return "PAUSED(armed)"
    if st._live_temp_blocked_by_hold():
        return "PAUSED(hold)"
    return "ON"


def _is_foreign_cli_hold(st: UIState, ws: dict, active_dir: str) -> bool:
    """True when a hold was created after this UI started by an external CLI/other run (not launched/adopted here)."""
    if active_dir or st.goldilocks_seen:
        return False
    _bt, boot_mt = _resolve_boot_log_for_snap(ws or {}, "")
    return bool(boot_mt and boot_mt >= st.session_start_t)


WRONG_CARD_NEXT = "WRONG CARD (rc=5, nothing programmed): check the physical card or load its snapshot in Stage 1 [R]."


def _pico_label(port) -> str:
    """Short Pico port label: the tail of a /dev/serial/by-id path, never a bare leading '/'."""
    p = str(port or "").strip()
    if not p:
        return "-"
    tail = os.path.basename(p.rstrip("/")) or p
    return tail if len(tail) <= 32 else "..." + tail[-29:]


def _stage7_suspect_hint(st: UIState) -> str:
    has_partial_snap = bool(st.verify_rc == vb.RC_PARTIAL and st.after_snap_path and st.after_info)
    if has_partial_snap:
        return "Stage 7 [U] (or [S]) & type SUSPECT"
    return "Stage 7 [S] AckSuspect & type SUSPECT"


SAME_BOOT_REPLAN_TXT = (
    "This read is on the same boot as the abandon. Run Stage 7 [C] cold cycle first, then Stage 1 [R]."
)


def _media_acked(st) -> bool:
    """True after a successful Stage 7 [K] MEDIA OK in this session while no media test is owed any more."""
    return bool(getattr(st, "media_acked_card", "")) and not st._is_media_functional_owed()


def _card_is_finished(st) -> bool:
    """The loaded reading already has every core unlock (cores, memory, PCIe): nothing left to plan or burn."""
    core = [it for it in (st.ext_fuses or ()) if it.get("key") in ("compute", "memory", "pcie")]
    return bool(core) and all(it.get("has_change") is False for it in core)


def _next_step_text(st: UIState) -> tuple[str, str]:
    """Return concise (next_step_guidance, color_key) for the current stage and live state."""
    if st._refresh_bench_conflict():
        if st.bench_conflict_kind == "unidentified_owed":
            return "UNIDENTIFIED OWED STATE: exit ([Q]) and run a command from the panel (set bench_mac or rebind).", "red"
        if st.bench_conflict_kind == "extended_state":
            return "EXTENDED-BRANCH STATE DETECTED: exit ([Q]) and resolve on the extended branch before continuing.", "red"
        if _one_profile_exit_cmds(st.bench_conflict_msg):
            return "BENCH IDENTITY CONFLICT (one profile per bench): exit ([Q]) and run a command from the panel.", "red"
        cmd = st.bench_conflict_rebind_cmd or ("./cimp burnstate rebind --profile %s" % st.profile)
        return "BENCH IDENTITY CONFLICT: exit ([Q]) and run '%s' (type REBIND %s)." % (cmd, st.profile), "red"
    missing_id, _id_msg = st._missing_bench_identity()
    replans_cur = (
        st._get_replan_required()
        if (not st._armed_or_cold_cycle_required() and not st._verify_owed() and not st._is_suspect())
        else []
    )
    replan_needed = bool(replans_cur)
    rp_other = ""
    rp_renamed = ""
    if replans_cur:
        _rp0_card = str(replans_cur[0].get("card") or "").strip()
        if _rp0_card and _rp0_card != st.card_label:
            _rp0_die = cp._replan_entry_die(replans_cur[0]) if hasattr(cp, "_replan_entry_die") else ""
            _cur_die = (_snapshot_die_id_sha256(st.snap_path, st.info) or "").strip().lower()
            if _rp0_die and _cur_die and _rp0_die == _cur_die and st.card_label:
                rp_renamed = _rp0_card
            else:
                rp_other = _rp0_card
    if rp_renamed:
        replan_txt = (
            "Replan required for %s (abandoned as %s): Stage 1 [R] fresh cold capture -> Stage 2 -> Stage 3."
            % (st.card_label, rp_renamed)
        )
    elif rp_other:
        replan_txt = (
            "Replan required for card '%s': Stage 1 [R] fresh cold capture for %s -> Stage 2 -> Stage 3."
            % (rp_other, rp_other)
        )
    else:
        replan_txt = "Replan required: Stage 1 [R] fresh cold capture -> Stage 2 -> Stage 3."
    if replans_cur and st._replan_capture_same_boot():
        replan_txt = SAME_BOOT_REPLAN_TXT
    pp_active_bn = st._get_partial_pending()
    if pp_active_bn:
        return cp.format_partial_pending_warning(pp_active_bn[0]), "red"
    if st.stage == 7 and st.pending_burn_lock_hint:
        vr_p = st._get_verify_required()
        if isinstance(vr_p, dict) and vr_p.get("rc") == "pending":
            return st.pending_burn_lock_hint, "red"
        st.pending_burn_lock_hint = ""
    fault_note = st._burn_fault_uncycled()
    if fault_note:
        return fault_note, "red"
    if st.stage == 1:
        if st.profile_unconfigured():
            return "Exit ([Q]) and run './cimp config' to configure bench & card first.", "yellow"
        if missing_id:
            return (
                "BENCH IDENTITY MISSING: run './cimp --profile %s config --set bench_mac=<mac>' before bench ops."
                % st.profile
            ), "red"
        if st._armed_or_cold_cycle_required():
            return "Bench armed/burned -> press [7] then [C] to cold power-cycle before reading or hunting.", "yellow"
        if st._verify_owed():
            return "Cold verify owed -> press [7] then [V] to capture cold post-burn snap & verify.", "yellow"
        if st._is_suspect():
            return "%s -> review journal with owner, then press [7] -> %s." % (
                st._suspect_banner_prefix(), _stage7_suspect_hint(st),
            ), "red"
        if replan_needed:
            if not st._fresh_replan_ready():
                return replan_txt, "red"
            return "Fresh cold capture ready! Press [Enter] for Stage 2 -> Stage 3 to clear replan_required.", "green"
        if st.retired_snapshot_reason:
            return "RETIRED SNAPSHOT: press [R] for a fresh cold capture -> Stage 2 -> Stage 3.", "red"
        if st.plan_already_completed:
            return "Plan already verified COMPLETE! Press [R] for a fresh cold capture (or [Q] to quit).", "green"
        if not st.info and st.bench_ok is True:
            return "Bench OK. Press [R] to read the card live (or [L] to load a JSON).", "green"
        if not st.info and st.bench_ok is False:
            first_fail = next((lbl for lbl, val in (st.bench_checks or ()) if str(val).startswith("FAIL")), "")
            if first_fail:
                return "Bench check failed (%s). Fix & press [T], or [L] to load a local JSON." % first_fail, "yellow"
            return "Bench checks had FAILs (see left). Fix & press [T], or [L] to load a local JSON.", "yellow"
        if not st.info:
            return "Press [T] to test bench, then [R] cold read ([E] with --ext for MIG/media) or [L] load.", "cyan"
        if getattr(st, "last_capture_tainted", False):
            return "Boot tainted by prior --temp-driver load -> press [7] then [C] to cold-cycle first.", "yellow"
        if st.bench_ok is False:
            return "Bench checks had FAILs (see left). Fix & press [T], or [Enter] -> Stage 2.", "yellow"
        if not st.snap_fresh_capture and not st._explicit_card_label and isinstance(st.cards, dict) and len(st.cards) > 1:
            return "Cached '%s' snapshot loaded. Press [R]/[E] to verify seated GPU by Die ID, or [Enter] -> Stage 2." % st.card_label, "cyan"
        return "Card loaded! Press [Enter] for Stage 2: Fuse Checkboxes.", "green"
    if st.stage == 2:
        if replan_needed and not st._fresh_replan_ready():
            return replan_txt, "red"
        if st.retired_snapshot_reason:
            return "RETIRED SNAPSHOT: press [1] -> [R] for a fresh cold capture -> Stage 2 -> Stage 3.", "red"
        if st.plan_already_completed:
            return "Plan already verified COMPLETE! Press [1] -> [R] for a fresh cold capture before planning again.", "yellow"
        if not st.info:
            return "No snapshot loaded -> press [Bksp] to Stage 1, then [R] read or [L] load.", "yellow"
        pstate = (st.preview or {}).get("state", "empty")
        if pstate == "ok":
            if any(st.groups.get(g) for g in cp.EXTENDED_GROUPS):
                return "Opt-in extended plan ready -> press [Enter] to lock plan -> Stage 3.", "green"
            return "Toggle Green groups ([Space]), then press [Enter] to lock plan -> Stage 3.", "green"
        if pstate == "noop":
            return "Selected groups already match card (NO-OP). Toggle groups or verify in Stage 7.", "yellow"
        if pstate == "refused":
            det = str((st.preview or {}).get("detail") or "Fix selection or capture --ext snapshot in Stage 1 [E].")
            return "PLAN REFUSED: %s" % det, "red"
        if _card_is_finished(st):
            return "This card is finished. Press [7], then [M] memory test or [D] diagnostics, not [V] (every core unlock is on it).", "green"
        return "Select at least one Green unlock group ([Space] or [A]).", "yellow"
    if st.stage == 3:
        if replan_needed and not st._fresh_replan_ready():
            return replan_txt, "red"
        if st.retired_snapshot_reason:
            return "RETIRED SNAPSHOT: press [1] -> [R] for a fresh cold capture -> Stage 2 -> Stage 3.", "red"
        if st.plan_already_completed:
            return "Plan already verified COMPLETE! Capture a fresh cold snapshot in Stage 1 [R] before hunting again.", "yellow"
        if not st.prehunt_brief:
            if replan_needed and st._fresh_replan_ready():
                return "Fresh cold capture ready -> press [S] to lock & sync new plan (or [L] local) to clear replan_required.", "yellow"
            return "Press [S] to lock plan + sync to bench (or [L] to lock local only).", "yellow"
        if not st.plan_synced:
            return "Plan NOT synced to bench yet -> press [S] now to sync & verify SHA!", "yellow"
        return "Plan locked & synced! Review brief, then press [Enter] for Stage 4 Auto-Hunt.", "green"
    if st.stage == 4:
        if missing_id:
            return (
                "BENCH IDENTITY MISSING: run './cimp --profile %s config --set bench_mac=<mac>' before hunting."
                % st.profile
            ), "red"
        if st.hunt_plan_error:
            return "Custom --hunt-plan error! Fix path or restart without --hunt-plan.", "red"
        if st._armed_or_cold_cycle_required():
            return "Bench armed/burned -> press [7] then [C] cold power-cycle first.", "yellow"
        if st._verify_owed():
            return "Cold verify owed -> press [7] then [V] Capture cold post-burn snap & verify.", "yellow"
        if st._is_suspect():
            return "%s (hunts blocked) -> review journal, then press [7] -> %s." % (
                st._suspect_banner_prefix(), _stage7_suspect_hint(st),
            ), "red"
        if replan_needed:
            return replan_txt, "red"
        if st.retired_snapshot_reason:
            return "RETIRED SNAPSHOT: Stage 1 [R] fresh cold capture -> Stage 2 -> Stage 3.", "red"
        if st.plan_already_completed:
            return "Plan already verified COMPLETE! Capture a fresh cold snapshot in Stage 1 [R] before starting a new hunt.", "yellow"
        if st.goldilocks_seen:
            return "GOLDILOCKS HOLD ACTIVE! Press [V] or [Enter] for Stage 5 Hold Gate.", "magenta"
        if st.hunt_alive() or st.detached_hunt_active():
            return "Hunt active (NO_ON_HOLD=1). Watch compass; press [P] to STOP cleanly after this boot.", "cyan"
        if st.has_active_hold():
            active_dir, hold_since = ("", st.session_start_t) if st._watch_snap_is_stale_pre_cycle() else st._active_session_run_dir()
            b_cur, _badge_cur, _fr_cur = classify_compass_bucket(
                st.watch_snap or {}, run_dir=active_dir, session_start_t=hold_since
            )
            if b_cur == "stale_hold" or (b_cur == "goldilocks" and not st.goldilocks_seen):
                if _is_foreign_cli_hold(st, st.watch_snap or {}, active_dir):
                    return "Another run's hold: [V], then [R] checks it. Or [G], type DISCARD HOLD.", "yellow"
                return "Hold from earlier: [V], then [R] checks it. Or [G], type DISCARD HOLD.", "yellow"
            return "Non-Goldilocks hold active (NOT a write window). Cold cycle ([7]->[C]) or [G] DISCARD HOLD.", "yellow"
        if st.last_hunt_rc is not None:
            low_hs = (st.last_hunt_summary or "").lower()
            if "plan sha" in low_hs:
                return "The plan on the bench is not the one locked here -> press [Bksp] for Stage 3, then [S] to sync it.", "yellow"
            if st.last_hunt_rc == 5 or "identity" in low_hs or "mismatch" in low_hs:
                return "IDENTITY MISMATCH -> [Bksp] to Stage 1 [R] Re-read cold snapshot.", "yellow"
            return "Last hunt exited rc=%d. Review LAST RUN above; pick mode [1-6] + [G], or [Bksp] back." % st.last_hunt_rc, "yellow"
        return "Pick mode [1-6] ([A] sub-mode), check temp/fan, press [G] and type HUNT.", "green"
    if st.stage == 5:
        if missing_id:
            return (
                "BENCH IDENTITY MISSING: run './cimp --profile %s config --set bench_mac=<mac>' before Hold Gate."
                % st.profile
            ), "red"
        if st._armed_or_cold_cycle_required():
            return "Window consumed/burned -> press [7] then [C] cold cycle before hunting or burning.", "yellow"
        if st._verify_owed():
            return "Cold verify owed -> press [7] then [V] Capture cold post-burn snap & verify.", "yellow"
        if st._is_suspect():
            return "%s (Hold Gate blocked) -> review journal, then press [7] -> %s." % (
                st._suspect_banner_prefix(), _stage7_suspect_hint(st),
            ), "red"
        if replan_needed:
            return replan_txt, "red"
        ready, _why = st.preburn_ready_for_stage6()
        if ready:
            return "All gates PASS & brief confirmed! Press [B] for Stage 6 Interactive Burn.", "green"
        if st.ctrl_status is None:
            return "Press [R] to verify live write window, clean git tree, tool SHAs & pre-burn brief.", "yellow"
        if (
            st.preburn_brief
            and st.preburn_local_ok
            and st.tree_clean
            and st.tool_shas
            and (st.ctrl_status or {}).get("window_open")
            and not st.ai_confirmed
        ):
            return "Review Pre-Burn Brief, then press [C] to confirm verification sign-off.", "cyan"
        # Only when the bench tool itself read the card: a link error or a busy lock says nothing about the hold.
        out5 = "%s\n%s" % (st.ctrl_status.get("output") or "", st.ctrl_status.get("error") or "")
        poisoned = "controller poisoned or BAR0 dead" in out5
        if poisoned or re.search(r"^window: closed: DSOV=0x1\b", out5, re.M):
            held = st.has_active_hold()
            if held and 0 < st.ctrl_status_t < _resolve_boot_log_for_snap(st.watch_snap or {}, "")[1]:
                return "This check is older than the hold on the bench. Press [R] to check the window again.", "yellow"
            if not held and "link to the bench was lost" in (st.last_hunt_summary or ""):
                return "After a lost link the bench may still be hunting: press [R] again in a minute, or [4] to hunt again.", "yellow"
            if poisoned:
                return "The card stopped answering (poisoned): any hold is lost. Press [7] then [C] cold cycle, then hunt again in Stage 4.", "red"
            if not held:
                return "Write window CLOSED (DSOV=1): this card has no hold. Press [4] and hunt for one first.", "yellow"
            return "Write window CLOSED (DSOV=1): this hold is gone. Press [7] then [C] cold cycle, then hunt again in Stage 4.", "red"
        return "Resolve WAIT/FAIL gate above (press [R] to re-check, or [Bksp] to go back).", "yellow"
    if st.stage == 6:
        if missing_id:
            return (
                "BENCH IDENTITY MISSING: run './cimp --profile %s config --set bench_mac=<mac>' before burning."
                % st.profile
            ), "red"
        if replan_needed:
            return replan_txt, "red"
        ready, _why = st.preburn_ready_for_stage6()
        if ready:
            ok_ba, _ = _stage6_plan_allows_burn_all(st)
            if ok_ba:
                return "Press [B] StepBurn, [A] BurnAll (all tiers), or [X] Test Row 1 only. [Bksp] -> Stage 5.", "green"
            return "Press [B] for step-by-step burn (or [X] for Test Row 1 only). [Bksp] returns to Stage 5.", "green"
        if st._verify_owed() and not st._armed_or_cold_cycle_required():
            return "Cold verify owed -> press [7] or [Enter] for Stage 7 [V] Capture cold post-burn snap & verify.", "yellow"
        if st._is_suspect() and not st._armed_or_cold_cycle_required():
            return "%s (burn blocked) -> press [7] or [Enter] for %s." % (
                st._suspect_banner_prefix(), _stage7_suspect_hint(st),
            ), "red"
        if st.burn_rc == vb.RC_WINDOW and not st._verify_owed():
            return "Cold-cycle via Stage 7 [C], then hunt a fresh window in Stage 4.", "yellow"
        if st.burn_rc == vb.RC_WRONG_CARD and not st._verify_owed():
            if st._armed_or_cold_cycle_required():
                return (
                    "WRONG CARD detected (rc=5; nothing programmed): "
                    "cold-cycle via Stage 7 [C], then verify physical card / load matching snapshot in Stage 1."
                ), "red"
            return "WRONG CARD detected (nothing programmed): verify physical card / load matching snapshot in Stage 1.", "red"
        if st.burn_rc is not None or st._armed_or_cold_cycle_required():
            return "Burn/arm done -> press [Enter] or [7] for Stage 7 [C] Cold Cycle & [V] Verify.", "cyan"
        return "Gates not ready -> press [Bksp] to Stage 5 and complete [R] VerifyAll + [C] Confirm.", "yellow"
    # Stage 7
    if st._armed_or_cold_cycle_required():
        return "Step 1: Press [C] for verified cold power cycle (45s off-wait floor, normal boot).", "yellow"
    if st.verify_clear_refused and st._verify_owed():
        ref_reason = st.verify_clear_refused_reason or "plan/snapshot mismatch"
        if st.can_abandon_verify_required()[0]:
            ab_card = st._abandon_card_label()
            return (
                "VERIFY CLEAR REFUSED: %s; verify_required still active "
                "(restore matching files for [V], or press [A] ABANDON %s)." % (ref_reason, ab_card)
            ), "red"
        return (
            "VERIFY CLEAR REFUSED: %s; verify_required still active "
            "(run Stage 7 [V] with matching burned files)." % ref_reason
        ), "red"
    if st._verify_owed():
        can_ab = st.can_abandon_verify_required()[0]
        ab_card = st._abandon_card_label()
        if can_ab and st._verify_failed_needs_abandon():
            lvr = st._effective_last_verify_rc()
            return (
                "Cold verify failed (rc=%s) -> press [A] AbandonVerify (ABANDON %s) or ./cimp burn resolve --card %s."
                % (lvr if lvr is not None else "?", ab_card, ab_card)
            ), "red"
        if st.cold_cycled and st.cycle_boot_id:
            if can_ab:
                return "Cold verify owed -> press [V] Capture cold post-burn snap & verify (or owner-only [A] ABANDON %s)." % ab_card, "yellow"
            return "Cold verify owed -> press [V] Capture cold post-burn snap & verify.", "yellow"
        return "Cold verify owed -> press [C] Cold Cycle, then [V] Capture cold post-burn snap & verify.", "yellow"
    if (_media_acked(st) and not st._is_suspect()
            and st.verify_rc in (getattr(vb, "RC_MEDIA_UNVERIFIED", 7), getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8))):
        if st.verify_rc == getattr(vb, "RC_MEDIA_UNVERIFIED", 7):
            return "Media acknowledged for %s (MEDIA OK); Yellow pass complete. Safe to press [Q] to quit." % st.media_acked_card, "green"
        return "Media acknowledged for %s (MEDIA OK); Stage 1 [L] the verified post-burn snap for remaining rows." % st.media_acked_card, "green"
    if st.verify_rc == getattr(vb, "RC_MEDIA_UNVERIFIED", 7):
        if st._is_suspect():
            return "Card SUSPECT after burn fault; run functional NVDEC / NVJPG / OFA media test & press [S] AckSuspect ([U] disabled).", "red"
        return "Run functional NVDEC / NVJPG / OFA media decode test ([U] disabled); register bits alone do not prove healthy engines.", "yellow"
    if st.verify_rc == getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8):
        eff_burn_rc = st._effective_last_burn_rc()
        if _is_clean_partial_burn_rc(eff_burn_rc) and not st._is_suspect():
            return (
                "[PARTIAL; MEDIA ENGINES NOT VERIFIED] Run functional NVDEC / NVJPG / OFA media test; "
                "[U] disabled (load verified snap in Stage 1 [L] for a separate extended plan + sweep)."
            ), "yellow"
        rc_lbl = str(eff_burn_rc) if eff_burn_rc is not None else "unknown"
        return (
            "[PARTIAL AFTER FAULT (rc=%s); MEDIA ENGINES NOT VERIFIED] card suspect; [U] disabled; "
            "no retries without owner review ([S] AckSuspect)." % rc_lbl
        ), "red"
    if st.verify_rc == vb.RC_PARTIAL and st.after_snap_path and st.after_info:
        if st._partial_without_fault() and not st._is_suspect():
            _pc0 = _parse_partial_counts(st.verify_output)
            if _pc0 and _pc0[0] == 0:
                return "NOTHING PROGRAMMED (verified on cold boot): press [4] then [G] for a fresh hold with the same plan.", "yellow"
            return "PARTIAL verified (no fault)! Press [U] to reload post-burn snap & plan remaining rows.", "yellow"
        if st._is_burn_suspect_acked() and not st._is_suspect():
            return "PARTIAL verified (SUSPECT acknowledged)! Press [U] to reload post-burn snap & plan remaining rows.", "yellow"
        fault_tag = st._format_fault_burn_tag()
        return (
            "[PARTIAL AFTER FAULT (%s)] card suspect; no retries without owner review ([U] or [S] requires SUSPECT)."
            % fault_tag
        ), "red"
    if st._is_suspect():
        return "%s -> review journal with owner, then press [S] AckSuspect & type SUSPECT." % (
            st._suspect_banner_prefix(),
        ), "red"
    if st._is_media_functional_owed():
        mf_cur = st._get_media_functional_owed() or {}
        mf_card = str(mf_cur.get("card") or st.card_label or "default").strip()
        return (
            "MEDIA TEST OWED (rc=%s) -> run functional NVDEC / NVJPG / OFA tests, then press [K] AckMedia (MEDIA OK %s)."
            % (mf_cur.get("verify_rc", 7), mf_card)
        ), "yellow"
    if replan_needed:
        return replan_txt, "red"
    if st.verify_rc == vb.RC_OK:
        return "ALL TARGETS VERIFIED ON COLD BOOT! Safe to press [Q] to quit.", "green"
    if st.suspect_acked:
        return "SUSPECT acknowledged and cleared. Capture a fresh cold snapshot (Stage 1 [R]) or press [4] for a fresh hunt.", "cyan"
    if (_card_is_finished(st) and st.burn_rc is None and st.last_burn_rc_for_verify is None
            and not st.last_burn_is_legacy_unknown and st.last_clean_refusal_rc is None):
        return "This card is finished. [M] memory test, [D] diagnostics; [V] is only for right after a burn.", "green"
    if not st.cold_cycled or not st.cycle_boot_id:
        return "Step 1: Press [C] for verified cold power cycle (45s off-wait floor, normal boot).", "yellow"
    if st.last_clean_refusal_rc == vb.RC_WRONG_CARD:
        return WRONG_CARD_NEXT, "red"
    if st.last_clean_refusal_rc in (vb.RC_REFUSED, vb.RC_WINDOW):
        return "Nothing was programmed; press [G] in Stage 4 for a fresh hold.", "green"
    if st.last_cycle_cleared_arm_check:
        return "Cold boot verified; arm-check cleared (no fuse verify owed). Press [G] in Stage 4 for a fresh hold.", "green"
    if st.last_burn_rc_for_verify is None and not st.last_burn_is_legacy_unknown and st.burn_rc is None:
        return "Cold boot verified; nothing owed (bench is clean). Press [1] to start over or [4] to hunt again.", "green"
    return "Step 2: Cold boot verified! Press [V] to capture 512-row snapshot & verify fuses.", "green"


def _paint_busy_status(scr, st: UIState, col: dict[str, int], msg: str) -> None:
    """Log msg and immediately repaint the STATUS bar with a bright [WORKING] banner before blocking work."""
    st.log(msg)
    try:
        h, w = scr.getmaxyx()
        if h >= 2 and w >= 10:
            banner = (" [WORKING] " + msg).ljust(max(1, w - 1))
            attr = col.get("yellow", curses.A_BOLD) | curses.A_REVERSE
            _safe_add(scr, h - 2, 0, banner, attr)
        scr.refresh()
    except curses.error:
        pass


def _draw_header_and_footer(scr, st: UIState, col: dict[str, int], hotkeys: str) -> tuple[int, int]:
    h, w = scr.getmaxyx()
    ws = st.watch_snap or {}
    t = ws.get("temp")
    tsrc = "LIVE" if ws.get("temp_source") == "live" else ("STALE" if ws.get("temp_stale") else "LOG")
    t_str = ("%.1fC[%s]" % (t / 10.0, tsrc)) if t is not None else "--"
    lt_str = _live_temp_status_str(st)
    card_desc = st.card_label
    if st.info and st.retired_snapshot_reason:
        card_desc = "%s (snapshot REFUSED: retired)" % st.card_label
    elif st.info:
        s = st.info["summary"]
        card_desc = "%s (SM %d->%d, %d->%dGB%s)" % (st.card_label, s["sm_now"], s["sm_ceiling"], s["gib_now"], s["gib_ceiling"],
                                                  "; pre-burn, verify owed" if st._verify_owed() else "")
    if getattr(st, "demo_mode", False):
        top = " [SIMULATED EXAMPLE] CiMP AIO | %s | %s | %s | temp:%s " % (
            st.profile, st.eff.get("bench_host") or "192.0.2.42", card_desc, t_str)
    else:
        top = " CiMP AIO | %s | %s | %s | temp:%s | live-temp:%s " % (
            st.profile, st.eff.get("bench_host") or "unset", card_desc, t_str, lt_str)
    badge, upd_avail = cupd.format_header_badge(
        getattr(st, "build_info", None),
        getattr(st, "update_info", None),
        max_len=max(10, min(42, w // 3)),
    )
    rtxt = " %s " % badge
    rx = max(0, w - len(rtxt))
    if rx > 12:
        left_part = (top[:rx - 1] + " ") if len(top) >= rx else top.ljust(rx)
        _safe_add(scr, 0, 0, left_part, col["hdr"], rx)
        b_attr = (col["yellow"] | curses.A_BOLD) if upd_avail else col["hdr"]
        _safe_add(scr, 0, rx, rtxt, b_attr, len(rtxt))
    else:
        _safe_add(scr, 0, 0, top.ljust(w), col["hdr"])

    x = 1
    _safe_add(scr, 1, 0, " " * (w - 1), col["dim"])
    short_names = {1: "Welc", 2: "Fuse", 3: "Brf", 4: "Hunt", 5: "Gate", 6: "Burn", 7: "Ver"}
    compact_tabs = (w < 98)
    for num, name in STAGES:
        mark = "*" if num in st.done_stages else ("" if compact_tabs else " ")
        lbl = short_names.get(num, name[:4]) if compact_tabs else name
        tok = "[%d:%s%s]" % (num, lbl, mark)
        attr = col["sel"] if num == st.stage else (col["green"] if num in st.done_stages else col["dim"])
        _safe_add(scr, 1, x, tok, attr)
        x += len(tok) + 1
        if num < 7 and x < w - 3:
            _safe_add(scr, 1, x, ">", col["dim"])
            x += 1 if compact_tabs else 2

    body_top = 3
    if getattr(st, "demo_mode", False):
        dc = getattr(st, "demo_controller", None)
        banner_txt = dc.banner_line(w - 1) if (dc is not None and hasattr(dc, "banner_line")) else " SIMULATED EXAMPLE - OFFLINE DEMO (NO LIVE HARDWARE) "
        _safe_add(scr, 2, 0, banner_txt[:max(1, w - 1)].ljust(max(1, w - 1)), col["yellow"] | curses.A_REVERSE, max(1, w - 1))
        _safe_add(scr, 3, 0, "-" * (w - 1), col["dim"])
        body_top = 4
    else:
        _safe_add(scr, 2, 0, "-" * (w - 1), col["dim"])
    if getattr(st, "demo_mode", False):
        dc = getattr(st, "demo_controller", None)
        next_txt = dc.next_hint() if (dc is not None and hasattr(dc, "next_hint")) else "SIMULATED EXAMPLE: press [N] Next scene, [P] Prev scene, [1-7] Stage, [Q] Quit."
        next_ckey = "yellow"
    else:
        next_txt, next_ckey = _next_step_text(st)
    _safe_add(scr, h - 3, 0, (" NEXT:   " + next_txt).ljust(w - 1), col.get(next_ckey, col["green"]))
    _safe_add(scr, h - 2, 0, (" STATUS: " + st.status_msg).ljust(w - 1), col["cyan"])
    _draw_hotkey_bar(scr, h - 1, w, hotkeys, col)
    return body_top, h - 4


def _draw_bench_conflict_panel(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    """Dedicated red panel rendered across Stages 1..7 on identity conflict, unidentified owed state, or extended-branch state."""
    _h, w = scr.getmaxyx()
    bw = max(24, w - 4)
    y = top
    kind = st.bench_conflict_kind or "conflict"
    if kind == "unidentified_owed":
        hdr = " UNIDENTIFIED OWED BENCH STATE (ALL BENCH ACTIONS BLOCKED) "
        intro = (
            "An identity-less profile or legacy bench-state file still owes armed/verify/suspect/replan state. "
            "Set explicit bench_mac on the named profile (or run burnstate rebind) before continuing."
        )
    elif kind == "extended_state":
        hdr = " EXTENDED-BRANCH STATE DETECTED (ALL BENCH ACTIONS BLOCKED) "
        intro = (
            "Extended-branch burnstate or sidecar state was detected on this bench. "
            "This core build refuses to overwrite or ignore extended state."
        )
    else:
        hdr = " BENCH IDENTITY CONFLICT (ALL BENCH ACTIONS BLOCKED) "
        intro = (
            "Multiple bench profiles or burnstate files disagree on bench identity. "
            "This is NOT a bench lock-busy error and NOT a SUSPECT card."
        )
    _safe_add(scr, y, 2, hdr.ljust(min(bw, w - 3)), col["red"] | curses.A_REVERSE, bw)
    y += 2
    if y <= bot:
        for ln in _wrap_text(intro, bw, max_lines=3):
            if y > bot:
                break
            _safe_add(scr, y, 2, ln, col["yellow"], bw); y += 1
        y += 1
    if st.bench_conflict_profiles and y <= bot:
        _safe_add(scr, y, 2, "Conflicting profiles: %s" % ", ".join(st.bench_conflict_profiles), col["title"], bw); y += 1
    if st.bench_conflict_files and y <= bot:
        _safe_add(scr, y, 2, "Conflicting files:", col["title"], bw); y += 1
        for fp in st.bench_conflict_files[:6]:
            if y > bot - 4:
                break
            _safe_add(scr, y, 4, _display_path(fp), col["red"], bw - 2); y += 1
    if st.bench_conflict_msg and y <= bot - 3:
        _safe_add(scr, y, 2, "Details:", col["title"], bw); y += 1
        for ln in _wrap_text(st.bench_conflict_msg, bw - 2, max_lines=5):
            if y > bot - 3:
                break
            _safe_add(scr, y, 4, ln, col["red"], bw - 2); y += 1
        y += 1
    if kind == "extended_state":
        if y <= bot:
            _safe_add(scr, y, 2, "HOW TO RESOLVE: exit UI with [Q] and clear/finish extended state on the extended build.", col["cyan"], bw)
        return
    rebind_cmd = st.bench_conflict_rebind_cmd or ("./cimp burnstate rebind --profile %s" % st.profile)
    if y <= bot - 1:
        _safe_add(scr, y, 2, "HOW TO RESOLVE (exit UI with [Q], then run on a real TTY):", col["cyan"], bw); y += 1
    if kind == "unidentified_owed" and y <= bot - 1:
        _safe_add(scr, y, 4, "./cimp --profile %s config --set bench_mac=<mac>" % st.profile, col["green"] | curses.A_REVERSE, bw - 2); y += 1
    one_prof = _one_profile_exit_cmds(st.bench_conflict_msg) if kind != "unidentified_owed" else []
    if one_prof:
        for oc in one_prof:
            if y > bot:
                break
            _safe_add(scr, y, 4, oc, col["green"] | curses.A_REVERSE, bw - 2); y += 1
        if y <= bot:
            _safe_add(scr, y, 4, "Run one of these (rebind cannot merge two profiles of one physical bench).", col["yellow"], bw - 2); y += 1
        return
    if y <= bot:
        _safe_add(scr, y, 4, rebind_cmd, col["green"] | curses.A_REVERSE, bw - 2); y += 1
    if y <= bot:
        _safe_add(scr, y, 4, "Confirm with exact typed word: REBIND %s" % st.profile, col["yellow"], bw - 2); y += 1


def _draw_stage1(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    split = w // 2 if wide else w
    lw = max(20, split - 3)
    y = top
    _safe_add(scr, y, 2, "STAGE 1: WELCOME & BENCH CHECK", col["cyan"], lw); y += 1
    _safe_add(scr, y, 2, "CMP 170HX AIO Console (8 GB Pico VFI | press [0] for 10 GB Software RIR)", col["dim"], lw); y += 1
    _dcls = getattr(st, "detected_cls", None) or {}
    if _dcls.get("mode") in ("10g", "mixed") and y <= bot:
        if int(_dcls.get("unreadable_count") or 0) > 0:
            _banner = "PCI SCAN INCOMPLETE (unreadable sysfs): Pico check active | [0] 10 GB Mode"
            _bcol = col["yellow"] | curses.A_REVERSE
        elif _dcls.get("mode") == "10g":
            _banner = "10 GB DETECTED (NO Pico needed): press [0] for 10 GB Software AIO TUI"
            _bcol = col["green"] | curses.A_REVERSE
        else:
            _banner = "MIXED 8 GB + 10 GB DETECTED: [0] 10 GB Software AIO | stay here for 8 GB Pico"
            _bcol = col["green"] | curses.A_REVERSE
        _safe_add(scr, y, 2, _banner, _bcol, lw); y += 1
    elif _dcls.get("mode") == "none" and _dcls.get("other_nvidia_ids") and y <= bot:
        _safe_add(scr, y, 2, "Non-GA100 NVIDIA GPU(s) ignored: %s" % ", ".join(_dcls["other_nvidia_ids"]), col["dim"], lw); y += 1
    missing_id, _missing_msg = st._missing_bench_identity()
    if st.profile_unconfigured():
        _safe_add(scr, y, 2, "No bench profile configured yet: exit ([Q]) and run ./cimp config first.", col["yellow"], lw); y += 1
    if missing_id and y <= bot:
        _safe_add(scr, y, 2, "BENCH IDENTITY MISSING: bench actions blocked", col["red"] | curses.A_REVERSE, lw); y += 1
        cfg_cmd = "Run: ./cimp --profile %s config --set bench_mac=<mac>" % st.profile
        for cln in _wrap_text(cfg_cmd, lw, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 2, cln, col["red"], lw); y += 1
    elif not st.profile_unconfigured():
        y += 1 if wide else 0

    _safe_add(scr, y, 2, "Bench Profile", col["title"], lw); y += 1
    _safe_add(scr, y, 4, "Host:  %s   MAC: %s" % (st.eff.get("bench_host") or "unset", st.eff.get("bench_mac") or "unset"), 0, lw - 2); y += 1
    _pmode_s1 = (st.eff.get("power") or "").strip().lower()
    _ptarget_s1 = (
        (st.eff.get("wol_mac") or st.eff.get("bench_mac") or "-")
        if _pmode_s1 == "wol"
        else (st.eff.get("ipmi_host") or "-")
    )
    _pbtn_s1 = "WoL Wake" if _pmode_s1 == "wol" else ("IPMI ON" if _pmode_s1 == "ipmi" else "Power ON")
    _safe_add(scr, y, 4, "Power: %s (%s)   HotPlugMask: %d   Pico: %s" % (
        st.eff.get("power"), _ptarget_s1, st.eff.get("mask_pciehp", 0),
        _pico_label(st.eff.get("pico_port"))), 0, lw - 2); y += (2 if wide else 1)

    _safe_add(scr, y, 2, "Live Bench Checks ([T] test, [F] MAC, [P] %s)" % _pbtn_s1, col["title"], lw); y += 1
    max_check_y = (bot - 1) if wide else min(bot - 6, y + 4)
    if not st.bench_checks:
        if y <= max_check_y:
            _safe_add(scr, y, 4, "(press [T] to verify bench SSH / Pico / HotPlug+)", col["dim"], lw - 2); y += 1
    else:
        shown = 0
        for tag, detail in st.bench_checks:
            if y > max_check_y:
                rem = len(st.bench_checks) - shown
                if rem > 0 and y <= bot - 5:
                    _safe_add(scr, y, 4, "... (%d more checks; widen >=100x30 for full list)" % rem, col["dim"], lw - 2)
                    y += 1
                break
            attr = col["green"] if tag == "PASS" else (col["red"] if tag == "FAIL" else col["yellow"])
            _safe_add(scr, y, 4, "%-4s" % tag, attr, 5)
            _safe_add(scr, y, 10, detail, 0, max(10, split - 12))
            y += 1
            shown += 1

    rx = split + 2 if wide else 2
    ry = top if wide else (y + 1)
    rw = max(20, w - rx - 1)
    if wide:
        for ly in range(top, bot + 1):
            _safe_add(scr, ly, split, "|", col["dim"])
    if ry <= bot:
        _safe_add(scr, ry, rx, "Cold Card Read (512-Row Snapshot)", col["title"], rw); ry += 1
    if st.info:
        s = st.info["summary"]
        verify_owed_s1 = st._verify_owed()
        if ry <= bot:
            if st.retired_snapshot_reason:
                _safe_add(scr, ry, rx + 2, "REFUSED (RETIRED): %s" % os.path.basename(st.snap_path), col["red"], rw - 2); ry += 1
            elif verify_owed_s1:
                _safe_add(scr, ry, rx + 2, "LAST VERIFIED (before the unverified burn): %s" % os.path.basename(st.snap_path),
                          col["yellow"], rw - 2); ry += 1
            else:
                _safe_add(scr, ry, rx + 2, "LOADED: %s" % os.path.basename(st.snap_path), col["green"], rw - 2); ry += 1
        if ry <= bot and wide:
            _safe_add(scr, ry, rx + 2, "SHA256: %s..." % st.snap_sha[:24], col["dim"], rw - 2); ry += 1
        if ry <= bot:
            _safe_add(scr, ry, rx + 2, "Compute: SM %d -> %d (%+d SMs)  GPC %s->%s" % (
                s["sm_now"], s["sm_ceiling"], s["sm_delta"], s["gpc_disable"], s["gpc_defective"]), 0, rw - 2); ry += 1
        if ry <= bot:
            _safe_add(scr, ry, rx + 2, "Memory:  %d/12 (%d GB) -> %d/12 (%d GB)  80GB-proven=%s" % (
                s["active_fbp_now"], s["gib_now"], s["active_fbp_ceiling"], s["gib_ceiling"],
                "yes" if s["memory_proven_80g"] else "no"), 0, rw - 2); ry += 1
        if ry <= bot and verify_owed_s1:
            _safe_add(scr, ry, rx + 2, "FF rows: stale until Stage 7 [V] verifies the last burn (rows burned since)",
                      col["yellow"], rw - 2); ry += 1
        elif ry <= bot:
            _safe_add(scr, ry, rx + 2, "FF rows: %d used, next row %d, %d free (reserve %d)" % (
                s["ff_used"], s["ff_next_row"], s["ff_rows_free"], fc.RESERVE_ROWS), 0, rw - 2); ry += 1
        if st.retired_snapshot_reason and ry <= bot:
            for rln in _wrap_text(
                "[RETIRED SNAPSHOT] Snapshot retired/abandoned; press [R] for fresh cold capture.",
                rw - 2, max_lines=2,
            ):
                if ry > bot:
                    break
                _safe_add(scr, ry, rx + 2, rln, col["red"] | curses.A_REVERSE, rw - 2); ry += 1
        if ry <= bot:
            pp_s1 = st._get_partial_pending()
            if pp_s1:
                for pln in _wrap_text(cp.format_partial_pending_warning(pp_s1[0], include_force_hint=False),
                                      rw - 2, max_lines=3):
                    if ry > bot:
                        break
                    _safe_add(scr, ry, rx + 2, pln, col["red"] | curses.A_REVERSE, rw - 2); ry += 1
            elif st._burn_fault_uncycled():
                for pln in _wrap_text(st._burn_fault_uncycled(), rw - 2, max_lines=3):
                    if ry > bot:
                        break
                    _safe_add(scr, ry, rx + 2, pln, col["red"] | curses.A_REVERSE, rw - 2); ry += 1
            elif st._armed_or_cold_cycle_required():
                _safe_add(scr, ry, rx + 2, "COLD CYCLE REQUIRED (bench armed/burned) -> Stage 7 [C].", col["yellow"], rw - 2); ry += 1
            elif st._is_suspect():
                _safe_add(scr, ry, rx + 2, "%s: bench blocked -> %s." % (st._suspect_banner_prefix(), _stage7_suspect_hint(st)), col["red"] | curses.A_REVERSE, rw - 2); ry += 1
            elif verify_owed_s1:
                _safe_add(scr, ry, rx + 2, "VERIFY OWED: press [7] then [V] before planning.", col["yellow"], rw - 2); ry += 1
            elif st.retired_snapshot_reason:
                pass
            elif st._replan_required_active() and not st._fresh_replan_ready():
                for rln in _wrap_text(
                    ("REPLAN REQUIRED: %s" % SAME_BOOT_REPLAN_TXT) if st._replan_capture_same_boot() else
                    "REPLAN REQUIRED: press [R] for fresh cold capture -> Stage 2 -> Stage 3.",
                    rw - 2, max_lines=3,
                ):
                    if ry > bot:
                        break
                    _safe_add(scr, ry, rx + 2, rln, col["red"] | curses.A_REVERSE, rw - 2); ry += 1
            elif st.plan_already_completed:
                _safe_add(scr, ry, rx + 2, "COMPLETE: plan already verified -> press [R] for fresh cold capture or [Q].", col["green"], rw - 2); ry += 1
            else:
                _safe_add(scr, ry, rx + 2, "Ready! Press [Enter] for Stage 2: Fuse Checkboxes.", col["green"], rw - 2); ry += 1
    else:
        if st._is_suspect() and ry <= bot:
            _safe_add(scr, ry, rx + 2, "%s: bench blocked -> %s." % (st._suspect_banner_prefix(), _stage7_suspect_hint(st)), col["red"] | curses.A_REVERSE, rw - 2); ry += 1
        if st.plan_already_completed and ry <= bot:
            _safe_add(scr, ry, rx + 2, "COMPLETE: plan already verified -> press [R] for fresh cold capture or [Q].", col["green"], rw - 2); ry += 1
        if ry <= bot:
            _safe_add(scr, ry, rx + 2, "No cold snapshot loaded yet.", col["yellow"], rw - 2); ry += 1
        if ry <= bot:
            _safe_add(scr, ry, rx + 2, "Press [R] cold read ([E] with --ext for MIG/media), or [L] to load.", 0, rw - 2); ry += 1

    suppress_last_burn = bool(
        (st.plan_already_completed or st.retired_snapshot_reason)
        and not st._armed_or_cold_cycle_required()
        and not st._verify_owed()
    )
    if not suppress_last_burn and st.burn_note and ry <= bot:
        for ln in _wrap_text("Last burn (%s): %s" % (st.card_label, st._past_burn_note(st.burn_note)), rw - 2, max_lines=2):
            if ry > bot:
                break
            _safe_add(scr, ry, rx + 2, ln, col["yellow"], rw - 2)
            ry += 1
    elif not suppress_last_burn and st.persisted_burn_note and st.persisted_burn_card == st.card_label and ry <= bot:
        for ln in _wrap_text("Earlier session (%s): %s" % (st.persisted_burn_card, st._past_burn_note(st.persisted_burn_note)), rw - 2, max_lines=2):
            if ry > bot:
                break
            _safe_add(scr, ry, rx + 2, ln, col["dim"], rw - 2)
            ry += 1

    if wide and ry < bot - 2:
        ry += 1
        _safe_add(scr, ry, rx, "Recent Activity", col["title"], rw); ry += 1
        for line in st.activity[-max(1, bot - ry):]:
            if ry > bot:
                break
            _safe_add(scr, ry, rx + 2, line, col["dim"], rw - 2)
            ry += 1
    elif not wide and ry <= bot:
        _safe_add(scr, bot, 2, "(widen to >=100x30 for side-by-side layout)", col["dim"], lw)


def _draw_stage2(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    split = max(54, int(w * 0.54)) if wide else w
    lw = max(20, split - 3)
    y = top
    _safe_add(scr, y, 2, "STAGE 2: CARD X-RAY & INTERACTIVE FUSE CHECKBOXES", col["cyan"], lw); y += 1
    if not st.info or not st.ext_fuses:
        _safe_add(scr, y + 1, 4, "No cold snapshot loaded. Press [1] to go back and read/load your card.", col["yellow"], lw)
        return

    ok_red_rdy, _ = st.red_unlock_ready()
    red_locked_hdr = (
        "RED - LOCKED ([R] unlocks +4 SM RECONFIG, NVLink, A100/ECC; 1-shot or Pass 2)"
        if (not st.red_unlocked and ok_red_rdy)
        else "RED - LOCKED (NOT OFFERED: A100 MAGIC_D)"
        if st.red_unlocked
        else "RED - LOCKED (load cold snapshot first, then [R] unlocks)"
    )
    section_headers = {
        ("green", False): ("GREEN - CORE (DEFAULT ON: Compute, Memory, PCIe)", col["green"]),
        ("green", True): ("GREEN - OPT-IN (OFF BY DEFAULT: MIG/SYS_PIPE, NVDEC, NVJPG+OFA)", col["green"]),
        ("red", True): ("RED - OPT-IN (all OFF; [Spc] toggle, [R] A100 preset, [=] already set)", col["red"]),
        ("red", False): (red_locked_hdr, col["red"]),
    }
    # Build display rows so small terminals can scroll cleanly while keeping fuse_cursor visible
    rows_to_draw: list[tuple[str, int | None, str, int]] = []
    last_section = None
    cur_row_idx = 0
    for idx, item in enumerate(st.ext_fuses):
        sec = (item["tier"], bool(item.get("opt_in")))
        if sec != last_section:
            last_section = sec
            htxt, hattr = section_headers.get(sec, (item["tier"].upper(), col["title"]))
            rows_to_draw.append(("hdr", None, htxt, hattr))
        already_done = bool(item["burnable"] and item.get("has_change") is False)
        ineligible = bool(
            item["burnable"]
            and item.get("live_regs_ok") is False
            and (item.get("tier") == "red" or already_done)
        )
        if item["burnable"]:
            if ineligible:
                box = "[!]"
            elif already_done and not st.groups.get(item["key"], False):
                box = "[=]"
            elif st.groups.get(item["key"], False):
                box = "[x]"
            else:
                box = "[ ]"
        else:
            box = "[!]"
        is_cur = (idx == st.fuse_cursor)
        line = " %s %-31s %s" % (box, item["label"][:31], item["current"])
        if is_cur:
            attr = col["sel"]
            cur_row_idx = len(rows_to_draw)
        elif item["burnable"]:
            if st.groups.get(item["key"]):
                if item["tier"] == "red":
                    attr = col["yellow"] if item.get("live_regs_ok") is False else col["red"]
                else:
                    attr = col["yellow"] if (item.get("opt_in") and item.get("live_regs_ok") is False) else col["green"]
            elif ineligible:
                attr = col["red"]
            else:
                attr = col["dim"]
        else:
            attr = col["red"]
        rows_to_draw.append(("item", idx, line[:lw].ljust(min(lw, len(line))), attr))
    # Informational only: never an item, so the cursor and toggles cannot reach it and no plan ever includes it.
    try:
        ecc_line = " [!] " + cp.decode_ecc_column_fuses(st.info["snap"]["rows"])["summary"]
    except (KeyError, TypeError):
        ecc_line = ""
    if ecc_line and not st.red_unlocked:
        rows_to_draw.append(("info", None, ecc_line[:lw], col["red"]))

    detail_rows = 5 if wide else 6
    avail_list = max(3, (bot - detail_rows) - y)
    start_row = 0
    if len(rows_to_draw) > avail_list and cur_row_idx >= avail_list:
        start_row = min(len(rows_to_draw) - avail_list, cur_row_idx - avail_list + 2)
    for _kind, _idx, txt, attr in rows_to_draw[start_row:start_row + avail_list]:
        _safe_add(scr, y, 2, txt, attr, lw)
        y += 1

    cur = st.ext_fuses[st.fuse_cursor]
    dy = max(y, bot - detail_rows + 1)
    if dy <= bot:
        _safe_add(scr, dy, 2, "-" * lw, col["dim"], lw); dy += 1
    if dy <= bot:
        _safe_add(scr, dy, 2, "Selected: %s  (%s)" % (cur["label"], cur["coords"]), col["title"], lw); dy += 1
    if dy <= bot and cur["key"] in STAGE2_EXPLAIN:
        btxt, bcol, bdesc = STAGE2_EXPLAIN[cur["key"]]
        _safe_add(scr, dy, 2, "%s %s" % (btxt, bdesc), col.get(bcol, col["cyan"]), lw); dy += 1
    if dy <= bot:
        _safe_add(scr, dy, 2, "Replay:   %s  |  Target: %s" % (cur["raw_replay"], cur["target"]), col["dim"], lw); dy += 1
    if dy <= bot:
        if cur["lock_reason"]:
            note = cur["lock_reason"]
            attr = col["red"]
        elif cur.get("live_regs_note"):
            note = cur["live_regs_note"]
            attr = col["yellow"]
        elif cur.get("burnable") and cur.get("has_change") is False and not st.groups.get(cur["key"], False):
            note = "ALREADY AT TARGET ON SILICON (0 records needed; [Space] prompts OVERRIDE)"
            attr = col["cyan"]
        else:
            note = cur["detail"]
            if cur["key"] in st.media_keep_off:
                sw_bn = os.path.basename(st.media_sweep_path) if st.media_sweep_path else "<sweep>"
                mv_s = ("%#04x" % st.media_keep_off[cur["key"]]) if cur["key"] == "nvdec" else str(st.media_keep_off[cur["key"]])
                note = "media_keep_off.%s=%s (%s) | %s" % (cur["key"], mv_s, sw_bn, note)
            attr = col["green"]
        _safe_add(scr, dy, 2, note, attr, lw); dy += 1

    if not wide and dy <= bot:
        prev = st.preview or {}
        if st.retired_snapshot_reason:
            _safe_add(scr, dy, 2, "[RETIRED SNAPSHOT] Run Stage 1 [R] fresh cold capture before locking.", col["red"] | curses.A_REVERSE, lw)
        elif prev.get("state") == "ok" and prev.get("plan"):
            pl = prev["plan"]
            n_ff = len(pl["records"])
            n_col = len(pl.get("column_writes") or ())
            ff_span = ("%d..%d" % (pl["records"][0]["row"], pl["records"][-1]["row"])) if n_ff else "none"
            summary_s = "Plan: %d FF (%s), %d col | widen >=100x30 for full table" % (n_ff, ff_span, n_col)
            _safe_add(scr, dy, 2, summary_s, col["cyan"], lw)
        else:
            _safe_add(scr, dy, 2, "(widen to >=100x30 for side-by-side plan preview)", col["dim"], lw)

    if wide:
        for ly in range(top, bot + 1):
            _safe_add(scr, ly, split, "|", col["dim"])
        rx = split + 2
        rw = w - rx - 1
        ry = top
        _safe_add(scr, ry, rx, "LIVE COMPUTED PLAN PREVIEW (Python ffcheck + Node)", col["title"], rw); ry += 1
        adv_s = st.advanced_options_summary()
        if adv_s:
            _safe_add(scr, ry, rx, "ADV FLAGS ([X]): %s" % adv_s, col["yellow"], rw); ry += 1
        s = st.info["summary"]
        gpc_line = " ".join("G%d:%d->%d" % (g["gpc"], g["sm_now"], g["sm_ceiling"]) for g in s["per_gpc"])
        if len(gpc_line) > rw:
            gpc_line = " ".join(
                ("G%d:%d" % (g["gpc"], g["sm_now"])) if g["sm_now"] == g["sm_ceiling"] else ("G%d:%d>%d" % (g["gpc"], g["sm_now"], g["sm_ceiling"]))
                for g in s["per_gpc"]
            )
        _safe_add(scr, ry, rx, gpc_line, col["dim"], rw); ry += 1
        prev = st.preview or {}
        pstate = prev.get("state", "empty")
        if st.retired_snapshot_reason:
            _safe_add(scr, ry, rx, "[RETIRED SNAPSHOT] Abandoned/retired snapshot cannot be locked.", col["red"] | curses.A_REVERSE, rw); ry += 1
            if ry <= bot:
                _safe_add(scr, ry, rx, "Press [1] then [R] for a fresh cold capture on a new boot.", col["red"], rw); ry += 1
        elif pstate == "ok" and prev.get("plan") and prev.get("check"):
            pl = prev["plan"]
            cs = prev["check"]["summary"]
            col_ws = pl.get("column_writes") or []
            if pl["records"]:
                hdr_s = "PLAN READY: %d FF (rows %d..%d)%s, %d free left" % (
                    len(pl["records"]), pl["records"][0]["row"], pl["records"][-1]["row"],
                    (" + %d col" % len(col_ws)) if col_ws else "",
                    cs["rows_left"],
                )
            else:
                hdr_s = "PLAN READY: %d one-shot column write(s), 0 FF rows consumed" % len(col_ws)
            _safe_add(scr, ry, rx, hdr_s, col["green"], rw); ry += 1
            _safe_add(scr, ry, rx, "SM %d->%d | FBP %#x->%#x (%d->%d GB) | Groups: %s" % (
                cs["sm_ceiling_before"], cs["sm_ceiling_after"], cs["fbp_before"], cs["fbp_after"],
                cs["gib_before"], cs["gib_after"], ",".join(pl["groups"])), col["cyan"], rw); ry += 2
            for j, cw in enumerate(col_ws):
                if ry >= bot - 1:
                    break
                cw_s = "C%d. r%3d b%2d wdata=%#010x %#010x->%#010x %s" % (
                    j + 1, cw["row"], cw["bit"], cw["delta_mask"], cw["before"], cw["after"], cw["group"]
                )
                _safe_add(scr, ry, rx, cw_s, col["red"], rw)
                ry += 1
            for i, r in enumerate(pl["records"]):
                if ry >= bot - 1:
                    _safe_add(scr, ry, rx, "... (%d more records)" % (len(pl["records"]) - i), col["dim"], rw)
                    break
                tag = " <-TEST" if i == 0 else ""
                rec_s = "%2d. r%3d %#010x c%db%2d %#06x->%#06x %s%s" % (
                    i + 1, r["row"], r["word"], r["chain"], r["block"], r["old"], r["new"],
                    ",".join(r["fields"])[:18], tag)
                _safe_add(scr, ry, rx, rec_s, col["yellow"] if i == 0 else 0, rw)
                ry += 1
        elif pstate == "noop":
            _safe_add(scr, ry, rx, "NO-OP: card already matches all selected green targets.", col["green"], rw); ry += 1
        else:
            _safe_add(scr, ry, rx, prev.get("detail", "Select green checkboxes to preview plan."), col["yellow"], rw); ry += 1
        if st.red_unlocked and bot - ry >= 6:
            gy = max(ry + 1, bot - 5)
            _info_r = _snapshot_regs(st.info)
            try:
                _cur_devid = int(str(_info_r.get("DEVIDA") or 0), 0) & 0xFFFF
            except (TypeError, ValueError):
                _cur_devid = 0
            if _cur_devid == 0x20B5:
                _safe_add(scr, gy, rx, "A100 status: silicon DEVIDA is already 0x20B5 (native A100).", col["green"], rw); gy += 1
                _safe_add(scr, gy, rx, "  - Use Stage 7 [T] Media/ECC and [M] -> [R] HBM soak to verify.", col["dim"], rw); gy += 1
                _safe_add(scr, gy, rx, "  - Re-flashing A100 VBIOS is only needed in recovery mode (<128G BAR1).", col["dim"], rw)
            else:
                _safe_add(scr, gy, rx, "A100 order (never flash A100 VBIOS before DEVIDA=0x20B5):", col["yellow"], rw); gy += 1
                _safe_add(scr, gy, rx, "  1. Back up stock .rom + .ifr FIRST (Stage 2 [K] or cimp a100 backup)", col["dim"], rw); gy += 1
                _safe_add(scr, gy, rx, "  2. Burn Green+Yellow+Red+DEVIDA->0x20B5 (1-shot [R]->ALL or 2-pass)", col["dim"], rw); gy += 1
                _safe_add(scr, gy, rx, "  3. Cold verify 0x20B5, THEN flash A100 VBIOS last (Stage 7 [F])", col["dim"], rw)
        if bot - 1 > ry:
            core_on = [g for g in cp.PROVEN_GROUPS if st.groups.get(g)]
            ext_on = [g for g in cp.EXTENDED_GROUPS if st.groups.get(g)]
            ok_y_rdy, _ = st.yellow_all_ready()
            ok_r_rdy, _ = st.red_unlock_ready()
            core_s = ("Core: " + ",".join(core_on)) if core_on else "Core: OFF"
            ext_s = ("Opt-in(unproven): " + ",".join(ext_on)) if ext_on else (
                "Opt-in: ready (--ext)" if ok_y_rdy else "Opt-in: needs --ext snap"
            )
            red_on = st.selected_red_groups()
            red_s = ("Red: " + ",".join(red_on)) if red_on else (
                "Red: unlocked ([R]=ALL/A100)" if st.red_unlocked else (
                    "Red: [R] to unlock" if ok_r_rdy else "Red: locked."
                )
            )
            _safe_add(scr, bot, rx, "%s | %s | %s" % (core_s, ext_s, red_s), col["dim"], rw)


def _draw_stage3(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    split = w // 2 if wide else w
    lw = max(20, split - 3)
    y = top
    _safe_add(scr, y, 2, "STAGE 3: PLAN LOCK & PRE-HUNT BRIEF", col["cyan"], lw); y += 2

    if not st.prehunt_brief:
        if st.retired_snapshot_reason:
            _safe_add(scr, y, 4, "[RETIRED SNAPSHOT] Snapshot retired/abandoned; lock blocked.", col["red"] | curses.A_REVERSE, lw - 2); y += 1
            _safe_add(scr, y, 4, "Return to Stage 1 ([1]) and press [R] for a fresh cold capture.", col["red"], lw - 2)
            return
        if st._replan_required_active() and not st._fresh_replan_ready():
            _safe_add(scr, y, 4, "[REPLAN REQUIRED] Fresh cold capture required before locking.", col["red"] | curses.A_REVERSE, lw - 2); y += 1
            _safe_add(scr, y, 4, "Return to Stage 1 ([1]) and press [R] on a new boot first.", col["red"], lw - 2)
            return
        _safe_add(scr, y, 4, "Press [S] to lock plan (0600) + sync to bench (recommended),", col["yellow"], lw - 2); y += 1
        _safe_add(scr, y, 4, "or press [L] to lock locally first without touching the bench.", col["dim"], lw - 2)
        return

    b = st.prehunt_brief
    checks = [
        ("Python ffcheck + Node cross-check", b.get("crosscheck_passed"), False),
        ("Plan saved 0600 + SHA-256 locked", bool(st.plan_sha), False),
        ("Cold snapshot SHA-256 locked", bool(st.snap_sha), False),
        ("Zero die IDs / local paths scrubbed", b["invariants"].get("die_id_omitted"), False),
        ("Bench plan synced & SHA verified", st.plan_synced, True),
    ]
    for lbl, ok, is_sync_row in checks:
        if y >= bot - 4:
            break
        tag = "PASS" if ok else "WAIT"
        if is_sync_row and not ok:
            _safe_add(scr, y, 4, "[WAIT]", col["yellow"] | curses.A_REVERSE, 7)
            _safe_add(scr, y, 12, "Not synced yet -> Press [S] now to lock & sync to bench!", col["yellow"], max(10, split - 13))
        else:
            _safe_add(scr, y, 4, "[%-4s]" % tag, col["green"] if ok else col["yellow"], 7)
            _safe_add(scr, y, 12, lbl, 0, max(10, split - 13))
        y += 1

    y += 1
    if y <= bot:
        _safe_add(scr, y, 2, "Locked Artifacts", col["title"], lw); y += 1
    if y <= bot:
        _safe_add(scr, y, 4, "Plan SHA:   %s" % (st.plan_sha[:36] + "..." if st.plan_sha else "-"), 0, lw - 2); y += 1
    if y <= bot:
        _safe_add(scr, y, 4, "Snap SHA:   %s" % (st.snap_sha[:36] + "..." if st.snap_sha else "-"), 0, lw - 2); y += 1
    if y <= bot:
        _safe_add(scr, y, 4, "Repo HEAD:  %s" % (b.get("repo_head", "-")[:36]), 0, lw - 2); y += 1
    if st.prehunt_paths and y <= bot:
        for ln in _wrap_text("Brief:      " + _display_path(st.prehunt_paths[1]), lw - 2, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, ln, col["cyan"], lw - 2); y += 1
        if y <= bot:
            _safe_add(scr, y, 4, "JSON Brief: %s" % _display_path(st.prehunt_paths[0]), col["dim"], lw - 2); y += 1

    y += 1
    if y <= bot:
        if not st.plan_synced:
            _safe_add(scr, y, 4, "Press [S] to sync plan to bench (required before hunting).", col["yellow"], lw - 2); y += 1
        else:
            _safe_add(scr, y, 4, "Synced! Review Brief, then press [Enter] for Stage 4 Auto-Hunt.", col["green"], lw - 2); y += 1
    if not wide and y <= bot:
        _safe_add(scr, bot, 2, "(widen to >=100x30 for side-by-side brief)", col["dim"], lw)

    if wide:
        for ly in range(top, bot + 1):
            _safe_add(scr, ly, split, "|", col["dim"])
        rx = split + 2
        rw = w - rx - 1
        _safe_add(scr, top, rx, "PRE-HUNT VERIFICATION BRIEF (Up/Down scroll)", col["title"], rw)
        lines = cp.format_brief_text(b, title=_brief_title("prehunt", card=st.card_label, brief=b), eff=st.eff).splitlines()
        st.brief_scroll = max(0, min(st.brief_scroll, max(0, len(lines) - (bot - top))))
        for idx, ln in enumerate(lines[st.brief_scroll:]):
            ry = top + 1 + idx
            if ry > bot:
                break
            _safe_add(scr, ry, rx, ln, col["dim"] if ln.startswith("  ") else 0, rw)


def _draw_stage4(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    ws_raw = st.watch_snap or {}
    stale_pre_cycle = st._watch_snap_is_stale_pre_cycle()
    if stale_pre_cycle:
        ws = {"phase": ("IDLE", "cleared by verified cold cycle"), "shots": [], "boots": [], "trips": [], "tally": {}}
        if ws_raw.get("temp_source") == "live":
            for _tk in ("temp", "temp_age", "temp_source", "temp_stale", "trend", "gate", "tmax", "live_temp_on", "live_temp_note"):
                if _tk in ws_raw:
                    ws[_tk] = ws_raw[_tk]
    else:
        ws = ws_raw
    active_dir, hold_since = ("", st.session_start_t) if stale_pre_cycle else st._active_session_run_dir()
    bucket, badge, frame_s = classify_compass_bucket(ws, run_dir=active_dir, session_start_t=hold_since)
    foreign_cli_hold = False
    if bucket in ("goldilocks", "stale_hold") and not active_dir and not st.goldilocks_seen:
        foreign_cli_hold = _is_foreign_cli_hold(st, ws, active_dir)
        bucket = "stale_hold"
        badge = (
            "HOLD from external CLI/other run (not started by this UI)"
            if foreign_cli_hold else
            "HOLD (earlier/other run, not verified)"
        )
    running = st.hunt_alive()
    detached = st.detached_hunt_active()

    y = top
    _safe_add(scr, y, 2, "STAGE 4: LIVE GOLDILOCKS AUTO-HUNT DASHBOARD (0x55/0x57/0x44/0x00 & DSOV COMPASS)", col["cyan"]); y += 1

    strip = format_compass_strip(bucket)
    strip_attr = col["magenta"] if bucket == "goldilocks" else (col["red"] if bucket in ("over", "stall_hold") else col["yellow"])
    _safe_add(scr, y, 2, strip, strip_attr); y += 1
    badge_attr = col["magenta"] if bucket == "goldilocks" else (col["yellow"] if bucket == "stale_hold" else col["title"])
    _safe_add(scr, y, 2, "COMPASS: %-57s  %s" % (badge[:57], frame_s), badge_attr); y += 1
    if st._is_suspect() and y < bot:
        _safe_add(
            scr, y, 2,
            "%s (hunts blocked) -> press [7] -> %s" % (st._suspect_banner_prefix(), _stage7_suspect_hint(st)),
            col["red"] | curses.A_REVERSE, max(20, w - 4),
        )
        y += 1
    _safe_add(scr, y, 2, "-" * max(10, w - 4), col["dim"]); y += 1

    split = max(52, int(w * 0.54)) if wide else w
    lw = max(20, split - 3)
    ly = y
    ph_name, ph_words = ws.get("phase", ("IDLE", "no logs"))
    if bucket == "stale_hold":
        ph_display = (
            "HOLD (external CLI/other run, not this UI: [V] then [R])"
            if foreign_cli_hold else
            "HOLD (hold from before this UI session: [V] then [R])"
        )
        ph_attr = col["yellow"]
    elif (not running and not detached and st.last_hunt_rc is not None
            and ph_name in ("BENCH BOOTING", "POWER CYCLE", "SHOOTING", "PREFLIGHT", "TEMP GATE")):
        ph_display = "%s (ended rc=%d)" % (ph_name, st.last_hunt_rc)
        ph_attr = col["yellow"]
    elif (running or detached) and ph_name == "IDLE":
        ph_display = "STARTING  (waiting for the first runner log)"
        ph_attr = col["yellow"]
    else:
        ph_display = "%s  (%s)" % (ph_name, ph_words)
        ph_attr = col["magenta"] if ph_name == "HOLD" else (col["green"] if ph_name == "SHOOTING" else col["yellow"])
    _safe_add(scr, ly, 2, "PHASE:   %s" % ph_display, ph_attr, lw); ly += 1

    t = ws.get("temp")
    tsrc = "LIVE" if ws.get("temp_source") == "live" else ("STALE" if ws.get("temp_stale") else "LOG")
    tr = ws.get("trend")
    tr_s = "" if tr is None else (" %+.1fC/m" % tr)
    t_attr = col["green"] if tsrc == "LIVE" else (col["yellow"] if tsrc == "STALE" else col["title"])
    lt_str = _live_temp_status_str(st)
    _safe_add(scr, ly, 2, "TEMP:    %s [%s]%s  ([O] live-temp:%s)" % (
        ("%.1f C" % (t / 10.0)) if t is not None else "--", tsrc, tr_s, lt_str), t_attr, lw); ly += 1

    _fcol, fcue = st.cimp.fan_cue(ws) if ws else ("2", "no temperature reading yet")
    _safe_add(scr, ly, 2, "FAN:     %s" % fcue, col["cyan"], lw); ly += 1

    ad = ws.get("adapt") if isinstance(ws, dict) else None
    if ad:
        _safe_add(
            scr, ly, 2,
            "ADAPT:   %s | %s | arm %s | hint %smV | arms=%s tier=%s" % (
                ad.get("regime", "-"), ad.get("phase", "-"), ad.get("arm", "-"),
                ad.get("v_hint", "-"), ad.get("arms", "0"), ad.get("tier", "0"),
            ),
            col["cyan"], lw,
        )
        ly += 1

    eff_trace, eff_desc = st.effective_hunt_plan_info()
    pmode = ("PROBE-ON / TRACE (%s)" % eff_desc) if eff_trace else "PROBE-OFF (production)"
    _safe_add(scr, ly, 2, "PROBE:   %s" % pmode, col["yellow"] if eff_trace else col["green"], lw); ly += 1
    if running:
        r_txt = "RUNNING pid %d" % st.hunt_proc.pid
        r_attr = col["green"]
    elif detached:
        r_txt = ("DETACHED (pid %d)" % st.detached_hunt_pid) if st.detached_hunt_pid else "DETACHED (active lock)"
        r_attr = col["yellow"]
    elif getattr(st, "demo_mode", False) and ph_name == "SHOOTING":
        r_txt = "SIMULATED SWEEP (active)"
        r_attr = col["green"]
    elif getattr(st, "demo_mode", False) and ph_name == "HOLD":
        r_txt = "HOLD PAUSED (simulated)"
        r_attr = col["magenta"]
    else:
        r_txt = "IDLE"
        r_attr = col["dim"]
    _safe_add(scr, ly, 2, "RUNNER:  %s   | NO_ON_HOLD=1 (never burns)" % r_txt, r_attr, lw); ly += 1

    sel_mode = HUNT_MODES[st.hunt_mode_idx]
    shot_cap = st.hunt_plan_shot_cap if st.hunt_plan_custom else int(sel_mode.get("shot_cap") or 0)
    cap_s = (" | cap=%d/boot" % shot_cap) if shot_cap else ""
    if sel_mode["key"] == "adaptive" and not st.hunt_plan_custom:
        ws_sum = st.warm_start_summary()
        ws_txt = ("READY %s (Shot-2 fast start)" % ws_sum) if ws_sum else "none yet (auto-saved on hold)"
        adv_s = st.advanced_options_summary()
        adv_tag = (" | %s" % adv_s) if adv_s else ""
        _safe_add(scr, ly, 2, "WARM:    %s  | sub=%s ([A])%s" % (ws_txt, st.adaptive_submode, adv_tag),
                  col["green"] if ws_sum else (col["yellow"] if adv_s else col["dim"]), lw)
        ly += 1
    if st.hunt_plan_error:
        _safe_add(scr, ly, 2, "PLAN ERR: %s" % st.hunt_plan_error, col["red"], lw); ly += 1
    elif st.hunt_plan_custom:
        _safe_add(scr, ly, 2, "PLAN:    custom %s%s ([L] change/clear)" % (os.path.basename(st.hunt_plan_custom), cap_s), col["cyan"], lw); ly += 1
    elif not wide:
        _safe_add(scr, ly, 2, "MODE:    [%d] %s%s" % (st.hunt_mode_idx + 1, sel_mode["label"], cap_s), col["cyan"], lw); ly += 1
        _safe_add(scr, ly, 2, "DESC:    %s" % sel_mode["desc"], col["dim"], lw); ly += 1

    if st.last_hunt_summary and ly < bot - 1:
        _lr_w = lw if wide else max(20, w - 4)
        # Wrapped, not clipped: the end of the line says what to do next.
        for _lr in _wrap_text("LAST RUN: %s" % st.last_hunt_summary, _lr_w, max_lines=3)[:max(1, bot - 1 - ly)]:
            _safe_add(scr, ly, 2, _lr, col["yellow"], _lr_w); ly += 1

    if wide:
        ry = y
        mode_panel_rows = len(HUNT_MODES) + 2
        for ry_line in range(y, min(y + mode_panel_rows, bot)):
            _safe_add(scr, ry_line, split, "|", col["dim"])
        rx = split + 2
        rw = w - rx - 1
        _safe_add(scr, ry, rx, "HUNT MODE ([1-%d] pick, [A] sub, [L] plan, [G] go)" % len(HUNT_MODES), col["title"], rw); ry += 1
        for i, m in enumerate(HUNT_MODES):
            if ry >= y + len(HUNT_MODES) + 1 or ry >= bot:
                break
            mark = ">" if i == st.hunt_mode_idx else " "
            lbl = m["label"]
            if m["key"] == "adaptive" and st.adaptive_submode != "turbo":
                lbl = "Adaptive (%s) [Thompson]" % st.adaptive_submode
            _safe_add(scr, ry, rx, "%s [%d] %s" % (mark, i + 1, lbl),
                      col["sel"] if i == st.hunt_mode_idx else col["dim"], rw)
            ry += 1
        if ry < bot:
            _note_txt = "Note: %s%s" % (sel_mode["desc"], cap_s)
            if len(_note_txt) > rw and cap_s:
                _keep = max(12, rw - len(cap_s) - 9)
                _note_txt = "Note: %s..%s" % (sel_mode["desc"][:_keep].rstrip(), cap_s)
            _safe_add(scr, ry, rx, _note_txt, col["cyan"], rw)
            ry += 1
        y = max(ly, ry)
    else:
        y = ly

    if y < bot - 2:
        _safe_add(scr, y, 2, "-" * max(10, w - 4), col["dim"]); y += 1
        shots = ws.get("shots") or []
        ta = ws.get("tally") or {}
        gl = ta.get("GOLDILOCKS", 0)
        _safe_add(scr, y, 2, "SHOTS (%d fired, boots %d, trips %d)   GOLDILOCKS: %d" % (
            len(shots), len(ws.get("boots", [])), len(ws.get("trips", [])), gl),
            col["magenta"] if gl else col["title"]); y += 1
        for s in shots[-max(1, bot - y - 1):]:
            if y >= bot:
                break
            when = time.strftime("%H:%M:%S", time.localtime(s["seen"])) if s.get("seen") else "  earlier"
            reg_tag = ("[%s] " % s["regime"][:5]) if s.get("regime") else ""
            knob = "%s%d/vr%d/pw%d/d%d" % (reg_tag, s["v"], s["vr"], s["pw"], s["delay"])
            fr_t = s.get("frame")
            fr = ("DSOV=%s CRC=%s" % (fr_t[0], fr_t[1])) if (fr_t and len(fr_t) >= 2) else ""
            ln = "  %-8s b%-2d %-26s %5sC %-18s %s" % (
                when, s.get("boot", 0), knob[:26],
                ("%.1f" % (s["temp"] / 10.0)) if s.get("temp") else "--",
                fr, s.get("words", ""),
            )
            sattr = col["magenta"] if s.get("key") == "GOLDILOCKS" else (
                col["red"] if s.get("key") in ("lost", "poison") else (
                    col["yellow"] if s.get("key") in ("CRC44", "crcfault", "over") else 0))
            _safe_add(scr, y, 2, ln, sattr)
            y += 1
        if not shots and y < bot:
            _safe_add(scr, y, 4, "(hunt running; waiting for the first shot)" if (running or detached) else
                      "(no shots recorded yet; press [G] to start selected hunt mode)", col["dim"])

    if st.goldilocks_seen and bot >= y:
        _safe_add(scr, bot, 2, ">>> GOLDILOCKS HOLD DETECTED! Press [V] or [Enter] for Stage 5 Hold Gate! <<<", col["magenta"])
    elif not wide and bot > y:
        _safe_add(scr, bot, 2, "(widen to >=100x30 for full mode list)", col["dim"])


def _draw_stage5(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    split = w // 2 if wide else w
    lw = max(20, split - 3)
    y = top
    _safe_add(scr, y, 2, "STAGE 5: HOLD GATE & PRE-BURN BRIEF", col["cyan"], lw); y += 1
    if st._is_suspect() and y < bot - 2:
        _safe_add(
            scr, y, 2,
            "%s: bench blocked -> %s" % (st._suspect_banner_prefix(), _stage7_suspect_hint(st)),
            col["red"] | curses.A_REVERSE, lw,
        )
        y += 1
    else:
        y += 1

    ready, why = st.preburn_ready_for_stage6()
    cs = st.ctrl_status or {}
    probed = st.ctrl_status is not None
    pp_s5 = bool(st._get_partial_pending())
    fault_s5 = bool(st._burn_fault_uncycled())
    consumed_txt = ("CONSUMED / PARTIAL ROW PENDING: owner decision; do NOT cold-boot" if pp_s5
                    else "CONSUMED / KEEP THE POWER ON: read RECOVERY.md first" if fault_s5
                    else "CONSUMED / cold-boot required (Stage 7 [C])")
    ac_tail = "window consumed" if (pp_s5 or fault_s5) else "window consumed: cold-cycle before burn"
    gates = [
        ("Live Goldilocks Window (vfi_burn status)",
         (False if (st.window_consumed or st.require_cold_cycle) else cs.get("window_open"))
         if (probed or st.window_consumed or st.require_cold_cycle) else None,
         consumed_txt if (st.window_consumed or st.require_cold_cycle) else (
             "OPEN (window: open)" if cs.get("window_open") else (cs.get("error") or "not checked; press [R]"))),
        ("Clean Burner/Wrapper Git Tree",
         st.tree_clean,
         "HEAD %s" % st.repo_head[:12] if st.tree_clean else ("DIRTY or non-git" if st.tree_clean is False else "unchecked; press [R]")),
        ("Bench Burner Tools SHA-256 Pinned",
         True if st.tool_shas else (False if probed else None),
         "%d files verified" % len(st.tool_shas) if st.tool_shas else "press [R] to verify"),
        ("Plan & Snapshot SHA-256 Cross-Checked",
         True if st.preburn_local_ok else (False if probed else None),
         ("plan %s...%s" % (
             st.plan_sha[:12],
             ("  opt-in:" + ",".join(g for g in cp.EXTENDED_GROUPS if st.groups.get(g)))
             if any(st.groups.get(g) for g in cp.EXTENDED_GROUPS) else "",
         )) if st.plan_sha else "lock plan in Stage 3 first"),
        ("ArmCheck (USES UP THE HOLD!)",
         st.arm_check_ok,
         ("PASS (%s)" % ac_tail) if st.arm_check_ok else (
             ("FAILED (%s)" % ac_tail) if st.arm_check_ok is False else "optional silicon dry-run; press [A] (uses hold!)")),
        ("Operator & Brief Verification Sign-Off",
         True if (st.ai_confirmed and st.ai_confirmed_sha == _brief_hash(st.preburn_brief, card=st.card_label, eff=st.eff)) else None,
         "CONFIRMED (%s...)" % st.ai_confirmed_sha[:10] if st.ai_confirmed else "press [C] after reviewing brief"),
    ]
    compact_gates = (bot - y) < 16
    for lbl, ok, detail in gates:
        if y >= bot - 3:
            break
        tag = "PASS" if ok is True else ("FAIL" if ok is False else "WAIT")
        attr = col["green"] if ok is True else (col["red"] if ok is False else col["yellow"])
        _safe_add(scr, y, 2, "[%-4s]" % tag, attr, 7)
        if compact_gates:
            _safe_add(scr, y, 10, "%s: %s" % (lbl, detail), col["red"] if ok is False else 0, max(10, split - 11))
            y += 1
        else:
            _safe_add(scr, y, 10, lbl, col["title"], max(10, split - 11))
            y += 1
            det_w = max(10, split - 13)
            max_det_lines = 2 if (ok is False and y < bot - 4) else 1
            for dln in _wrap_text(detail, det_w, max_lines=max_det_lines):
                if y >= bot - 3:
                    break
                _safe_add(scr, y, 12, dln, col["red"] if ok is False else col["dim"], det_w)
                y += 1

    if st.preburn_paths and y < bot - 2:
        brief_disp = _display_path(st.preburn_paths[1])
        for bln in _wrap_text("Pre-Burn Brief: " + brief_disp, lw, max_lines=2):
            if y >= bot - 2:
                break
            _safe_add(scr, y, 2, bln, col["cyan"], lw)
            y += 1

    if y <= bot:
        gate_text = "READY: Press [B] for Stage 6 Interactive Burn." if ready else ("GATE: " + why)
        gate_attr = col["green"] if ready else col["yellow"]
        for gln in _wrap_text(gate_text, lw, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 2, gln, gate_attr, lw)
            y += 1
    if not wide and y <= bot:
        _safe_add(scr, bot, 2, "(widen to >=100x30 for side-by-side brief)", col["dim"], lw)

    if wide:
        for ly in range(top, bot + 1):
            _safe_add(scr, ly, split, "|", col["dim"])
        rx = split + 2
        rw = w - rx - 1
        _safe_add(scr, top, rx, "PRE-BURN VERIFICATION BRIEF (Up/Down scroll)", col["title"], rw)
        if st.preburn_brief:
            lines = cp.format_brief_text(
                st.preburn_brief,
                title=_brief_title("preburn", card=st.card_label, brief=st.preburn_brief),
                eff=st.eff,
            ).splitlines()
            st.brief_scroll = max(0, min(st.brief_scroll, max(0, len(lines) - (bot - top))))
            for idx, ln in enumerate(lines[st.brief_scroll:]):
                ry = top + 1 + idx
                if ry > bot:
                    break
                _safe_add(scr, ry, rx, ln, col["dim"] if ln.startswith("  ") else 0, rw)
        else:
            _safe_add(scr, top + 2, rx, "Press [R] to probe live controller status, pin tool SHA-256s,", col["yellow"], rw)
            _safe_add(scr, top + 3, rx, "and generate verify-brief-<card>-preburn.txt/.json for review.", col["yellow"], rw)


def _draw_stage6_launcher(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    mw = max(20, w - 6)
    y = top
    _safe_add(scr, y, 2, "STAGE 6: INTERACTIVE OTP FUSE BURN LAUNCHER", col["cyan"], mw); y += 1
    if st._is_suspect() and y < bot:
        _safe_add(
            scr, y, 4,
            "%s (burn blocked) -> press [7] -> %s" % (st._suspect_banner_prefix(), _stage7_suspect_hint(st)),
            col["red"] | curses.A_REVERSE, mw,
        )
        y += 2
    else:
        y += 1
    ready, why = st.preburn_ready_for_stage6()
    pp_s6 = bool(st._get_partial_pending() or st._burn_fault_uncycled())
    plan_src = st.preburn_brief or st.prehunt_brief or ((st.preview or {}).get("plan") or {})
    recs = plan_src.get("records") or []
    col_writes = plan_src.get("column_writes") or []
    if not recs and not col_writes and st.plan_path and os.path.isfile(st.plan_path):
        try:
            with open(st.plan_path, encoding="utf-8") as _pf6:
                _pd6 = json.load(_pf6)
            if isinstance(_pd6, dict):
                recs = _pd6.get("records") or []
                col_writes = _pd6.get("column_writes") or []
        except (OSError, ValueError):
            pass
    n_ff = len(recs)
    n_col = len(col_writes)
    n_total = n_ff + n_col
    if not ready:
        _s6_pfx = "PREVIEW (step to Scene 3/4): " if getattr(st, "demo_mode", False) else "BLOCKED: "
        _s6_attr = col["yellow"] if getattr(st, "demo_mode", False) else col["red"]
        for ln in _wrap_text(_s6_pfx + why, mw, max_lines=3 if pp_s6 else 2):
            if y > bot:
                break
            _safe_add(scr, y, 4, ln, _s6_attr, mw); y += 1
        y += 1
        if y <= bot:
            _safe_add(scr, y, 4, ("Stop here for an owner decision; [7] shows Stage 7 (no cold boot on your own)."
                                  if pp_s6 else
                                  "Press [Bksp] or [5] for Stage 5 Hold Gate, or [7] for Stage 7 Cold Cycle."),
                      col["red"] if pp_s6 else col["yellow"], mw); y += 2
    else:
        _safe_add(scr, y, 4, "All pre-burn gates PASSED and verification sign-off bound to current brief.", col["green"], mw); y += 1
        _safe_add(scr, y, 4, "Press [B] to launch step-by-step burn (--step; human GO <row> per row).", col["title"], mw); y += 1
        ok_ba_draw, _ = _stage6_plan_allows_burn_all(st)
        if ok_ba_draw:
            _safe_add(scr, y, 4, "Press [A] Burn All in Plan (Green/Yellow/Red; BURN ALL confirm -> one BURN <n>, no per-row GO).", col["cyan"], mw); y += 1
        if recs:
            r0 = recs[0]["row"]
            if len(recs) == 1 and n_col == 0:
                _safe_add(scr, y, 4, "Press [X] Test Row 1 Only (burns row %d, the only row in this plan)." % r0,
                          col["yellow"], mw); y += 2
            else:
                _safe_add(scr, y, 4, "Press [X] Test Row 1 Only (burns ONLY row %d; remaining writes need a cold cycle + NEW hold)." % r0,
                          col["yellow"], mw); y += 2
        elif n_col > 0:
            _safe_add(scr, y, 4, "Note: [X] Test Row 1 is disabled for column-write-only plans (use [B] StepBurn or [A] BurnAll).",
                      col["dim"], mw); y += 2
        else:
            _safe_add(scr, y, 4, "Press [X] Test Row 1 Only (burns ONLY row 1; remaining rows need a cold cycle + NEW hold).",
                      col["yellow"], mw); y += 2

    ext_ordered = cb._ordered_extended_groups(st.allowed_extended_groups(require_preburn_brief=False))
    mko_launch = st.selected_media_keep_off(require_preburn_brief=False)
    if n_total > 0 and y <= bot - 2:
        step_no = 1
        _safe_add(scr, y, 4, "What you will type on the burn screen (human-entered at TTY):", col["cyan"], mw); y += 1
        en_fmt = cb._enable_prompt_format({"media_keep_off": mko_launch}, ext_ordered) if ext_ordered else ""
        if en_fmt and y <= bot:
            _safe_add(scr, y, 6, "%d) %s (exact mask from your media_sweep file; local & bench)" % (step_no, en_fmt),
                      col["yellow"], mw - 2); y += 1
            step_no += 1
        col_rows_uniq = sorted({int(cw["row"]) for cw in col_writes}) if n_col else []
        col_rows_txt = ",".join(str(r) for r in col_rows_uniq)
        if y <= bot:
            if n_ff > 0 and n_col > 0:
                r0, r_last = recs[0]["row"], recs[-1]["row"]
                arm_desc = "%d FF rows %d..%d + %d col write(s)" % (n_ff, r0, r_last, n_col)
            elif n_ff > 0:
                r0, r_last = recs[0]["row"], recs[-1]["row"]
                arm_desc = ("row %d" % r0) if r0 == r_last else ("rows %d..%d" % (r0, r_last))
            else:
                arm_desc = "%d col write(s) (r%s)" % (n_col, col_rows_txt)
            _safe_add(scr, y, 6, "%d) BURN %-3d              (arms the window for %s)" % (step_no, n_total, arm_desc),
                      col["title"], mw - 2); y += 1
            step_no += 1
        if y <= bot:
            if n_ff > 0 and n_col > 0:
                r0, r_last = recs[0]["row"], recs[-1]["row"]
                _safe_add(
                    scr, y, 6,
                    "%d) GO <row>               (FF %d..%d + col r%s; row %d is test row; typos re-prompt)"
                    % (step_no, r0, r_last, col_rows_txt, r0),
                    col["title"], mw - 2,
                ); y += 2
            elif n_ff > 0:
                r0, r_last = recs[0]["row"], recs[-1]["row"]
                if r0 == r_last:
                    _safe_add(scr, y, 6, "%d) GO %-3d                (confirms row %d; typos re-prompt)" % (step_no, r0, r0),
                              col["title"], mw - 2); y += 2
                else:
                    _safe_add(scr, y, 6, "%d) GO %d .. GO %d       (one per row; row %d is the test row; typos re-prompt)" % (
                        step_no, r0, r_last, r0), col["title"], mw - 2); y += 2
            else:
                _safe_add(
                    scr, y, 6,
                    "%d) GO <row>               (one per column write: r%s; typos re-prompt)" % (step_no, col_rows_txt),
                    col["title"], mw - 2,
                ); y += 2

    if st.burn_rc is not None and st.burn_note and y <= bot:
        for ln in _wrap_text("Last burn result (%s): %s" % (st.card_label, st._past_burn_note(st.burn_note)), mw, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, ln, col["green"] if st.burn_rc == 0 else col["yellow"], mw); y += 1
        if y <= bot and not pp_s6:
            _safe_add(scr, y, 4, "Press [7] or [Enter] for Stage 7: Cold Power Cycle & Verification.", col["cyan"], mw)
    elif st.persisted_burn_note and st.persisted_burn_card == st.card_label and y <= bot:
        for ln in _wrap_text("Earlier session (%s): %s" % (st.persisted_burn_card, st._past_burn_note(st.persisted_burn_note)), mw, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, ln, col["dim"], mw); y += 1
        if y <= bot and not pp_s6:
            _safe_add(scr, y, 4, "Press [7] or [Enter] for Stage 7: Cold Power Cycle & Verification.", col["cyan"], mw)


def _snapshot_regs(info: object) -> dict:
    """Extract the register dict from a cp.inspect_snapshot() info mapping."""
    if not isinstance(info, dict):
        return {}
    for cand in (
        info.get("regs"),
        (info.get("snap") or {}).get("regs") if isinstance(info.get("snap"), dict) else None,
        (info.get("snap_raw") or {}).get("regs") if isinstance(info.get("snap_raw"), dict) else None,
    ):
        if isinstance(cand, dict) and cand:
            return cand
    return {}


def _snapshot_shows_working_a100(st: UIState) -> bool:
    """Return True when loaded cold snapshot already has DEVIDA=0x20B5 and healthy GFW_BOOT (A100 VBIOS active)."""
    regs = _snapshot_regs(getattr(st, "info", None))
    if not regs:
        return False
    try:
        devida = int(str(regs.get("DEVIDA") or 0), 0) & 0xFFFF
        gfw = int(str(regs.get("GFW_BOOT_118234") or regs.get("GFW_BOOT") or 0), 0)
    except (TypeError, ValueError):
        return False
    return devida == 0x20B5 and (gfw & 0xFF) == 0xFF


def _stage7_owed_entry_lines(st: UIState, limit: int = 4) -> list[str]:
    """One line per owed verify_required entry when more than one is owed or any has no card label."""
    bs = _load_burnstate_safe(st.cimp, st.profile, st.card_label, cfg=st.eff)
    if not isinstance(bs, dict) or _is_bad_sentinel_bid(str(bs.get("armed_boot_id") or "")):
        return []
    try:
        entries = cp._extract_vr_list(bs)
    except (AttributeError, TypeError, ValueError):
        return []
    if len(entries) < 2 and all(str(e.get("card") or "").strip() for e in entries):
        return []
    lines = ["   %d cold verify entr%s owed (each needs [V] or a typed ABANDON):"
             % (len(entries), "y" if len(entries) == 1 else "ies")]
    for e in entries[:limit]:
        card = _sanitize_single_line(str(e.get("card") or "").strip()) or "<unlabeled legacy>"
        psha = _sanitize_single_line(str(e.get("plan_sha256") or "").strip())[:12] or "?"
        lines.append("     - %s plan %s rc %s" % (card, psha, _sanitize_single_line(str(e.get("rc", "?")))))
    if len(entries) > limit:
        lines.append("     - ... and %d more (./cimp burnstate show)" % (len(entries) - limit))
    return lines


def _draw_stage7(scr, st: UIState, col: dict[str, int], top: int, bot: int) -> None:
    h, w = scr.getmaxyx()
    wide = (w >= 100)
    split = w // 2 if wide else w
    lw = max(20, split - 3)
    y = top
    eff_off, off_over_cap, off_note = _offwait_info(st.eff)
    _safe_add(scr, y, 2, "STAGE 7: COLD CYCLE & VERIFY RECEIPT", col["cyan"], lw); y += 1
    pp_s7 = st._get_partial_pending()
    fault_s7 = st._burn_fault_uncycled()
    if pp_s7:
        for pln in _wrap_text(cp.format_partial_pending_warning(pp_s7[0]), lw - 2, max_lines=3):
            if y > bot:
                break
            _safe_add(scr, y, 4, pln, col["red"] | curses.A_REVERSE, lw - 2); y += 1
    elif fault_s7:
        for pln in _wrap_text(fault_s7, lw - 2, max_lines=4):
            if y > bot:
                break
            _safe_add(scr, y, 4, pln, col["red"] | curses.A_REVERSE, lw - 2); y += 1
    else:
        _safe_add(scr, y, 4, "In-session read-back is NOT a verify (cold boot required).", col["yellow"], lw - 2); y += 1
    if off_over_cap:
        warn_cyc = "1. [C] Cold cycle: WARNING offwait=%ds > %ds ceiling (cycle.sh will exit 2!)" % (
            eff_off, OFFWAIT_CEILING_S)
        for oln in _wrap_text(warn_cyc, lw - 2, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, oln, col["red"], lw - 2); y += 1
    else:
        _safe_add(
            scr, y, 4,
            "1. [C] Cold cycle (offwait %ds; 45s post-burn floor)." % eff_off,
            col["title"], lw - 2,
        ); y += 1
    cyc_status = (
        "COLD CYCLED (boot_id %s...)" % st.cycle_boot_id[:12]
        if (st.cold_cycled and st.cycle_boot_id)
        else ("pending" if (st._armed_or_cold_cycle_required() or st._verify_owed()) else "idle")
    )
    _safe_add(scr, y, 4, "   Status: %s" % cyc_status,
              col["green"] if (st.cold_cycled and st.cycle_boot_id) else col["dim"], lw - 2); y += 1
    if st.a100_recovery_state and st.a100_recovery_state.get("in_recovery_mode") and y <= bot:
        _safe_add(
            scr, y, 4,
            "[A100 RECOVERY MODE READY: 10de:20b5] Press [F] Flash VBIOS+InfoROM -> [C] -> [V]",
            col.get("pill_cyan", col["cyan"] | curses.A_REVERSE), lw - 2,
        ); y += 1
    elif st.a100_recovery_state and st.a100_recovery_state.get("a100_vbios_active") and y <= bot:
        _safe_add(
            scr, y, 4,
            "[A100 VBIOS ACTIVE: 10de:20b5, %.0f GiB BAR1] Ready for [V] Cold Verify." % float(st.a100_recovery_state.get("bar1_gib") or 128.0),
            col["green"], lw - 2,
        ); y += 1
    elif st.plan_targets_a100_devid() and not _snapshot_shows_working_a100(st) and y <= bot:
        _safe_add(scr, y, 4, "1b. [F] Flash A100 VBIOS + InfoROM (after 0x20B5 cold boot).", col["cyan"], lw - 2); y += 1
    _safe_add(scr, y, 4, "2. [V] Capture cold post-burn snap & verify.", col["title"], lw - 2); y += 1

    # Prominent LEFT-PANE verification verdict banner (works cleanly at 80 cols too!)
    if st.verify_persist_failed and y <= bot:
        _safe_add(
            scr, y, 4,
            "[PERSIST ERROR] verify-owed state failed to save; %s!"
            % ("keep the power on" if (pp_s7 or fault_s7) else "run [C] then [V]"),
            col["red"] | curses.A_REVERSE, lw - 2,
        )
        y += 1
    can_ab_s7 = st.can_abandon_verify_required()[0] if st._verify_owed() else False
    ab_card_s7 = st._abandon_card_label()
    if st.verify_clear_refused and st._verify_owed():
        ref_reason_s7 = st.verify_clear_refused_reason or "plan/snapshot mismatch"
        if y <= bot:
            _safe_add(scr, y, 4, "[VERIFY CLEAR REFUSED] verify_required STILL ACTIVE", col["red"] | curses.A_REVERSE, lw - 2); y += 1
        for rln in _wrap_text(ref_reason_s7, max(16, lw - 3), max_lines=3):
            if y > bot:
                break
            _safe_add(scr, y, 5, rln, col["red"], lw - 3); y += 1
        if y <= bot:
            sub_txt = (
                "Restore burned plan/snap for [V], or press [A] ABANDON %s." % ab_card_s7
                if can_ab_s7 else
                "Restore burned plan/snap and run [V]."
            )
            rec_loc_s7 = getattr(st, "verify_clear_recovery_loc", "")
            if rec_loc_s7:
                sub_txt += (" Recovery copy on bench: %s (copy it back; its SHA-256 must equal plan_sha256)."
                            % rec_loc_s7)
            for sln in _wrap_text(sub_txt, max(16, lw - 3), max_lines=5):
                if y > bot:
                    break
                _safe_add(scr, y, 5, sln, col["red"], lw - 3); y += 1
            y += 1
    elif st.verify_rc is None:
        if st._verify_owed():
            if st.cold_cycled and st.cycle_boot_id:
                st_txt = (
                    "   Status: VERIFY OWED -> [V] or [A] ABANDON %s" % ab_card_s7
                    if can_ab_s7 else
                    "   Status: COLD VERIFY OWED -> press [V] now!"
                )
                for sln in _wrap_text(st_txt, max(16, lw - 2), max_lines=2):
                    if y > bot:
                        break
                    _safe_add(scr, y, 4, sln, col["yellow"], lw - 2); y += 1
                y += 1
            else:
                _safe_add(scr, y, 4, "   Status: COLD VERIFY OWED (%s)" % (
                    "read RECOVERY.md first" if (pp_s7 or fault_s7) else "run [C] first, then [V]"), col["yellow"], lw - 2); y += 2
            for oln in _stage7_owed_entry_lines(st):
                if y > bot:
                    break
                _safe_add(scr, y, 4, oln, col["yellow"], lw - 2); y += 1
        else:
            if st.last_clean_refusal_rc == vb.RC_WRONG_CARD:
                idle_v = "   Status: WRONG CARD (nothing programmed; check the card, Stage 1 [R])"
            elif st.last_clean_refusal_rc in (vb.RC_REFUSED, vb.RC_WINDOW):
                idle_v = "   Status: no verify owed (nothing was programmed; Stage 4 [G] for fresh hold)"
            elif st.last_cycle_cleared_arm_check:
                idle_v = "   Status: arm-check cleared (no fuse verify owed; Stage 4 [G] for fresh hold)"
            elif st._replan_required_active():
                idle_v = "   Status: no verify owed (replan required -> Stage 1 [R] fresh cold capture)"
            elif st.suspect_acked:
                idle_v = "   Status: no verify owed (SUSPECT acknowledged)"
            else:
                idle_v = "   Status: idle (no cold verify owed)"
            _safe_add(scr, y, 4, idle_v, col["dim"], lw - 2); y += 2
    elif st.verify_rc == vb.RC_OK:
        _safe_add(scr, y, 4, "[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!", col["green"] | curses.A_REVERSE, lw - 2); y += 2
    elif st.verify_rc == getattr(vb, "RC_MEDIA_UNVERIFIED", 7) and _media_acked(st):
        _safe_add(scr, y, 4, "[REGISTERS AT TARGET; MEDIA ACKNOWLEDGED (MEDIA OK %s)]" % st.media_acked_card,
                  col["green"] | curses.A_REVERSE, lw - 2); y += 2
    elif st.verify_rc == getattr(vb, "RC_MEDIA_UNVERIFIED", 7):
        _safe_add(scr, y, 4, "[REGISTERS AT TARGET; ENGINES NOT VERIFIED]", col["yellow"] | curses.A_REVERSE, lw - 2); y += 1
        for sln in _wrap_text(
            "All planned rows are at target ([U] disabled); run functional NVDEC / NVJPG / OFA media decode test.",
            lw - 3, max_lines=2,
        ):
            if y >= bot - 4:
                break
            _safe_add(scr, y, 5, sln, col["cyan"], lw - 3); y += 1
        y += 1
    elif st.verify_rc == getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8):
        pc = _parse_partial_counts(st.verify_output)
        eff_burn_rc = st._effective_last_burn_rc()
        if _is_clean_partial_burn_rc(eff_burn_rc) and not st._is_suspect():
            phead = ("[PARTIAL; MEDIA ENGINES NOT VERIFIED] %d of %d rows on card (NO FAULT)" % pc) if pc else (
                "[PARTIAL; MEDIA ENGINES NOT VERIFIED] (NO FAULT)")
            for pln in _wrap_text(phead, lw - 2, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 4, pln, col["yellow"] | curses.A_REVERSE, lw - 2); y += 1
            steps = (
                "1. Done rows touched media bits: run functional NVDEC / NVJPG / OFA media test.",
                "2. [U] disabled (no Green-only resume); plan remaining rows separately with sweep.",
            )
            for sln in steps:
                if y >= bot - 4:
                    break
                _safe_add(scr, y, 5, sln, col["cyan"], lw - 3); y += 1
            y += 1
        else:
            rc_lbl = str(eff_burn_rc) if eff_burn_rc is not None else "unknown"
            phead = "[PARTIAL AFTER FAULT (rc=%s); MEDIA ENGINES NOT VERIFIED] card suspect" % rc_lbl
            for pln in _wrap_text(phead, lw - 2, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 4, pln, col["red"] | curses.A_REVERSE, lw - 2); y += 1
            if pc and y < bot - 3:
                _safe_add(scr, y, 5, "%d of %d rows on silicon (media bits touched); inspect journal first." % pc,
                          col["yellow"], lw - 3); y += 1
            if y < bot - 3:
                _safe_add(scr, y, 5, "[U] disabled; no retries without owner review ([S] AckSuspect).",
                          col["yellow"], lw - 3); y += 1
            y += 1
    elif st.verify_rc == vb.RC_PARTIAL:
        pc = _parse_partial_counts(st.verify_output)
        is_clean_p = st._partial_without_fault()
        if is_clean_p and pc and pc[0] == 0 and not st._is_suspect():
            _safe_add(scr, y, 4, "NOTHING PROGRAMMED (verified on cold boot): 0 of %d rows on the card" % pc[1],
                      col["yellow"] | curses.A_REVERSE, lw - 2); y += 1
            if y < bot - 4:
                _safe_add(scr, y, 5, "Hunt a fresh hold in Stage 4 ([G]) with the same plan.", col["cyan"], lw - 3); y += 1
            y += 1
        elif (is_clean_p or st._is_burn_suspect_acked()) and not st._is_suspect():
            if is_clean_p:
                phead = ("[PARTIAL] %d of %d rows cleanly burned & verified (NO FAULT)" % pc) if pc else (
                    "[PARTIAL] Partial rows cleanly burned & verified (NO FAULT)")
            else:
                phead = ("[PARTIAL] %d of %d rows burned & verified (SUSPECT acknowledged)" % pc) if pc else (
                    "[PARTIAL] Partial rows burned & verified (SUSPECT acknowledged)")
            for pln in _wrap_text(phead, lw - 2, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 4, pln, col["yellow"] | curses.A_REVERSE, lw - 2); y += 1
            steps = (
                "1. Press [U] to load verified post-burn snap -> Stage 2 & re-plan remaining rows.",
                "2. Sync remaining-rows plan in Stage 3 ([S]).",
                "3. Hunt a fresh hold in Stage 4 ([G]) and burn the rest.",
            )
            for sln in steps:
                if y >= bot - 4:
                    break
                _safe_add(scr, y, 5, sln, col["cyan"], lw - 3); y += 1
            y += 1
        else:
            fault_tag = st._format_fault_burn_tag()
            phead = "[PARTIAL AFTER FAULT (%s)] card suspect; no retries without owner review" % fault_tag
            for pln in _wrap_text(phead, lw - 2, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 4, pln, col["red"] | curses.A_REVERSE, lw - 2); y += 1
            if pc and y < bot - 3:
                _safe_add(scr, y, 5, "%d of %d rows on silicon; inspect burn journal first." % pc, col["yellow"], lw - 3); y += 1
            if y < bot - 3:
                _safe_add(scr, y, 5, "No retries without owner review ([U] requires typing SUSPECT).", col["yellow"], lw - 3); y += 1
            y += 1
    elif st.verify_rc == vb.RC_REFUSED:
        _safe_add(scr, y, 4, "[REFUSED] Verification refused (rc=1)", col["red"] | curses.A_REVERSE, lw - 2); y += 1
        reason = _sanitize_single_line(_first_verify_reason(st.verify_output))
        if reason:
            for rln in _wrap_text(reason, lw - 3, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 5, rln, col["red"], lw - 3); y += 1
        y += 1
    else:
        _safe_add(scr, y, 4, "[FAULT / FAILED (rc=%d)]" % st.verify_rc, col["red"] | curses.A_REVERSE, lw - 2); y += 1
        reason = _sanitize_single_line(_first_verify_reason(st.verify_output))
        if reason:
            for rln in _wrap_text(reason, lw - 3, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 5, rln, col["red"], lw - 3); y += 1
        if can_ab_s7 and st._verify_failed_needs_abandon() and y <= bot:
            _safe_add(
                scr, y, 5,
                "Press [A] ABANDON %s or ./cimp burn resolve --card %s" % (ab_card_s7, ab_card_s7),
                col["red"], lw - 3,
            )
            y += 1
        y += 1

    susp_list = st._get_suspect_list()
    if susp_list and y <= bot - 1:
        total_sp = len(susp_list)
        for sp_idx, sp_cur in enumerate(susp_list, 1):
            if y > bot:
                break
            sp_rc = sp_cur.get("burn_rc") if sp_cur.get("burn_rc") is not None else sp_cur.get("rc")
            sp_rc_s = str(sp_rc) if sp_rc is not None else "?"
            sp_reason = str(sp_cur.get("reason") or "post_fault_verify")
            sp_card = str(sp_cur.get("card") or "").strip()
            is_other_card = bool(sp_card and st.card_label and sp_card != st.card_label)
            if total_sp > 1:
                card_tag = ("card=%s%s " % (sp_card, " (other card)" if is_other_card else "")) if sp_card else ""
                sp_head = "[SUSPECT %d/%d] %s(%s, rc=%s) -> %s" % (
                    sp_idx, total_sp, card_tag, sp_reason, sp_rc_s, _stage7_suspect_hint(st)
                )
            elif is_other_card:
                sp_head = "[OTHER CARD SUSPECT (%s)] bench blocked (%s, rc=%s) -> %s" % (
                    sp_card, sp_reason, sp_rc_s, _stage7_suspect_hint(st)
                )
            else:
                card_tag = ("card=%s " % sp_card) if sp_card else ""
                sp_head = "[SUSPECT] %scard blocked (%s, rc=%s) -> %s" % (
                    card_tag, sp_reason, sp_rc_s, _stage7_suspect_hint(st)
                )
            for sln in _wrap_text(sp_head, lw - 2, max_lines=2):
                if y > bot:
                    break
                _safe_add(scr, y, 4, sln, col["red"] | curses.A_REVERSE, lw - 2); y += 1
        y += 1

    if st.media_test_offer_pending and y <= bot - 2:
        grp_lbl = ",".join(st.media_test_groups or cm.DEFAULT_MEDIA_GROUPS)
        offer_h = "[TEST FUSES NOW?] Verified (%s) - run in-app Decode/Image/ECC test?" % grp_lbl
        offer_k = "  Press [Y] or [T] to run now | [N] Later (MIG/sys_pipe not tested here)"
        for sln in _wrap_text(offer_h, lw - 2, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, sln, col["cyan"] | curses.A_REVERSE, lw - 2); y += 1
        if y <= bot:
            _safe_add(scr, y, 4, offer_k, col["cyan"], lw - 2); y += 1
        y += 1

    mf_cur = st._get_media_functional_owed()
    if mf_cur is not None and not _is_conflict_sentinel(mf_cur) and not mf_cur.get("corrupt") and y <= bot - 1:
        mf_card = str(mf_cur.get("card") or st.card_label or "default").strip()
        mf_vrc = mf_cur.get("verify_rc", 7)
        mf_head = (
            "[MEDIA TEST OWED (rc=%s)] press [T] TestMedia (NVDEC/NVJPG/OFA/ECC) -> then [K] AckMedia (MEDIA OK %s)"
            % (mf_vrc, mf_card)
        )
        for sln in _wrap_text(mf_head, lw - 2, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, sln, col["yellow"] | curses.A_REVERSE, lw - 2); y += 1
        y += 1

    if isinstance(st.media_test_result, dict) and y <= bot - 1:
        mt_res = st.media_test_result
        mt_grps = ",".join(mt_res.get("groups") or st.media_test_groups or []) or "media"
        if mt_res.get("pass"):
            rcpt_b = os.path.basename(st.media_test_receipt_path) if st.media_test_receipt_path else ""
            die_note = "" if mt_res.get("live_die_verified") else " (standalone; [K] manual ack)"
            mt_line = "[MEDIA/ECC TEST PASS] %s verified, 0 new Xids%s%s" % (
                mt_grps, die_note, (" | " + rcpt_b) if rcpt_b else ""
            )
            mt_attr = col["green"] | curses.A_REVERSE
        elif mt_res.get("driver_not_loaded"):
            mt_line = "[MEDIA/ECC TEST: DRIVER NEEDED] nvidia not loaded on target; press [T] to pick NVIDIA host or TEMP DRIVER"
            mt_attr = col["yellow"]
        else:
            fe = _sanitize_single_line((mt_res.get("errors") or ["failed"])[0])
            mt_line = "[MEDIA/ECC TEST FAIL (%s)] %s" % (mt_grps, fe)
            mt_attr = col["red"] | curses.A_REVERSE
        for sln in _wrap_text(mt_line, lw - 2, max_lines=2):
            if y > bot:
                break
            _safe_add(scr, y, 4, sln, mt_attr, lw - 2); y += 1
        y += 1

        # Show BEFORE -> AFTER UNLOCK RECEIPT on BOTH COMPLETE and PARTIAL whenever both infos exist
    if st.info and st.after_info and y <= bot - 2:
        b_s = st.info["summary"]
        a_s = st.after_info["summary"]
        hdr_attr = col["green"] if st.verify_rc == vb.RC_OK else col["yellow"]
        _safe_add(scr, y, 4, "BEFORE -> AFTER UNLOCK RECEIPT", hdr_attr, lw - 2); y += 1
        if y <= bot:
            _safe_add(scr, y, 6, "Compute SMs:  %d -> %d (ceiling %d)" % (b_s["sm_now"], a_s["sm_now"], a_s["sm_ceiling"]), 0, lw - 4); y += 1
        if y <= bot:
            _safe_add(scr, y, 6, "Memory HBM:   %d GB (%d/12) -> %d GB (%d/12)" % (
                b_s["gib_now"], b_s["active_fbp_now"], a_s["gib_now"], a_s["active_fbp_now"]), 0, lw - 4); y += 1
        if y <= bot:
            _safe_add(scr, y, 6, "PCIe bits:    %d/4 set -> %d/4 set" % (
                sum(b_s["pcie_now"].values()), sum(a_s["pcie_now"].values())), 0, lw - 4); y += 1
        if y <= bot:
            _safe_add(scr, y, 6, "Cold dump:    %s (0600)" % os.path.basename(st.after_snap_path), 0, lw - 4); y += 1
        if y <= bot:
            _safe_add(scr, y, 6, "(counts this plan only: BEFORE is the snapshot this plan was built from)",
                      col["dim"], lw - 4); y += 1

    if not wide and y <= bot:
        _safe_add(scr, bot, 2, "(widen to >=100x30 for full verify log)", col["dim"], lw)

    if wide:
        for ly in range(top, bot + 1):
            _safe_add(scr, ly, split, "|", col["dim"])
        rx = split + 2
        rw = w - rx - 1
        _safe_add(scr, top, rx, "COLD VERIFY OUTPUT", col["title"], rw)
        for i, ln in enumerate(st.verify_output[:max(1, bot - top - 1)]):
            clean_ln = _sanitize_single_line(ln)
            lattr = col["yellow"] if ("REGISTERS AT TARGET" in clean_ln or "NOT VERIFIED" in clean_ln or "PARTIAL" in clean_ln) else (
                col["green"] if ("OK" in clean_ln or "COMPLETE" in clean_ln) else (
                    col["red"] if ("REFUSED" in clean_ln or "FAULT" in clean_ln or "MISMATCH" in clean_ln) else 0))
            _safe_add(scr, top + 1 + i, rx, clean_ln, lattr, rw)




def _render_doctor_canvas(scr, st: UIState, col: dict[str, int], res: dict) -> None:
    """Render read-only Doctor ('What's wrong?') overlay wrapping PROBLEM details, NEXT STEP, and RUN cleanly."""
    import cimp_doctor as cdoc  # noqa: E402
    h, w = scr.getmaxyx()
    scr.erase()
    hdr = (
        " [SIMULATED EXAMPLE] CiMP DOCTOR (What's Wrong?) | [R] Re-run [!]/[Q]/[Esc] Close "
        if getattr(st, "demo_mode", False) else
        " CiMP DOCTOR (What's Wrong? - Read-Only) | [R] Re-run [!]/[Q]/[Esc] Close "
    )
    _safe_add(scr, 0, 0, hdr.ljust(w), (col["yellow"] | curses.A_REVERSE) if getattr(st, "demo_mode", False) else col["hdr"])
    sub_hdr = "Profile: %s  |  Stage: %d  |  Elapsed: %.1fs  |  Read-only" % (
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
    _safe_add(scr, h - 1, 0, " [R] Re-run Doctor  [!]/[Q]/[Esc] Close (read-only; no config/hardware changed) ".ljust(w), col["bar"])
    scr.refresh()


def _draw_doctor_overlay(scr, st: UIState, col: dict[str, int]) -> None:
    """Interactive [!] Doctor ('What's wrong?') overlay available from every stage."""
    import cimp_doctor as cdoc  # noqa: E402
    _paint_busy_status(scr, st, col, "Running read-only CiMP Doctor checks...")
    res = cdoc.run_doctor(st.cimp, st.profile, stage=st.stage, demo_mode=bool(getattr(st, "demo_mode", False)))
    scr.timeout(500)
    _doc_fast_err = [0]
    try:
        while True:
            if _tty_gone(scr, st):
                _mark_tty_terminated(st)
                break
            try:
                _render_doctor_canvas(scr, st, col, res)
            except curses.error:
                _mark_tty_terminated(st)
                break
            except OSError as exc:
                if _is_tty_hangup_error(exc, scr, st):
                    _mark_tty_terminated(st)
                    break
                raise
            try:
                ch = _read_curses_key(scr, st, fast_err_state=_doc_fast_err)
            except KeyboardInterrupt:
                break
            if ch == _KEY_HANGUP:
                break
            if ch == -1:
                continue
            if ch == curses.KEY_RESIZE:
                try:
                    curses.update_lines_cols()
                except Exception:
                    pass
                continue
            if ch in (ord("!"), ord("q"), ord("Q"), 27, 3, 10, 13, curses.KEY_ENTER):
                break
            if ch in (ord("r"), ord("R")):
                _paint_busy_status(scr, st, col, "Re-running read-only CiMP Doctor checks...")
                res = cdoc.run_doctor(st.cimp, st.profile, stage=st.stage, demo_mode=bool(getattr(st, "demo_mode", False)))
    finally:
        try:
            scr.timeout(250)
        except Exception:
            pass


def _draw_help_overlay(scr, st: UIState, col: dict[str, int]) -> None:
    """Interactive [?] Help screen covering all 7 stages, current keys, typed words, and recovery."""
    stage_keys = {
        1: [
            ("[T] Test", "Run bench SSH / Pico / HotPlug+ health checks."),
            ("[F] MAC", "Find bench DHCP IP by MAC with strict SSH host-key check."),
            ("[U] PicoFW", "Verify & flash fresh RP2350 Pico 2 firmware (lab-psr1-push3)."),
            ("[W] Update", "Check GitHub repo for latest CiMP build and optionally pull."),
            ("[P] PowerON", "Send IPMI power ON or Wake-on-LAN packet (typed POWERON / DISCARD HOLD)."),
            ("[R] ReadCard", "Capture live 512-row cold snapshot from bench (~15s; core Green)."),
            ("[E] ReadExt", "Capture 512-row cold snapshot with --ext (12 MIG/Media/NVLink regs)."),
            ("[L] Load", "Load an existing cold snapshot JSON from disk."),
            ("[O] LiveTemp", "Toggle opt-in Pico live temp polling (disabled while held or armed)."),
            ("[0] 10GBMode", "Switch seamlessly to the 6-stage 10 GB Software AIO TUI (no Pico stages)."),
            ("[Enter]", "Advance to Stage 2 once a cold snapshot is loaded."),
        ],
        2: [
            ("[Up/Dn]", "Move highlight across Green Core / Green Opt-in / Red fuse catalog."),
            ("[Space]", "Toggle Green group ON/OFF (opt-in MIG/media require typed confirm + keep-off)."),
            ("[A] Core3", "Select the 3 proven Core Green unlock groups (compute, memory, pcie)."),
            ("[Y] AllYellow", "Select MIG/SYS_PIPE + NVDEC + NVJPG/OFA (with pending Green if stock)."),
            ("[R] Red/A100", "Unlock Red tier; press [R] again for 1-shot ALL or Red A100 preset."),
            ("[M] HBM Repair", "Open HBM Memory Repair & Triage overlay (logs / HBM_DIAG / retirement kit)."),
            ("[Enter]", "Compute, cross-check & lock plan locally -> Stage 3."),
        ],
        3: [
            ("[S] Lock+Sync", "Lock plan + copy to bench + verify remote SHA-256 (required before hunt)."),
            ("[L] LockLocal", "Save plan (0600) & write Pre-Hunt Brief locally only."),
            ("[Up/Dn]", "Scroll the Pre-Hunt Verification Brief pane."),
            ("[Enter]", "Advance to Stage 4 Auto-Hunt (prompts to sync if not synced)."),
        ],
        4: [
            ("[1-6] Mode", "Select hunt preset (1:Adaptive 2:Slow 3:Train 4:Init 5:Overlap 6:Watch)."),
            ("[A] SubMode", "Cycle Adaptive submode (trough / turbo / fast3d / slow / overlap)."),
            ("[L] LoadPlan", "Load a custom hunt plan JSON file (or empty Enter to clear)."),
            ("[G] LaunchHunt", "Launch hunt with NO_ON_HOLD=1 (typed HUNT / DISCARD HOLD)."),
            ("[T] Probe", "Toggle TRACE/PROBE-ON (for calibration sessions only; off for prod)."),
            ("[O] LiveTemp", "Toggle live Pico temp polling (disabled while held or armed)."),
            ("[P/K] STOP", "Write STOP file so managed/detached hunter parks after this boot."),
            ("[V/Enter]", "Enter Stage 5 Hold Gate (refused on CRC 0x44 / STALL holds)."),
        ],
        5: [
            ("[R] VerifyAll", "Probe live window, git tree, tool SHAs & generate Pre-Burn Brief."),
            ("[A] ArmCheck", "Non-destructive silicon arm-check (USES UP HOLD; typed ARM-CHECK)."),
            ("[C] Confirm", "Bind operator verification sign-off to current Pre-Burn Brief SHA."),
            ("[B/Enter]", "Enter Stage 6 Interactive Burn Launcher once all gates PASS."),
            ("[Up/Dn]", "Scroll the Pre-Burn Verification Brief pane."),
        ],
        6: [
            ("[B] StepBurn", "Hand TTY directly to vfi_burn --step (human BURN <n> + GO <row>)."),
            ("[A] BurnAll", "Burn all locked plan writes (Green/Yellow/Red) continuously (BURN ALL confirm -> single BURN <n>)."),
            ("[X] TestRow1", "Burn ONLY test row 1 (any remaining rows need cold cycle + NEW hold)."),
            ("[Enter]", "Advance to Stage 7 Cold Cycle & Verify."),
        ],
        7: [
            ("[C] ColdCycle", "Cold power-off (45..600s) + clean boot + boot_id verification."),
            ("[V] Verify", "Capture 512-row post-burn cold snapshot & verify targets/no-op."),
            ("[A] AbandonVerify", "Owner-only escape from verify_required -> SUSPECT (typed ABANDON <card>)."),
            ("[S] AckSuspect", "Acknowledge & clear persisted SUSPECT after owner review (typed SUSPECT)."),
            ("[T] TestMedia", "Run in-app NVDEC / NVJPG / OFA / HBM2e ECC functional test (0600 receipt)."),
            ("[K] AckMedia", "Acknowledge functional media tests passed after rc=7/8 (typed MEDIA OK <card>)."),
            ("[U] UsePartial", "After verified PARTIAL: reload snap -> Stage 2 (SUSPECT if post-fault)."),
            ("[M] HBM Repair", "Open HBM Memory Repair & Triage overlay (logs / HBM_DIAG / retirement kit)."),
            ("[D] Diag", "Run SM/BF16 silicon health, idle leakage, and PCIe AER diagnostics on bench or local host."),
        ],
    }
    typed_words = [
        "POWERON       Stage 1 [P]: IPMI power ON (exact uppercase).",
        "SYS_PIPE/...  Stage 2 [Space]: opt-in group confirm (+ sweep JSON + mask for media; exact uppercase).",
        "UPDATE        Stage 2 [Enter]: confirm profile card identity update (exact uppercase).",
        "SYNC / SKIP   Stage 3 [Enter]: sync plan to bench or view Stage 4 (case-insensitive).",
        "HUNT          Stage 4 [G]: launch auto-hunt, NO_ON_HOLD=1 (exact uppercase).",
        "DISCARD HOLD  Stage 1 [P] / 4 [G] / 7 [C]: drop active hold (exact uppercase).",
        "ARM-CHECK     Stage 5 [A]: silicon dry-run; USES UP HOLD (exact uppercase).",
        "Yellow rows  Stage 6 TTY: covered by BURN <n> + GO <row>, or Stage 6 [A] BURN ALL (no separate ENABLE line).",
        "Red rows     Stage 6 TTY: covered by BURN <n> + GO <row>, or Stage 6 [A] BURN ALL (auto A100 preflight for 0x20B5).",
        "BURN ALL      Stage 6 [A]: continuous burn (Green/Yellow/Red) without per-row GO (exact uppercase).",
        "BURN <n>      Stage 6 TTY: arm OTP controller for <n> rows (exact uppercase).",
        "GO <row>      Stage 6 TTY: confirm exact row number per row (case-insensitive spacing; typos re-prompt).",
        "CYCLE         Stage 7 [C]: cold power cycle via cycle.sh, 45..600s (exact uppercase).",
        "ABANDON <card> Stage 7 [A]: owner-only abandon verify_required -> SUSPECT (exact uppercase).",
        "SUSPECT       Stage 7 [S]/[U]: acknowledge persisted SUSPECT / post-fault PARTIAL (exact uppercase).",
        "TEMP DRIVER   Stage 7 [T] / HBM [R]: cold-boot (DSOV=1, or 10 GB permanent RIR DSOV=0) temp nvidia load + auto restore.",
        "MEDIA OK <card> Stage 7 [K]: acknowledge functional media tests passed after rc=7/8 (exact uppercase).",
        "QUIT          [Q] while held/armed/verify-owed: exit UI (exact uppercase; running-hunt DETACH/STOP).",
    ]
    scroll = 0
    _help_fast_err = [0]
    while True:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            break
        h, w = scr.getmaxyx()
        scr.erase()
        mw = max(20, w - 4)
        _help_title = (
            " [SIMULATED EXAMPLE] CiMP DEMO HELP | [N]Next [P]Prev [1-7]Stage [Space]Auto | [?]/[Q] Return "
            if getattr(st, "demo_mode", False) else
            " CiMP AIO HELP | [Up/Dn] Scroll | [?]/[Esc]/[Enter]/[Q] Return "
        )
        _safe_add(scr, 0, 0, _help_title.ljust(w), (col["yellow"] | curses.A_REVERSE) if getattr(st, "demo_mode", False) else col["hdr"])
        ov = " ".join(("[%d:%s]" % (n, nm)) if n == st.stage else ("%d:%s" % (n, nm)) for n, nm in STAGES)
        lines: list[tuple[str, int]] = [
            ("STAGES: " + ov, col["cyan"]),
            ("", 0),
            ("CURRENT STAGE (%d: %s) KEYS" % (st.stage, dict(STAGES).get(st.stage, "")), col["title"]),
        ]
        for k, desc in stage_keys.get(st.stage, []):
            lines.append(("  %-14s %s" % (k, desc), 0))
        lines.append(("", 0))
        lines.append(("TYPED CONFIRMATION WORDS (exact uppercase except SYNC/SKIP & [Q] DETACH/STOP; Esc cancels)", col["title"]))
        for tw in typed_words:
            tattr = col["yellow"] if ("ARM-CHECK" in tw or "BURN" in tw or "GO " in tw or "SUSPECT" in tw or "ABANDON " in tw) else 0
            lines.append(("  " + tw, tattr))
        lines.append(("", 0))
        lines.append(("NAVIGATION & RECOVERY", col["title"]))
        lines.append(("  Back: [Backspace] (previous stage) or [1-7] (jump on Stages 1-3, 5-7; [7] on Stage 4 when armed/owed/suspect).", 0))
        lines.append(("  Doctor: [!] Open read-only 'What's wrong?' bench diagnostic from any stage.", 0))
        lines.append(("  Stop a detached hunt cleanly after its current boot: touch <run_dir>/STOP (or Stage 4 [P]).", col["dim"]))

        body_h = max(1, h - 3)
        max_scroll = max(0, len(lines) - body_h)
        scroll = max(0, min(scroll, max_scroll))
        for idx, (ln, lattr) in enumerate(lines[scroll:scroll + body_h]):
            if ln:
                _safe_add(scr, 2 + idx, 2, ln, lattr, mw)

        _safe_add(scr, h - 1, 0, " [Up/Dn] Scroll | [?]/[Esc]/[Enter]/[Q] Close Help and return to Stage %d ".ljust(w - 1) % st.stage, col["bar"])
        try:
            scr.refresh()
        except curses.error:
            _mark_tty_terminated(st)
            break
        except OSError as exc:
            if _is_tty_hangup_error(exc, scr, st):
                _mark_tty_terminated(st)
                break
            raise
        try:
            ch = _read_curses_key(scr, st, fast_err_state=_help_fast_err)
        except KeyboardInterrupt:
            break
        if ch == _KEY_HANGUP:
            break
        if ch == -1:
            continue
        if ch == curses.KEY_RESIZE:
            try:
                curses.update_lines_cols()
            except Exception:
                pass
            continue
        if ch == curses.KEY_UP:
            scroll = max(0, scroll - 1)
            continue
        if ch == curses.KEY_DOWN:
            scroll = min(max_scroll, scroll + 1)
            continue
        if ch in (ord("?"), 27, 3, ord("q"), ord("Q"), 10, 13, curses.KEY_ENTER):
            break


def _hbm_next_step_text(st: UIState) -> tuple[str, str]:
    if getattr(st, 'hbm_show_topo', False):
        return "Viewing GA100 HBM2e 6-stack physical topology (read-only). Press [T] to return to Triage Report.", "cyan"
    if st.hbm_show_snippet:
        return "Viewing HBM_DIAG kernel trace snippet. Press [S] for Triage Report or [D] to load dmesg log.", "cyan"
    if st.hbm_error:
        return "Fix input or mapping error above (or press [C] to clear, [S] for HBM_DIAG snippet).", "red"
    if not st.hbm_report:
        return "Press [R] to run memtest_vulkan, [T] for HBM stack topology, [L] to load log, [Esc/M] to close.", "cyan"
    if st.hbm_comparison_error:
        return "Baseline refused (card identity mismatch); press [B] for matching card or [C] to clear.", "red"
    _ifttt = getattr(st, 'hbm_ifttt', None)
    if _ifttt and not st.hbm_export_info:
        sev = str(_ifttt.get("severity") or "cyan")
        if sev not in ("green", "yellow", "red", "cyan"):
            sev = "cyan"
        return "[%s] %s" % (_ifttt.get("code", "IFTTT"), _ifttt.get("headline", "")), sev
    verdict = st.hbm_report.get("verdict", "")
    aspace = st.hbm_report.get("address_space", "")
    if st.hbm_comparison_error:
        return "Baseline refused (card identity mismatch); press [B] for matching card or [C] to clear.", "red"
    if verdict == "CLEAN":
        return "CLEAN: completed memtest pass with 0 failing HBM addresses. Press [W] to save or [Esc] to return.", "green"
    if verdict == "INSUFFICIENT_EVIDENCE":
        return "INSUFFICIENT EVIDENCE: no completed pass banner or errors found; capture a full memtest run.", "cyan"
    if verdict == "NO_ADDRESSES_PARSED":
        return "Failure text detected without hex addresses; inspect raw log or add hex offset [A].", "red"
    if aspace == "mapping_failed":
        return "Mapping failed! Re-capture memtest + HBM_DIAG in the SAME run ([S] for snippet).", "red"
    if verdict == "WIDESPREAD_OR_SCATTERED":
        return "Scattered faults (not fenceable): check HBM temp (<75C), clocks, HBMVDD, or FBP pair.", "red"
    if aspace == "vulkan_buffer_offset":
        return "Localized fault! Press [S] for HBM_DIAG snippet, then [D] load dmesg to map -> physical 64KiB pages.", "yellow"
    if st.hbm_export_info:
        return "Retirement kit exported! Follow INSTALL_AND_ROLLBACK.md; press [Esc/M/Bksp] to return.", "green"
    return "Physical 64KiB pages ready! Press [E] to export per-card GA100 retirement kit + rollback checklist.", "green"


def _draw_hbm_overlay(scr, st: UIState, col: dict[str, int]) -> int:
    """Draw the Interactive HBM Memory Repair & Triage Overlay. Returns total scrollable line count."""
    h, w = scr.getmaxyx()
    mw = max(20, w - 4)
    scr.erase()

    mode_s = "PHYSICAL" if st.hbm_is_physical else ("HBM_DIAG->PHYS" if st.hbm_diag_files else "VULKAN-OFFSET")
    snap_sum = (st.info or {}).get("summary") or {}
    gib_now_s = snap_sum.get("gib_now")
    gib_ceil_s = snap_sum.get("gib_ceiling")
    unlock_note = ""
    hdr_vram = "%.0fGiB" % st.hbm_vram_gib
    if isinstance(gib_now_s, (int, float)) and isinstance(gib_ceil_s, (int, float)) and gib_ceil_s > gib_now_s:
        unlock_note = " | unlockable to %.0f GiB (+%.0f GiB)" % (gib_ceil_s, gib_ceil_s - gib_now_s)
        if not st._hbm_vram_manual and abs(st.hbm_vram_gib - float(gib_now_s)) < 0.5:
            hdr_vram = "%.0f->%.0fGiB" % (gib_now_s, gib_ceil_s)
    hdr = " CiMP AIO | HBM MEMORY REPAIR & TRIAGE | Card:%s | VRAM:%s | %s " % (
        st.card_label, hdr_vram, mode_s)
    _safe_add(scr, 0, 0, hdr.ljust(w), col["hdr"])

    view_lbl = "HBM TOPOLOGY" if getattr(st, "hbm_show_topo", False) else ("HBM_DIAG SNIPPET" if st.hbm_show_snippet else "TRIAGE REPORT")
    in_s = " Logs:%d  Diag:%d  Addrs:%d  View:%s  ([S] toggle snippet/report)" % (
        len(st.hbm_log_files), len(st.hbm_diag_files), len(st.hbm_addrs), view_lbl)
    _safe_add(scr, 1, 0, in_s[:w - 1], col["dim"])
    vram_s = " VRAM bound: %.0f GiB (%s%s; [G] toggle 64/80)" % (st.hbm_vram_gib, st._hbm_vram_source, unlock_note)
    _safe_add(scr, 2, 0, vram_s[:w - 1], col["cyan"])

    y = 3
    if st.hbm_error:
        for eln in _wrap_text("ERROR: " + st.hbm_error, mw, max_lines=2):
            if y >= h - 4:
                break
            _safe_add(scr, y, 2, eln, col["red"] | curses.A_REVERSE, mw)
            y += 1
    if st.hbm_report and y < h - 4:
        v = st.hbm_report.get("verdict", "?")
        aspace = st.hbm_report.get("address_space", "?")
        _dh = st.hbm_report.get("device_health") if isinstance(st.hbm_report.get("device_health"), dict) else {}
        _dram_run = _dh.get("volatile_ecc_dram_correctable_run")
        if _dram_run is None:
            _dram_run = _dh.get("volatile_ecc_dram_correctable")
        _sram_run = _dh.get("volatile_ecc_sram_correctable_run")
        if _sram_run is None:
            _sram_run = _dh.get("volatile_ecc_sram_correctable")
        _dbe_vol = _dh.get("volatile_ecc_uncorrectable")
        _bh = _dh.get("bank_remap_histogram") if isinstance(_dh.get("bank_remap_histogram"), dict) else None
        _bh_bad = bool(_bh and (int(_bh.get("low") or 0) > 0 or int(_bh.get("none") or 0) > 0))
        _has_sbe = (
            (isinstance(_dram_run, int) and _dram_run > 0)
            or (isinstance(_sram_run, int) and _sram_run > 0)
            or _bh_bad
        )
        if v == "CLEAN":
            vattr = (col["yellow"] if _has_sbe else col["green"]) | curses.A_REVERSE
        elif v == "INSUFFICIENT_EVIDENCE":
            vattr = col["cyan"] | curses.A_REVERSE
        elif aspace == "mapping_failed" or v in ("WIDESPREAD_OR_SCATTERED", "NO_ADDRESSES_PARSED"):
            vattr = col["red"] | curses.A_REVERSE
        else:
            vattr = col["yellow"] | curses.A_REVERSE
        p64 = ((st.hbm_report.get("granularities") or {}).get("64k") or {}).get("unique_pages", 0)
        _ecc_tag = ""
        if _dram_run is not None or _dbe_vol is not None:
            _ecc_tag = " | DRAM SBE=%s DBE=%s" % (
                _dram_run if _dram_run is not None else "-",
                _dbe_vol if _dbe_vol is not None else "-",
            )
            if isinstance(_sram_run, int) and _sram_run > 0:
                _ecc_tag += " SRAM=%d" % _sram_run
        banner = " VERDICT: %s | space=%s | 64KiB pages=%d | events=%d%s " % (
            v, aspace, p64, int(st.hbm_report.get("event_count", 0)), _ecc_tag)
        _safe_add(scr, y, 2, banner, vattr, mw)
        y += 1
        _ifttt_d = getattr(st, 'hbm_ifttt', None)
        if _ifttt_d and y < h - 4:
            if_sev = str(_ifttt_d.get("severity") or "cyan")
            if_attr = col.get(if_sev, col["cyan"]) | curses.A_REVERSE
            if_banner = " IFTTT [%s]: %s " % (_ifttt_d.get("code", "?"), _ifttt_d.get("headline", ""))
            _safe_add(scr, y, 2, if_banner, if_attr, mw)
            y += 1
        rep_die = str(((st.hbm_report.get("card_identity") or {}).get("die_id_sha256") or "")).strip().lower()
        sel_die = st._warm_start_die_id_sha256()
        if rep_die and sel_die and rep_die != sel_die and y < h - 4:
            _safe_add(
                scr, y, 2,
                "NOTE: opened capture die=%s differs from selected snapshot die=%s (bound to capture)"
                % (rep_die[:16], sel_die[:16]),
                col["yellow"], mw,
            )
            y += 1
        if st.hbm_comparison_error and y < h - 4:
            _safe_add(
                scr, y, 2,
                "BASELINE REFUSED: %s" % st.hbm_comparison_error,
                col["red"] | curses.A_REVERSE, mw,
            )
            y += 1
        if st.hbm_export_info and y < h - 4:
            ex = st.hbm_export_info
            ex_tgt = ("UUID %s" % ex["gpu_uuid"]) if ex.get("gpu_uuid") else ("BDF %s" % (ex.get("bdf") or "?"))
            _safe_add(
                scr, y, 2,
                "EXPORTED (%d page(s), %s): %s" % (
                    ex["retired_page_count_64k"], ex_tgt, _display_path(ex["export_dir"])),
                col["green"], mw,
            )
            y += 1

    _safe_add(scr, y, 0, "-" * max(1, w - 1), col["dim"])
    y += 1

    body_top = y
    body_bot = h - 4
    body_h = max(1, body_bot - body_top + 1)

    display_lines: list[tuple[str, int]] = []
    if getattr(st, 'hbm_show_topo', False):
        for raw_ln in (getattr(st, 'hbm_topo_lines', None) or ["No HBM topology loaded. Press [T] to decode a snapshot or hex masks."]):
            if not raw_ln.strip():
                display_lines.append(("", 0))
                continue
            if "|===|" in raw_ln:
                display_lines.append((raw_ln, -1))
                continue
            if raw_ln.startswith(("GA100 HBM2e", "Physical Die Layout", "Site   Code")):
                lattr = col["cyan"]
            elif "DEFECTIVE" in raw_ln or "[!]" in raw_ln:
                lattr = col["red"]
            elif "HARVESTED" in raw_ln or "PARTIAL" in raw_ln or "Unlockable" in raw_ln:
                lattr = col["yellow"]
            elif "ACTIVE" in raw_ln or "Capacity:" in raw_ln:
                lattr = col["green"]
            else:
                lattr = 0
            for wln in _wrap_text(raw_ln, mw, max_lines=3):
                display_lines.append((wln, lattr))
    elif st.hbm_show_snippet:
        for raw_ln in bp.render_diag_snippet().splitlines():
            if not raw_ln.strip():
                display_lines.append(("", 0))
                continue
            lattr = col["cyan"] if raw_ln.startswith(("===", "Step ")) else (
                col["yellow"] if "HBM_DIAG" in raw_ln else 0)
            ind_len = len(raw_ln) - len(raw_ln.lstrip(" "))
            ind = raw_ln[:min(ind_len, max(0, mw - 12))]
            body = raw_ln[ind_len:]
            avail = max(12, mw - len(ind))
            if len(raw_ln) <= mw:
                display_lines.append((raw_ln, lattr))
            else:
                for wln in _wrap_text(body, avail, max_lines=4):
                    display_lines.append((ind + wln, lattr))
    elif st.hbm_report_lines:
        for raw_ln in st.hbm_report_lines:
            if not raw_ln.strip():
                display_lines.append(("", 0))
                continue
            if raw_ln.startswith("==="):
                lattr = col["cyan"]
            elif "ERROR:" in raw_ln or "UNMAPPED:" in raw_ln:
                lattr = col["red"]
            elif "WARN:" in raw_ln or raw_ln.startswith("verdict:"):
                lattr = col["yellow"]
            elif "-> phys " in raw_ln or raw_ln.startswith("Physical address mapping"):
                lattr = col["green"]
            elif raw_ln.startswith("  "):
                lattr = col["dim"]
            else:
                lattr = 0
            for wln in _wrap_text(raw_ln, mw, max_lines=4):
                display_lines.append((wln, lattr))
    else:
        guide = [
            ("HBM BAD-BLOCK TRIAGE & STATIC PAGE RETIREMENT (ROOKIE + ADVANCED GUIDE)", col["cyan"]),
            ("", 0),
            ("1. Run memtest_vulkan or cuda_memtest on the unlocked card and save the output log.", col["title"]),
            ("2. Press [L] to load a memtest log file (or [A] to enter a hex offset like 0xABA44677C).", col["title"]),
            ("3. Press [S] to view the read-only HBM_DIAG kernel trace snippet, or [D] to load a", col["title"]),
            ("   dmesg log containing HBM_DIAG lines to map Vulkan offsets -> physical 64 KiB PMA pages.", col["title"]),
            ("4. Press [E] to export a per-card GA100 retirement kit + rollback checklist (asks target", col["title"]),
            ("   BDF + output dir; strictly refuses unmapped Vulkan offsets or scattered faults).", col["title"]),
            ("", 0),
            ("Options:", col["cyan"]),
            ("  [R] RunMemtest: execute SHA-256-pinned memtest_vulkan v0.5.0 (bench --temp-driver, local, or SSH) + IFTTT verdict.", 0),
            ("  [T] Topo: decode GA100 6-stack HBM2e physical layout (Site 0..5) from active snapshot or hex masks.", 0),
            ("  [G] Toggle 64 / 80 GiB VRAM bound (auto-defaults from loaded snapshot current gib_now).", 0),
            ("  [P] Toggle --physical ONLY when entered addresses are already verified physical HBM addresses.", 0),
            ("  [S] Switch between Triage Report and the read-only HBM_DIAG kernel trace snippet.", 0),
            ("  [C] Clear all loaded logs, offsets, and mapping state.", 0),
            ("", 0),
            ("Safety: Strictly read-only on bench & fuses; never installs kernel modules automatically.", col["green"]),
        ]
        for raw_ln, lattr in guide:
            if not raw_ln:
                display_lines.append(("", 0))
            else:
                for wln in _wrap_text(raw_ln, mw, max_lines=3):
                    display_lines.append((wln, lattr))

    max_scroll = max(0, len(display_lines) - body_h)
    st.hbm_scroll = max(0, min(st.hbm_scroll, max_scroll))
    for i, (ln, lattr) in enumerate(display_lines[st.hbm_scroll:st.hbm_scroll + body_h]):
        if lattr == -1 and "|===|" in ln:
            segs = ln.split("|===|")
            cx = 2
            for si, seg in enumerate(segs):
                if si > 0 and cx < 2 + mw:
                    _safe_add(scr, body_top + i, cx, "|===|", col["dim"], max(0, 2 + mw - cx))
                    cx += 5
                if cx >= 2 + mw:
                    break
                if "DEFECTIVE" in seg:
                    sa = col["red"]
                elif "HARVESTED" in seg or "PARTIAL" in seg:
                    sa = col["yellow"]
                elif "ACTIVE" in seg:
                    sa = col["green"]
                else:
                    sa = col["cyan"]
                _safe_add(scr, body_top + i, cx, seg, sa, max(0, 2 + mw - cx))
                cx += len(seg)
        else:
            _safe_add(scr, body_top + i, 2, ln, lattr, mw)

    nxt_txt, nxt_ckey = _hbm_next_step_text(st)
    _safe_add(scr, h - 3, 0, (" NEXT:   " + nxt_txt).ljust(max(1, w - 1)), col.get(nxt_ckey, col["cyan"]))
    _safe_add(scr, h - 2, 0, (" STATUS: " + st.status_msg).ljust(max(1, w - 1)), col["cyan"])
    if w >= 120:
        bar = "[R]RunMemtest [T]Topo [L]Log [A]Addr [D]Diag [O]Open [W]Save [B]Base [S]Snip [G]64/80G [P]Phys [E]Export [C]Clear [Esc]"
    elif w >= 100:
        bar = "[R]Run [T]Topo [L]Log [A]Addr [D]Diag [O]Open [W]Save [B]Base [S]Snip [G]64/80 [P]Phys [E]Exp [C]Clr [Esc]"
    else:
        bar = "[R]Run [T]Topo [L]Log [D]Diag [O]Opn [S]Snip [G]64/80 [E]Exp [C]Clr [Esc]"
    _draw_hotkey_bar(scr, h - 1, w, bar, col)
    scr.refresh()
    return len(display_lines)


def _advanced_drawer_items(st: UIState) -> list[dict]:
    """Ordered CLI-flag overrides surfaced in the Stage 2 / Stage 4 [X] Advanced Options drawer."""
    dt_val = "Auto (0x20B5 / rollback 0x20C2)" if st.devid_target is None else ("%#06x" % st.devid_target)
    return [
        {
            "key": "include_devidb",
            "label": "DEVIDB (0x20F5)",
            "value": "ON  (DEVIDA+DEVIDB, 2 rows)" if st.include_devidb else "OFF (DEVIDA only, 1 row)",
            "cli": "default" if st.include_devidb else "--no-devidb",
            "desc": "Burn c2/b38 DEVIDB=0x20F5 alongside c2/b37 DEVIDA=0x20B5 (OFF saves 1 FF row; DEVIDA bit 15 is already 0).",
            "action": st.toggle_include_devidb,
            "modified": not st.include_devidb,
        },
        {
            "key": "devid_target",
            "label": "DevID Target",
            "value": dt_val,
            "cli": "auto" if st.devid_target is None else ("--devid-target %#06x" % st.devid_target),
            "desc": "Target PCI device ID when a100_devid is selected (0x20B5 A100 80GB or 0x20C2 CMP rollback).",
            "action": st.cycle_devid_target,
            "modified": st.devid_target is not None,
        },
        {
            "key": "adaptive_allow_overlap",
            "label": "Push3 Overlap",
            "value": "AUTO (on lab-psr1-push3)" if st.adaptive_allow_overlap else "OFF  (no release-edge overlap)",
            "cli": "default" if st.adaptive_allow_overlap else "--no-overlap",
            "desc": "Allow adaptive turbo hunter to escalate to push3 release-edge overlap on CRC 0x44 cards.",
            "action": st.toggle_adaptive_overlap,
            "modified": not st.adaptive_allow_overlap,
        },
        {
            "key": "adaptive_vband",
            "label": "Adaptive V-Band",
            "value": (
                "%d..%d mV (LOWERS FLOOR <338!)" % (st.adaptive_min_v, st.adaptive_max_v)
                if st.adaptive_min_v < st.ADAPTIVE_SAFE_FLOOR_DEFAULT
                else "%d..%d mV" % (st.adaptive_min_v, st.adaptive_max_v)
            ),
            "cli": "--min-v %d --floor %d --max-v %d" % (st.adaptive_min_v, st.adaptive_min_v, st.adaptive_max_v),
            "desc": (
                "Voltage dip floor and ceiling (338..406 default; 338/388..450 shallow; "
                "325..406 and 300..406 LOWER hard floor below 338 mV and require FLOOR325/FLOOR300 confirmation)."
            ),
            "action": st.cycle_adaptive_vband,
            "modified": (st.adaptive_min_v, st.adaptive_max_v) != (338, 406),
        },
        {
            "key": "adaptive_poison_streak",
            "label": "Poison Streak",
            "value": "%d consecutive" % st.adaptive_poison_streak,
            "cli": "--poison-streak %d" % st.adaptive_poison_streak,
            "desc": "Max consecutive recovered poisons before power-cycling in adaptive hunts.",
            "action": st.cycle_adaptive_poison_streak,
            "modified": st.adaptive_poison_streak != 4,
        },
        {
            "key": "adaptive_fast_shot",
            "label": "Fast Shot",
            "value": "ON  (newline I2C + fast trace + tight BAR0)" if getattr(st, "adaptive_fast_shot", True) else "OFF (legacy slow timing)",
            "cli": "--fast-shot (default)" if getattr(st, "adaptive_fast_shot", True) else "legacy",
            "desc": "Fast shot loop (default ON): newline PMBus reads, fast ADC trace, 20 ms BAR0 poll, and early passive DSOV=1 closed classify (DSOV=0 always runs full GFW_WAIT).",
            "action": st.toggle_adaptive_fast_shot,
            "modified": not bool(getattr(st, "adaptive_fast_shot", True)),
        },
        {
            "key": "adaptive_on_poison",
            "label": "Adaptive Poison",
            "value": "CONTINUE (auto cold-cycle)" if getattr(st, "adaptive_on_poison_continue", True) else "STOP (halt on poison tip)",
            "cli": "--on-poison continue" if getattr(st, "adaptive_on_poison_continue", True) else "--on-poison stop",
            "desc": "Whether TUI adaptive/trough hunts auto cold-cycle into boot 2+ after an unrecoverable poison streak (default CONTINUE).",
            "action": st.toggle_adaptive_on_poison,
            "modified": not getattr(st, "adaptive_on_poison_continue", True),
        },
        {
            "key": "glitch_telemetry",
            "label": "Glitch Telemetry",
            "value": "ON  (opt-in hunt stats)" if st.telemetry_enabled() else "OFF (default; nothing sent)",
            "cli": "cimp telemetry on" if st.telemetry_enabled() else "cimp telemetry off",
            "desc": "Opt-in glitch telemetry sent after hunts (mode, VRM regs, NVVDD trough, outcomes, CiMP commit, random install ID; zero IPs/serials/paths).",
            "action": st.toggle_telemetry_consent,
            "modified": bool(st.telemetry_enabled()),
        },
        {
            "key": "rc4_floor_reset",
            "label": "RC4 Closed Floor",
            "value": (
                "rc4>%dmV [Enter=Clear]" % vc_cur
                if (vc_cur := st.warm_start_v_closed_mv()) is not None
                else "(none recorded)"
            ),
            "cli": ("--v-closed %d" % vc_cur) if vc_cur is not None else "none",
            "desc": "Per-die floor raised after PLM rc=4 closed window; press Enter/Space to clear for this die.",
            "action": st.clear_rc4_closed_window,
            "modified": vc_cur is not None,
        },
    ]


def _draw_advanced_drawer(scr, st: UIState, col: dict[str, int]) -> None:
    scr.erase()
    h, w = scr.getmaxyx()
    items = _advanced_drawer_items(st)
    st.adv_cursor = max(0, min(st.adv_cursor, len(items) - 1))
    _safe_add(scr, 0, 0, (" CiMP ADVANCED OPTIONS DRAWER (CLI Flags) " + " " * w)[:w], col["hdr"], w)
    y = 2
    _safe_add(scr, y, 2, "Optional CLI overrides (kept out of main stages until changed; defaults match standard workflow):", col["dim"], w - 4)
    y += 2
    for idx, it in enumerate(items):
        is_cur = (idx == st.adv_cursor)
        mark = ">" if is_cur else ("*" if it["modified"] else " ")
        line = " %s %-17s : %-30s  [%s]" % (mark, it["label"], it["value"], it["cli"])
        attr = col["sel"] if is_cur else (col["yellow"] if it["modified"] else 0)
        _safe_add(scr, y, 2, line[:w - 4].ljust(min(w - 4, len(line))), attr, w - 4)
        y += 1
    cur = items[st.adv_cursor]
    y += 1
    _safe_add(scr, y, 2, "-" * max(20, w - 4), col["dim"], w - 4); y += 1
    _safe_add(scr, y, 2, "Effect: %s" % cur["desc"], col["cyan"], w - 4); y += 1
    adv_s = st.advanced_options_summary()
    _safe_add(
        scr, y + 1, 2,
        "Active overrides: %s" % (adv_s if adv_s else "(none - all standard defaults)"),
        col["yellow"] if adv_s else col["green"],
        w - 4,
    )
    cy = y + 2
    if st.plan_relock_required and cy < h - 2:
        _safe_add(scr, cy, 2, "NOTICE: Plan lock invalidated; re-lock in Stage 3 before Stage 5/6.", col["yellow"], w - 4)
        cy += 1
    clim = st.custom_hunt_plan_limits()
    if clim and cy < h - 2:
        _safe_add(scr, cy, 2, "Custom plan limits: %s" % clim["summary"], col["cyan"], w - 4)
        cy += 1
        ok_cc, why_cc = st.check_custom_hunt_plan_conflicts()
        if not ok_cc and cy < h - 2:
            _safe_add(scr, cy, 2, why_cc, col["red"], w - 4)
    if h >= 3:
        _safe_add(
            scr, h - 1, 0,
            (" [Up/Dn]Select [Space/Enter]Toggle/Cycle [R]ResetDefaults [Esc/X/Q]Close " + " " * w)[:w],
            col["bar"], w,
        )
    scr.refresh()


def _run_advanced_drawer(scr, st: UIState, col: dict[str, int]) -> None:
    """Interactive Advanced Options Drawer overlay (Stage 2 / Stage 4 [X])."""
    _adv_fast_err = [0]
    while True:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            break
        try:
            _draw_advanced_drawer(scr, st, col)
        except curses.error:
            _mark_tty_terminated(st)
            break
        except OSError as exc:
            if _is_tty_hangup_error(exc, scr, st):
                _mark_tty_terminated(st)
                break
            raise
        try:
            ch = _read_curses_key(scr, st, fast_err_state=_adv_fast_err)
        except KeyboardInterrupt:
            break
        if ch == _KEY_HANGUP:
            break
        if ch == -1:
            continue
        if ch == curses.KEY_RESIZE:
            try:
                curses.update_lines_cols()
            except Exception:
                pass
            continue
        items = _advanced_drawer_items(st)
        if ch in (27, 3, ord("x"), ord("X"), ord("q"), ord("Q"), curses.KEY_BACKSPACE, 127, 8):
            break
        if ch == curses.KEY_UP:
            st.adv_cursor = max(0, st.adv_cursor - 1)
        elif ch == curses.KEY_DOWN:
            st.adv_cursor = min(len(items) - 1, st.adv_cursor + 1)
        elif ch in (ord(" "), 10, 13, curses.KEY_ENTER):
            cur_it = items[st.adv_cursor]
            if cur_it["key"] == "adaptive_vband" and st.next_adaptive_vband()[0] < st.ADAPTIVE_SAFE_FLOOR_DEFAULT:
                nxt_lo, nxt_hi = st.next_adaptive_vband()
                want_tok = "FLOOR%d" % nxt_lo
                ans = _call_prompt(
                    scr,
                    "Band %d..%d mV LOWERS hard floor from %d to %d mV. Type %s to confirm"
                    % (nxt_lo, nxt_hi, st.ADAPTIVE_SAFE_FLOOR_DEFAULT, nxt_lo, want_tok),
                    "",
                    title="WARNING: Lower Hard Voltage Floor (%d -> %d mV)" % (st.ADAPTIVE_SAFE_FLOOR_DEFAULT, nxt_lo),
                )
                st.cycle_adaptive_vband(confirm_low_floor=(ans is not None and ans.strip() == want_tok))
            else:
                cur_it["action"]()
        elif ch in (ord("r"), ord("R")):
            st.reset_advanced_options()


def _draw_pico_overlay(scr, st: UIState, col: dict[str, int]) -> None:
    scr.erase()
    h, w = scr.getmaxyx()
    _safe_add(scr, 0, 0, (" CiMP FRESH-PICO FIRMWARE VERIFY & FLASH (lab-psr1-push3) " + " " * w)[:w], col["hdr"], w)
    y = 2
    spec = cpico.BOARD_SPECS.get(st.pico_board, cpico.BOARD_SPECS["pico2_w"])
    uf2, uf2_err = st.pico_selected_uf2_info()
    target_lbl = "LOCAL USB (--local)" if st.pico_local else ("BENCH SSH (%s)" % (st.eff.get("bench_host") or "unconfigured"))
    _safe_add(scr, y, 2, "Target Host : %s   ([L] toggle Local / Bench)" % target_lbl, col["cyan"], w - 4); y += 1
    _safe_add(scr, y, 2, "Board ([B]) : %s  (%s)" % (spec["board"], spec["label"]), 0, w - 4); y += 1
    _safe_add(scr, y, 2, "Pinout      : I2C=%s | PEX_RST=%s | ADC=%s" % (spec["i2c_pins"], spec["pex_rst_pin"], spec["adc_pin"]), col["dim"], w - 4); y += 1
    custom_p = getattr(st, "pico_custom_uf2", "") or ""
    if custom_p:
        _safe_add(scr, y, 2, "Source ([C]): CUSTOM UF2 -> %s (press [C] + empty Enter to reset)" % custom_p, col["yellow"], w - 4); y += 1
    else:
        _safe_add(scr, y, 2, "Source ([C]): BUILT-IN normal 150 MHz `pwmvid` (press [C] to pick your own .uf2)", col["green"], w - 4); y += 1
    ab_txt = "AUTO (picotool reboot -f -u -> 1200-baud -> button)" if st.pico_auto_bootsel else "MANUAL (hold BOOTSEL button + replug USB, safest)"
    _safe_add(scr, y, 2, "BOOTSEL([A]): %s" % ab_txt, col["yellow"] if st.pico_auto_bootsel else col["dim"], w - 4); y += 1
    if uf2:
        fw_lbl = uf2.get("fw_marker") or "CUSTOM/UNVERIFIED"
        extra_lbl = " [1.50V DEBUG!]" if uf2.get("is_debug") else (" [UNVERIFIED]" if not uf2.get("is_push3") else "")
        uf2_attr = col["yellow"] if (uf2.get("is_debug") or not uf2.get("is_push3")) else col["green"]
        _safe_add(
            scr, y, 2,
            "UF2 Image   : %s (%s%s, board=%s, build=%s, sha256=%s...)" % (
                uf2["filename"], fw_lbl, extra_lbl, uf2.get("board_id") or "(none)",
                uf2.get("build_id") or "(none)", uf2["sha256"][:16],
            ),
            uf2_attr, w - 4,
        )
    else:
        _safe_add(scr, y, 2, "UF2 Image   : ERROR: %s" % uf2_err, col["red"], w - 4)
    y += 1
    _safe_add(scr, y, 2, "Probe Safety: power card OFF or lift needles before fresh-Pico flash or USB replug!", col["yellow"], w - 4); y += 1
    _safe_add(scr, y, 2, "-" * max(20, w - 4), col["dim"], w - 4); y += 1
    if st.pico_error:
        _safe_add(scr, y, 2, "Live Probe  : %s" % st.pico_error, col["red"], w - 4); y += 1
    elif st.pico_status is None:
        _safe_add(scr, y, 2, "Live Probe  : (not queried yet - press [R] to check connected Pico)", col["yellow"], w - 4); y += 1
    else:
        for ln in cpico.format_status_lines(st.pico_status)[1:]:
            if y >= h - 4:
                break
            attr = col["red"] if ("WRONG_CHIP" in ln or "UNPATCHED" in ln or "BOARD_MISMATCH" in ln or "campaign ready: NO" in ln) else (
                col["yellow"] if ("FRESH_BOOTSEL" in ln or "OUTDATED" in ln or "BUSY" in ln or "build=outdated" in ln or "legacy" in ln) else (
                    col["green"] if ("campaign ready: YES" in ln or "[READY" in ln) else 0
                )
            )
            _safe_add(scr, y, 2, ln, attr, w - 4)
            y += 1
    if h >= 4:
        _safe_add(scr, h - 2, 0, (" STATUS: " + st.status_msg).ljust(max(1, w - 1)), col["cyan"], w)
        bar = " [R]Refresh [B]Board [C]CustomUF2 [A]AutoBOOTSEL [L]Local/Bench [F]Flash [Esc/U]Close "
        _safe_add(scr, h - 1, 0, bar.ljust(max(1, w - 1)), col["bar"], w)
    scr.refresh()


def _run_pico_overlay(scr, st: UIState, col: dict[str, int]) -> None:
    """Interactive Fresh-Pico Firmware Verification & Flash overlay (Stage 1 / Stage 4 [U])."""
    why_open = st._pico_bench_busy_reason()
    if why_open:
        st.pico_status = None
        st.pico_error = why_open
        st.log(why_open)
    elif st.pico_status is None and not st.pico_error:
        _paint_busy_status(scr, st, col, "Probing Pico USB / live firmware banner (canonical lock)...")
        st.pico_refresh_status()
    _pico_fast_err = [0]
    while True:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            break
        try:
            _draw_pico_overlay(scr, st, col)
        except curses.error:
            _mark_tty_terminated(st)
            break
        except OSError as exc:
            if _is_tty_hangup_error(exc, scr, st):
                _mark_tty_terminated(st)
                break
            raise
        try:
            ch = _read_curses_key(scr, st, fast_err_state=_pico_fast_err)
        except KeyboardInterrupt:
            break
        if ch == _KEY_HANGUP:
            break
        if ch == -1:
            continue
        if ch == curses.KEY_RESIZE:
            try:
                curses.update_lines_cols()
            except Exception:
                pass
            continue
        if ch in (27, 3, ord("u"), ord("U"), ord("q"), ord("Q"), curses.KEY_BACKSPACE, 127, 8):
            break
        if ch in (ord("b"), ord("B")):
            st.pico_cycle_board()
            if st.pico_status is not None and st.pico_status.get("serial", {}).get("banner"):
                st.pico_status["fw"] = cpico.parse_pico_banner(
                    st.pico_status["serial"]["banner"], expected_board=st.pico_board
                )
        elif ch in (ord("a"), ord("A")):
            st.pico_toggle_auto_bootsel()
        elif ch in (ord("c"), ord("C")):
            cur_c = getattr(st, "pico_custom_uf2", "") or ""
            ans_c = _call_prompt(
                scr,
                "Path to custom RP2350 .uf2 (blank resets to built-in)",
                "",
                title="Select Custom Pico Firmware UF2",
                explain=[
                    "Current source: %s" % (cur_c if cur_c else "(built-in normal 150 MHz prebuilt)"),
                    "Enter a .uf2 path to flash your own RP2350 image instead of the bundled lab-psr1-push3 image.",
                    "Press empty Enter to reset back to built-in prebuilt; press Esc to cancel without changing.",
                    "Note: fast-profile/overlap hunts require fw=lab-psr1-push3 for VRM restore & reset timing.",
                ],
                strip=True,
                allow_empty=True,
            )
            if ans_c is not None:
                st.pico_set_custom_uf2(ans_c)
        elif ch in (ord("l"), ord("L")):
            st.pico_toggle_local()
            why_l = st._pico_bench_busy_reason()
            if why_l:
                st.pico_status = None
                st.pico_error = why_l
                st.log(why_l)
            else:
                _paint_busy_status(scr, st, col, "Probing Pico USB / live firmware banner (canonical lock)...")
                st.pico_refresh_status()
        elif ch in (ord("r"), ord("R")):
            why_r = st._pico_bench_busy_reason()
            if why_r:
                st.pico_status = None
                st.pico_error = why_r
                st.log(why_r)
            else:
                _paint_busy_status(scr, st, col, "Probing Pico USB / live firmware banner (canonical lock)...")
                st.pico_refresh_status()
        elif ch in (ord("f"), ord("F")):
            why_f = st._pico_bench_busy_reason()
            if why_f:
                st.log(why_f)
                continue
            uf2, uf2_err = st.pico_selected_uf2_info()
            if not uf2:
                st.log("REFUSED: %s" % uf2_err)
                continue
            custom_p = getattr(st, "pico_custom_uf2", "") or ""
            approved_sha = str(uf2["sha256"]).lower()
            is_cust_unv = bool(custom_p and not uf2.get("is_push3"))
            is_cust_dbg = bool(custom_p and uf2.get("is_debug"))
            want_tok = "FLASH DEBUG" if is_cust_dbg else ("FLASH CUSTOM" if is_cust_unv else "FLASH")
            explain = [
                "Target: %s | Board: %s (%s) | Image: %s" % (
                    "LOCAL USB" if st.pico_local else (st.eff.get("bench_host") or "bench"),
                    st.pico_board,
                    uf2.get("board_id") or st.pico_board,
                    uf2["filename"],
                ),
                "Approved RP2350 UF2 (%s, build=%s) SHA-256: %s" % (
                    uf2.get("fw_marker") or "(custom/unverified)",
                    uf2.get("build_id") or "(none)",
                    approved_sha,
                ),
                (
                    "BOOTSEL mode: AUTO (tries picotool reboot -f -u, then 1200-baud touch, then button)."
                    if st.pico_auto_bootsel
                    else "BOOTSEL mode: MANUAL (power card OFF or lift needles before unplugging USB for BOOTSEL)."
                ),
                "CARD SAFETY: confirm GPU card is OFF or PARKED before proceeding (never unplug USB on a live card).",
                "Holds canonical /run/lock/vfi-burn.lock + /run/lock/vfi-pico.lock exclusively across reset/flash/verify.",
            ]
            if is_cust_dbg:
                explain.append("DEBUG WARNING: -DDEBUG=ON raises RP2350 DVDD to 1.50 V (>1.21 V max; calibration only).")
            if is_cust_unv:
                explain.append("CUSTOM WARNING: image lacks fw=lab-psr1-push3; fast-profile/overlap hunts will refuse it.")
            ans = _call_prompt(
                scr,
                "Type %s (confirming card is OFF or PARKED) to flash RP2350 Pico" % want_tok,
                "",
                title="Confirm Pico Firmware Flash (%s)" % (uf2.get("fw_marker") or "CUSTOM"),
                explain=explain,
                strip=False,
            )
            if ans != want_tok:
                st.log("Pico flash cancelled.")
                continue
            why_f2 = st._pico_bench_busy_reason()
            if why_f2:
                st.log(why_f2)
                continue
            uf2_now, uf2_now_err = st.pico_selected_uf2_info()
            if not uf2_now or str(uf2_now.get("sha256") or "").lower() != approved_sha:
                st.log(
                    "REFUSED: UF2 image changed while confirmation prompt was open (%s); re-verify and confirm again."
                    % (uf2_now_err or ("expected %s got %s" % (approved_sha[:12], (uf2_now or {}).get("sha256", "none")[:12])))
                )
                continue
            st._disable_live_temp()
            curses.flushinp()
            _set_bracketed_paste(False)
            curses.endwin()
            try:
                ctx = cpico.TargetExec(local=st.pico_local, profile=st.profile, cimp_mod=st.cimp)
                res = cpico.flash_pico(
                    ctx,
                    board=st.pico_board,
                    uf2_path=(custom_p or None),
                    allow_unverified=is_cust_unv,
                    allow_debug=is_cust_dbg,
                    expected_sha256=approved_sha,
                    auto_bootsel=st.pico_auto_bootsel,
                    card_parked=True,
                    wait_bootsel_s=60,
                )
                st.pico_status = res.get("status")
                st.pico_error = ""
                st_res = res.get("status") or {}
                fw_res = st_res.get("fw") or {}
                camp_ok = bool(st_res.get("campaign_ready"))
                if res.get("live_verified") and fw_res.get("fw_marker"):
                    st.log(
                        "Pico flashed and live-verified: %s (campaign_ready=%s)"
                        % (fw_res.get("fw_marker"), "YES" if camp_ok else "NO")
                    )
                else:
                    fw_st = fw_res.get("status") or "NO_BANNER"
                    st.log(
                        "Pico custom UF2 flashed (unverified: %s, campaign_ready=%s)"
                        % (fw_st, "YES" if camp_ok else "NO")
                    )
            except Exception as e:
                st.pico_error = str(e)
                st.log("Pico flash failed: %s" % str(e).splitlines()[0][:90])
                print("\nERROR: %s" % e)
            try:
                input("\nPress Enter to return to CiMP UI...")
            except (EOFError, KeyboardInterrupt, OSError):
                pass
            finally:
                try:
                    curses.flushinp()
                    scr.refresh()
                except (curses.error, OSError):
                    _mark_tty_terminated(st)


def _run_hbm_overlay(scr, st: UIState, col: dict[str, int]) -> None:
    """Interactive loop for the HBM Memory Repair & Triage overlay (Stage 2 / Stage 7 [M])."""
    _hbm_fast_err = [0]
    while True:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            break
        try:
            _draw_hbm_overlay(scr, st, col)
        except curses.error:
            _mark_tty_terminated(st)
            break
        except OSError as exc:
            if _is_tty_hangup_error(exc, scr, st):
                _mark_tty_terminated(st)
                break
            raise
        try:
            ch = _read_curses_key(scr, st, fast_err_state=_hbm_fast_err)
        except KeyboardInterrupt:
            break
        if ch == _KEY_HANGUP:
            break
        if ch == -1:
            continue
        if ch == curses.KEY_RESIZE:
            try:
                curses.update_lines_cols()
            except Exception:
                pass
            continue
        if ch in (27, 3, ord("m"), ord("M"), ord("q"), ord("Q"), curses.KEY_BACKSPACE, 127, 8):
            break
        if ch == curses.KEY_UP:
            st.hbm_scroll = max(0, st.hbm_scroll - 1)
        elif ch == curses.KEY_DOWN:
            st.hbm_scroll += 1
        elif ch == curses.KEY_PPAGE:
            st.hbm_scroll = max(0, st.hbm_scroll - 10)
        elif ch == curses.KEY_NPAGE:
            st.hbm_scroll += 10
        elif ch in (ord("l"), ord("L")):
            p = _call_prompt(
                scr,
                "Memtest log file path",
                "",
                title="Load Memtest Log (HBM Triage)",
                explain=[
                    "What this does: parses memtest_vulkan / cuda_memtest error addresses from a log file.",
                    "Reversible? Yes (read-only analysis; never touches bench or fuses).",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if p:
                st.hbm_load_log(p)
        elif ch in (ord("a"), ord("A")):
            a = _call_prompt(
                scr,
                "Hex offset/address (e.g. 0xABA44677C)",
                "",
                title="Add Failing HBM Address / Offset",
                explain=[
                    "What this does: adds a single failing hex offset or address to HBM triage.",
                    "Note: raw Vulkan/CUDA buffer offsets need an HBM_DIAG dmesg log ([D]) before kit export.",
                    "Reversible? Yes (in-memory analysis; press [C] to clear).",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if a:
                st.hbm_add_addr(a)
        elif ch in (ord("d"), ord("D")):
            p = _call_prompt(
                scr,
                "HBM_DIAG dmesg log path",
                "",
                title="Load HBM_DIAG dmesg Mapping Log",
                explain=[
                    "What this does: parses HBM_DIAG map/break lines captured in the SAME run as memtest_vulkan",
                    "to convert logical Vulkan/CUDA offsets into exact 64 KiB physical HBM pages.",
                    "Reversible? Yes (read-only mapping; never touches bench or installs modules).",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if p:
                st.hbm_load_diag(p)
        elif ch in (ord("s"), ord("S")):
            st.hbm_show_topo = False
            st.hbm_show_snippet = not st.hbm_show_snippet
            st.hbm_scroll = 0
        elif ch in (ord("t"), ord("T")):
            if st.hbm_show_topo:
                st.hbm_show_topo = False
                st.hbm_scroll = 0
            else:
                auto_snap = (st.snap_path or str(st.card_cfg.get("snapshot_local") or "")).strip()
                if (not auto_snap or not os.path.isfile(auto_snap)) and st.card_cfg.get("plan_local") and st.card_cfg.get("die_dump"):
                    cand_t = os.path.join(str(st.card_cfg["plan_local"]), str(st.card_cfg["die_dump"]))
                    if os.path.isfile(cand_t):
                        auto_snap = cand_t
                if auto_snap and os.path.isfile(auto_snap):
                    st.hbm_load_topo(auto_snap)
                else:
                    ans = _call_prompt(
                        scr,
                        "Snapshot JSON path OR FBP_DIS/FBP_DEF hex (e.g. 0x852/0x840)",
                        auto_snap,
                        title="GA100 HBM2e Stack Topology (Read-Only)",
                        explain=[
                            "What this does: maps GA100 FBP/FBPA/FBIO/ROP_L2 registers onto physical HBM2e stacks (Site 0..5).",
                            "Input: enter a vfi_snap.py JSON path, OR two hex masks separated by '/' (e.g. 0x852/0x840).",
                            "Reversible? Strictly read-only; never touches bench or fuses.",
                            "Cancel: press Esc or empty Enter to cancel safely.",
                        ],
                    )
                    if ans:
                        if "/" in ans and not os.path.isfile(ans):
                            parts = [x.strip() for x in ans.split("/", 1)]
                            if len(parts) == 2 and parts[0] and parts[1]:
                                st.hbm_load_topo(fbp_disable=parts[0], fbp_defective=parts[1])
                            else:
                                st.hbm_error = "Invalid FBP_DIS/FBP_DEF format (expected e.g. 0x852/0x840)"
                        else:
                            st.hbm_load_topo(ans)
        elif ch in (ord("r"), ord("R")):
            default_tgt = "bench" if st.eff.get("bench_host") else "local"
            tgt = _call_prompt(
                scr,
                "Target: 'bench' (--temp-driver), 'local', or user@host",
                default_tgt,
                title="Run SHA-256-Pinned memtest_vulkan v0.5.0",
                explain=[
                    "What this does: runs memtest_vulkan v0.5.0 outside curses streaming live output,",
                    "auto-saves a private (0600) card-bound receipt, and computes the IFTTT Next-Step verdict.",
                    "  bench      = guarded cold-boot --temp-driver load/restore on configured bench profile",
                    "  local      = run memtest_vulkan on this local machine",
                    "  user@host  = run memtest_vulkan over SSH on a custom host",
                    "Press Enter to run on default [%s], or press Esc to cancel safely." % default_tgt,
                ],
            )
            if tgt:
                t_clean = tgt.strip()
                t_low = t_clean.lower()
                if t_low == "bench":
                    mode, host_arg = "bench", ""
                elif t_low == "local":
                    mode, host_arg = "local", ""
                else:
                    mode, host_arg = "ssh", t_clean
                _bench_proceed = True
                if mode == "bench" and st.cimp is not None and st.eff.get("bench_host"):
                    _bdf_hint = str(
                        st.card_cfg.get("bdf")
                        or st.eff.get("bdf")
                        or ((st.info or {}).get("bdf") if isinstance(getattr(st, "info", None), dict) else "")
                        or ""
                    ).strip()
                    try:
                        _ds = cm.probe_target_driver_state(
                            st.cimp, st.profile, eff=st.eff, cards=st.cards, bdf=_bdf_hint
                        )
                    except Exception as _pe:
                        _ds = {"ok": False, "error": str(_pe)}
                    if isinstance(_ds, dict):
                        _nv_bound = bool(_ds.get("nvidia_loaded")) and str(_ds.get("bound_driver") or "") == "nvidia"
                        _bl_mods = list(_ds.get("cmdline_module_blacklist") or [])
                        if _bl_mods and not _nv_bound:
                            _bl_msg = str(
                                _ds.get("cmdline_blacklist_error")
                                or cm.format_module_blacklist_error(_bl_mods, temp_driver=True)
                            )
                            st.hbm_error = _bl_msg
                            st.log("HBM MEMTEST BLOCKED: %s" % _bl_msg)
                            _call_prompt(
                                scr,
                                "Press Enter or Esc to return to CiMP HBM viewer",
                                "",
                                title="HBM Memtest Blocked: Kernel module_blacklist=",
                                explain=[
                                    "Bench GPU: %s (%s) | bound=%s"
                                    % (_ds.get("bdf") or "?", _ds.get("pci_did") or "?", _ds.get("bound_driver") or "none"),
                                    "Kernel cmdline module_blacklist= blocks: %s" % ", ".join(_bl_mods),
                                    "The kernel refuses modprobe, modprobe --ignore-install, and insmod with Operation not permitted until reboot.",
                                    "Boot an entry using modprobe.blacklist= instead (for same-boot testing), or boot the normal NVIDIA driver entry.",
                                    "Bench driver binding and taint state were left untouched.",
                                ],
                            )
                            _bench_proceed = False
                        elif not _ds.get("ok"):
                            _err_m = str(_ds.get("error") or "bench driver probe failed")
                            st.hbm_error = _err_m
                            st.log("HBM MEMTEST PREFLIGHT FAILED: %s" % _err_m)
                            _call_prompt(
                                scr,
                                "Press Enter or Esc to return to CiMP HBM viewer",
                                "",
                                title="HBM Memtest Bench Preflight Failed",
                                explain=[
                                    _err_m,
                                    "Bench driver binding and taint state were left untouched.",
                                ],
                            )
                            _bench_proceed = False
                        elif not _nv_bound:
                            _did = str(_ds.get("pci_did") or "").strip().lower()
                            _dsov = _ds.get("dsov")
                            _ensw = _ds.get("en_sw")
                            _perm_rir = bool(_ds.get("dsov_permanent_rir")) and (_did in cm.RIR_UNLOCK_DIDS)
                            _cold_ok = (_dsov == 1 and _ensw == 0) or (_dsov == 0 and _ensw == 0 and _perm_rir)
                            _drv_src = str(_ds.get("staged_driver_dir") or "") or ("system" if _ds.get("system_nvidia_available") else "")
                            if not _cold_ok:
                                if _ensw not in (None, 0):
                                    _ref_m = (
                                        "REFUSED: bench card has live software fuse override active (DSOV=%s EN_SW=%s); cold-cycle first."
                                        % (hex(_dsov) if isinstance(_dsov, int) else "?", hex(_ensw) if isinstance(_ensw, int) else "?")
                                    )
                                elif _dsov == 0 and _did not in cm.RIR_UNLOCK_DIDS:
                                    _ref_m = (
                                        "REFUSED: 8 GB card (%s) has DSOV=0x0 (live glitch hold or unverified state; "
                                        "8 GB cards strictly require cold-boot DSOV=0x1 EN_SW=0x0). Cold-cycle before loading any driver."
                                        % (_did or "?")
                                    )
                                elif _dsov == 0:
                                    _ref_m = (
                                        "REFUSED: %s has DSOV=0x0 without proven permanent RIR unlock (%s). "
                                        "Cold-cycle before loading any driver."
                                        % (_did or "?", _ds.get("dsov_rir_reason") or "possible live hold or unreadable BAR0")
                                    )
                                else:
                                    _ref_m = (
                                        "REFUSED: bench GPU is NOT in cold boot state (DSOV=%s EN_SW=%s; require DSOV=0x1 EN_SW=0x0)."
                                        % (hex(_dsov) if isinstance(_dsov, int) else "?", hex(_ensw) if isinstance(_ensw, int) else "?")
                                    )
                                st.hbm_error = _ref_m
                                st.log("HBM MEMTEST REFUSED: %s" % _ref_m)
                                _call_prompt(
                                    scr,
                                    "Press Enter or Esc to return to CiMP HBM viewer",
                                    "",
                                    title="HBM Memtest Refused: Unsafe Card State",
                                    explain=[
                                        "Bench GPU: %s (%s) | bound=%s"
                                        % (_ds.get("bdf") or "?", _did or "?", _ds.get("bound_driver") or "none"),
                                        _ref_m,
                                        "Bench driver binding and taint state were left untouched.",
                                    ],
                                )
                                _bench_proceed = False
                            elif not _drv_src:
                                _ref_m = (
                                    "REFUSED: no staged nvidia.ko/nvidia-uvm.ko and system nvidia/nvidia_uvm modules are unavailable (%s)."
                                    % (_ds.get("system_nvidia_error") or "not installed")
                                )
                                st.hbm_error = _ref_m
                                st.log("HBM MEMTEST REFUSED: %s" % _ref_m)
                                _call_prompt(
                                    scr,
                                    "Press Enter or Esc to return to CiMP HBM viewer",
                                    "",
                                    title="HBM Memtest Refused: No NVIDIA Driver Available",
                                    explain=[_ref_m],
                                )
                                _bench_proceed = False
                            elif not _ds.get("nvidia_loaded"):
                                if _perm_rir:
                                    _state_lbl = "permanent RIR-unlocked 10 GB cold state (DSOV=0x0, EN_SW=0x0, RIR verified; not a live glitch hold)"
                                    _prompt_lbl = "Bench 10 GB GPU is permanently RIR-unlocked (DSOV=0). Type TEMP DRIVER to test & auto-restore"
                                else:
                                    _state_lbl = "cold boot state verified: DSOV=0x1, EN_SW=0x0"
                                    _prompt_lbl = "Bench GPU is on pci-stub (DSOV=1). Type TEMP DRIVER to run memtest & auto-restore pci-stub"
                                _td_mem = _call_prompt(
                                    scr,
                                    _prompt_lbl,
                                    "",
                                    title="Guarded Temporary Driver Load for HBM Memtest",
                                    explain=[
                                        "Target: %s (%s) | %s | driver source: %s"
                                        % (_ds.get("bdf") or "?", _did or "?", _state_lbl, _drv_src),
                                        "What this does: acquires burn + Pico locks, re-checks cold/RIR state, loads nvidia + nvidia_uvm,",
                                        "runs SHA-256-pinned memtest_vulkan v0.5.0, then UNCONDITIONALLY unloads nvidia and restores pci-stub.",
                                        "Note: a cold power cycle is still required afterwards before any cold read or hunt.",
                                        "Type exact TEMP DRIVER to proceed (Esc or empty Enter cancels safely).",
                                    ],
                                    strip=False,
                                )
                                if _td_mem != "TEMP DRIVER":
                                    st.log("Temporary driver memtest cancelled; bench left untouched.")
                                    _bench_proceed = False
                if not _bench_proceed:
                    continue
                st._disable_live_temp()
                curses.flushinp()
                _set_bracketed_paste(False)
                curses.endwin()
                try:
                    print("=== CiMP HBM memtest_vulkan v0.5.0 runner (mode=%s, card=%s) ===" % (mode, st.card_label))
                    if mode == "bench":
                        print("Running guarded 5-min memtest_vulkan on bench (--temp-driver, auto driver/vk/binary); pci-stub restores on exit...")
                    print("Note: memtest_vulkan prints progress every ~30s during the 5-min soak (30s quiet pauses between lines are normal; Ctrl+C cancels cleanly).", flush=True)
                    try:
                        ok_run, run_msg = st.hbm_run_memtest(
                            target_mode=mode,
                            host=host_arg,
                            fetch=True,
                            stream_cb=lambda chunk: (sys.stdout.write(chunk), sys.stdout.flush()),
                        )
                        print("\n" + run_msg)
                        if ok_run and st.hbm_ifttt:
                            for ln in mr.format_ifttt_lines(st.hbm_ifttt):
                                print(ln)
                    except KeyboardInterrupt:
                        st.hbm_show_snippet = False
                        st.hbm_error = "memtest_vulkan cancelled by user (bench driver restored)"
                        st.log("memtest_vulkan cancelled cleanly (bench driver restored, locks free).")
                        print("\nCancelled cleanly; bench driver restored and locks released.")
                    try:
                        input("\nPress Enter to return to CiMP HBM viewer...")
                    except (EOFError, KeyboardInterrupt, OSError):
                        pass
                finally:
                    try:
                        curses.flushinp()
                        scr.refresh()
                    except (curses.error, OSError):
                        _mark_tty_terminated(st)
                    _set_bracketed_paste(True)
        elif ch in (ord("g"), ord("G")):
            st.hbm_toggle_vram_gib()
        elif ch in (ord("p"), ord("P")):
            st.hbm_toggle_physical()
        elif ch in (ord("w"), ord("W")):
            p = _call_prompt(
                scr,
                "Save card-bound HBM receipt JSON path",
                "",
                title="Save HBM Memory Receipt (0600 JSON)",
                explain=[
                    "What this does: saves the current triage report with its card_identity and runtime_context.",
                    "Reversible? Yes (local private 0600 JSON file; never touches bench or fuses).",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if p:
                st.hbm_save_receipt(p)
        elif ch in (ord("o"), ord("O")):
            p = _call_prompt(
                scr,
                "Open saved HBM receipt JSON path",
                "",
                title="Open Saved HBM Memory Receipt",
                explain=[
                    "What this does: opens a saved HBM receipt keeping its own card identity intact.",
                    "Card binding: never pairs with a different card selected in the TUI.",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if p:
                st.hbm_open_receipt(p)
        elif ch in (ord("b"), ord("B")):
            p = _call_prompt(
                scr,
                "Baseline HBM receipt JSON path (same card)",
                "",
                title="Compare Against Card-Bound Baseline Receipt",
                explain=[
                    "What this does: pairs a saved baseline receipt side by side with the current capture.",
                    "Safety: strictly refuses pairing unless die_id_sha256 / gpu_uuid matches both captures.",
                    "Cancel: press Esc or empty Enter to cancel safely.",
                ],
            )
            if p:
                st.hbm_load_baseline(p)
        elif ch in (ord("c"), ord("C")):
            st.hbm_clear()
        elif ch in (ord("e"), ord("E")):
            if not st.hbm_report:
                st.hbm_error = "Load a memtest log ([L]), open a receipt ([O]), or add a hex offset ([A]) before exporting a kit."
                st.log("REFUSED: " + st.hbm_error)
                continue
            conflict_pre, resolved_pre = st._hbm_export_identity_conflict()
            if conflict_pre:
                st.hbm_error = conflict_pre
                st.hbm_export_info = None
                st.log("HBM export " + conflict_pre[:90])
                continue
            cid_e = st.hbm_report.get("card_identity") or {}
            saved_uuid = str(cid_e.get("gpu_uuid") or "").strip()
            saved_bdf = str(cid_e.get("bdf") or "").strip()
            saved_label = str(cid_e.get("card_label") or "").strip()
            cur_sel_bdf_raw = str(st.card_cfg.get("bdf") or "").strip()
            cur_sel_bdf = ""
            if cur_sel_bdf_raw:
                try:
                    cur_sel_bdf = bp.parse_bdf(cur_sel_bdf_raw)["canonical"]
                except ValueError:
                    cur_sel_bdf = ""
            rep_wl_bd = str(st.hbm_report.get("workload_bus_dev") or "").strip().lower()
            sel_conflicts_wl = bool(
                cur_sel_bdf
                and (
                    (saved_bdf and saved_bdf != cur_sel_bdf)
                    or (rep_wl_bd and mr._bdf_bus_dev(cur_sel_bdf) != rep_wl_bd)
                )
            )
            if st.hbm_report_from_receipt:
                if saved_uuid:
                    default_bdf = saved_bdf or ("" if sel_conflicts_wl else cur_sel_bdf)
                else:
                    default_bdf = saved_bdf or ("" if sel_conflicts_wl else cur_sel_bdf)
            else:
                default_bdf = saved_bdf or ("" if sel_conflicts_wl else cur_sel_bdf)
            bdf_explain = [
                "What this does: sets optional/target PCI BDF (e.g. 0000:41:00.0); saved GPU UUID is preserved for silicon-bound matching.",
                "Safety gates: refuses conflicting card identity, unmapped Vulkan offsets, scattered faults, or >512 pages (32 MiB GA100 limit).",
                "Reversible? Yes (writes local files only; never touches bench or installs modules).",
                "Cancel: press Esc to cancel safely.",
            ]
            if saved_uuid:
                bdf_explain.insert(0, "Saved GPU UUID %s will be preserved in the retirement kit." % saved_uuid)
            bdf = _call_prompt(
                scr,
                "Target card PCI BDF (DDDD:BB:DD.F)" + (" (blank keeps UUID-only)" if (saved_uuid and not default_bdf) else ""),
                default_bdf,
                title="Export GA100 Retirement Kit (1/2: Target PCI BDF)",
                explain=bdf_explain,
                allow_empty=bool(saved_uuid),
            )
            if bdf is None or ((not bdf) and (not saved_uuid)):
                st.log("HBM retirement kit export cancelled.")
                continue
            conflict_post, _ = st._hbm_export_identity_conflict(bdf=bdf, gpu_uuid=saved_uuid or None)
            if conflict_post:
                st.hbm_error = conflict_post
                st.hbm_export_info = None
                st.log("HBM export " + conflict_post[:90])
                continue
            base_dir = st.card_cfg.get("plan_local") or os.path.dirname(st.plan_path or st.snap_path or "") or "."
            kit_lbl = saved_label if (st.hbm_report_from_receipt and saved_label) else (saved_label or st.card_label)
            default_out = os.path.join(base_dir, "%s-retirement-kit" % kit_lbl)
            out_dir = _call_prompt(
                scr,
                "Output directory for private kit",
                default_out,
                title="Export GA100 Retirement Kit (2/2: Output Directory)",
                explain=[
                    "What this does: writes private mode-0600 blacklist-ga100-*.c, retirement-manifest.json,",
                    "and INSTALL_AND_ROLLBACK.md into a mode-0700 directory.",
                    "Reversible? Yes (local files only; nothing is installed or flashed automatically).",
                    "Cancel: press Esc to cancel safely (empty Enter uses the shown default directory).",
                ],
            )
            if not out_dir:
                st.log("HBM retirement kit export cancelled.")
                continue
            st.hbm_export_kit(out_dir, bdf, gpu_uuid=saved_uuid or None)


def _prompt_line(
    scr,
    prompt: str,
    default: str = "",
    title: str = "",
    explain: list[str] | tuple[str, ...] | None = None,
    strip: bool = True,
    allow_empty: bool = False,
) -> str | None:
    """Real Esc-cancelling getch() line editor with optional plain-English explanation modal."""
    real_scr = _is_native_curses_window(scr)
    prompt_timeout = 250 if real_scr else -1
    restore_timeout = 250 if real_scr else 1000
    try:
        curses.flushinp()
    except (curses.error, OSError):
        pass
    scr.timeout(prompt_timeout)
    try:
        curses.noecho()
    except (curses.error, OSError):
        pass
    try:
        scr.keypad(True)
    except Exception:
        pass
    if hasattr(curses, "set_escdelay"):
        try:
            curses.set_escdelay(25)
        except curses.error:
            pass
    try:
        curses.curs_set(1)
    except curses.error:
        pass

    buf: list[str] = []
    cancelled = False
    val = ""
    _plow = prompt.lower()
    if default:
        hint = " (Enter=default, Esc cancels)"
    elif allow_empty:
        hint = " (Esc cancels)"
    elif any(tok in _plow for tok in ("press enter", "esc cancels", "esc or enter", "esc/enter", "esc or empty")):
        hint = ""
    else:
        hint = " (Esc/empty cancels)"

    def _render() -> None:
        h, w = scr.getmaxyx()
        if explain and h >= 16 and w >= 44:
            inner_w = min(w - 6, 86)
            wrapped: list[str] = []
            for raw_ln in explain:
                s = str(raw_ln or "").strip()
                if not s:
                    wrapped.append("")
                else:
                    wrapped.extend(_wrap_text(s, inner_w, max_lines=3))
            max_body = max(2, min(len(wrapped), h - 8))
            body = wrapped[:max_body]
            box_w = inner_w + 4
            box_h = len(body) + 2
            y0 = max(3, h - 3 - box_h)
            x0 = max(1, (w - box_w) // 2)
            t_lbl = (" " + title[: max(4, inner_w - 2)] + " ") if title else ""
            top_bar = "+-" + t_lbl + "-" * max(0, box_w - 3 - len(t_lbl)) + "+"
            bot_bar = "+" + "-" * (box_w - 2) + "+"
            _safe_add(scr, y0, x0, top_bar[:box_w], curses.A_BOLD)
            for idx, bln in enumerate(body):
                row_s = "| " + bln[:inner_w].ljust(inner_w) + " |"
                battr = curses.A_BOLD if (bln.startswith("WARNING:") or "CONSUMES" in bln) else curses.A_NORMAL
                _safe_add(scr, y0 + 1 + idx, x0, row_s, battr)
            _safe_add(scr, y0 + 1 + len(body), x0, bot_bar[:box_w], curses.A_BOLD)

        prefix = " " + prompt + (" [%s]" % default if default else "") + hint + ": "
        typed = "".join(buf)
        full = prefix + typed
        max_vis = max(1, w - 2)
        if len(full) <= max_vis:
            vis = full
        else:
            vis = full[-max_vis:]
        _safe_add(scr, h - 2, 0, vis.ljust(max(1, w - 1)), curses.A_REVERSE)
        try:
            scr.move(h - 2, min(max_vis, len(vis)))
        except (curses.error, AttributeError):
            pass
        scr.refresh()

    _err_streak = 0
    try:
        while True:
            if _tty_gone(scr):
                _mark_tty_terminated()
                cancelled = True
                break
            _render()
            t0 = time.monotonic()
            ch = scr.getch()
            dt = time.monotonic() - t0
            if _tty_gone(scr):
                _mark_tty_terminated()
                cancelled = True
                break
            if ch == -1:
                if real_scr:
                    if dt < 0.05:
                        _err_streak += 1
                        if _err_streak >= 8:
                            _mark_tty_terminated()
                            cancelled = True
                            break
                    else:
                        _err_streak = 0
                    continue
                _err_streak += 1
                if _err_streak >= 16:
                    cancelled = True
                    break
                continue
            _err_streak = 0
            if ch == curses.KEY_RESIZE:
                try:
                    curses.update_lines_cols()
                except Exception:
                    pass
                continue
            if ch == 27:  # Esc (or bracketed-paste ESC[200~ ... ESC[201~)
                is_paste, payload = _consume_bracketed_paste(scr, restore_timeout=prompt_timeout)
                if is_paste:
                    dec = bytes(b for b in payload if 0 <= b <= 255).decode("utf-8", "replace")
                    for c in dec:
                        if c.isprintable() and c not in ("\r", "\n") and len(buf) < 240:
                            buf.append(c)
                    continue
                cancelled = True
                break
            if ch == 3:  # Ctrl-C
                cancelled = True
                break
            if ch in (10, 13, curses.KEY_ENTER):
                break
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                if buf:
                    buf.pop()
                continue
            if ch == 21:  # Ctrl-U clears input buffer
                buf.clear()
                continue
            if 32 <= ch <= 126:
                if len(buf) < 240:
                    buf.append(chr(ch))
                continue
            if 128 <= ch <= 255:
                raw_bytes = bytearray([ch])
                if hasattr(scr, "nodelay"):
                    try:
                        scr.nodelay(True)
                        for _ in range(3):
                            nxt = scr.getch()
                            if 128 <= nxt <= 191:
                                raw_bytes.append(nxt)
                            else:
                                if nxt != -1 and hasattr(curses, "ungetch"):
                                    try:
                                        curses.ungetch(nxt)
                                    except curses.error:
                                        pass
                                break
                    finally:
                        scr.nodelay(False)
                        scr.timeout(prompt_timeout)
                dec = raw_bytes.decode("utf-8", "replace")
                for c in dec:
                    if c.isprintable() and len(buf) < 240:
                        buf.append(c)
        raw_val = "" if cancelled else "".join(buf)
        val = raw_val.strip() if strip else raw_val
    except (curses.error, KeyboardInterrupt) as _exc:
        if isinstance(_exc, curses.error) and real_scr:
            _mark_tty_terminated()
        val = ""
        cancelled = True
    except OSError as _exc:
        if not _is_tty_hangup_error(_exc, scr):
            raise
        if real_scr:
            _mark_tty_terminated()
        val = ""
        cancelled = True
    finally:
        try:
            scr.timeout(restore_timeout)
        except (curses.error, OSError):
            pass
        try:
            curses.noecho()
        except (curses.error, OSError):
            pass
        try:
            curses.curs_set(0)
        except (curses.error, OSError):
            pass
        if cancelled or not val:
            try:
                curses.flushinp()
            except (curses.error, OSError):
                pass
    if cancelled:
        return None if allow_empty else ""
    if allow_empty:
        return val
    return val or default


def write_media_select_record(st, out_path: str) -> tuple[bool, str]:
    """Write the media record for the loaded snapshot when NVDEC / NVJPG+OFA are selected in Stage 2.

    No typed phrase: selecting the row is the acceptance. Keep-off masks are 0 (every engine on); the engines are
    checked after the burn (Stage 7 [V] reports rc 7/8 until a decode test passes and [K] MEDIA OK is typed)."""
    tool = os.path.join(REPO, "tools", "burn", "media_sweep.py")
    cmd = [sys.executable, "-I", tool, "--snap", st.snap_path, "--out", out_path, "--card", st.card_label,
           "--owner-attest", "--selected", "--nvdec-mask", "0", "--nvjpg-ofa", "0"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        return False, "media record not written (%s); nothing changed." % e
    if r.returncode != 0 or not os.path.exists(out_path):
        last = (r.stderr.strip().splitlines() or ["rc=%d" % r.returncode])[-1]
        return False, "media record not written: %s; nothing changed." % last
    return True, ""


def _call_prompt(
    scr,
    prompt: str,
    default: str = "",
    title: str = "",
    explain: list[str] | tuple[str, ...] | None = None,
    strip: bool = True,
    allow_empty: bool = False,
) -> str | None:
    """Call _prompt_line with modal title/explain/strip when supported (preserves 3-arg test mock compatibility)."""
    fn = _prompt_line
    target = getattr(fn, "side_effect", None)
    check_fn = target if callable(target) else (None if getattr(fn, "_mock_name", None) else fn)
    kwargs: dict = {}
    if check_fn is not None:
        try:
            sig = inspect.signature(check_fn)
            has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            if has_kw or ("title" in sig.parameters and "explain" in sig.parameters):
                kwargs["title"] = title
                kwargs["explain"] = explain
            if not strip and (has_kw or "strip" in sig.parameters):
                kwargs["strip"] = False
            if allow_empty and (has_kw or "allow_empty" in sig.parameters):
                kwargs["allow_empty"] = True
        except (TypeError, ValueError):
            kwargs = {"title": title, "explain": explain}
            if not strip:
                kwargs["strip"] = False
            if allow_empty:
                kwargs["allow_empty"] = True
    else:
        kwargs = {"title": title, "explain": explain}
        if not strip:
            kwargs["strip"] = False
        if allow_empty:
            kwargs["allow_empty"] = True
    return fn(scr, prompt, default, **kwargs)


def _curses_main(scr, st: UIState) -> int:
    global _ACTIVE_TERMINATED
    prev_in_curses = os.environ.get("CIMP_IN_CURSES")
    os.environ["CIMP_IN_CURSES"] = "1"
    real_scr = _is_native_curses_window(scr)
    if real_scr and _stdin_is_live_tty():
        try:
            st._was_tty = True
        except Exception:
            pass
    prev_active_term = _ACTIVE_TERMINATED
    if not getattr(st, "_terminated_signal", False):
        _ACTIVE_TERMINATED = False
    prev_hup = None
    prev_term = None
    install_here = (real_scr or getattr(st, "_was_tty", False)) and not getattr(st, "_sig_installed", False)
    if install_here:
        def _on_term(_signum: int, _frame) -> None:
            _mark_tty_terminated(st)

        try:
            prev_hup = signal.signal(signal.SIGHUP, _on_term)
            prev_term = signal.signal(signal.SIGTERM, _on_term)
        except (ValueError, OSError):
            pass
    try:
        while True:
            try:
                return _curses_loop(scr, st)
            except KeyboardInterrupt:
                # Ctrl-C outside a question (while drawing, or in the middle of an action): keep the console, no traceback.
                # A check that was cut short proves nothing, so the pre-burn gates start over.
                st._invalidate_preburn()
                st.log("Ctrl-C: any check in progress was cancelled; a running hunt keeps going. Press [Q] to quit.")
    except curses.error:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            return 0
        raise
    except OSError as exc:
        if _is_tty_hangup_error(exc, scr, st):
            _mark_tty_terminated(st)
            return 0
        raise
    finally:
        if getattr(st, "_terminated_signal", False) and hasattr(st, "_disable_live_temp"):
            try:
                st._disable_live_temp()
            except Exception:
                pass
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
            _ACTIVE_TERMINATED = prev_active_term
        if prev_in_curses is None:
            os.environ.pop("CIMP_IN_CURSES", None)
        else:
            os.environ["CIMP_IN_CURSES"] = prev_in_curses


def _curses_loop(scr, st: UIState) -> int:
    real_scr = _is_native_curses_window(scr)
    loop_timeout = 250 if real_scr else 1000
    curses.noecho()
    curses.cbreak()
    scr.keypad(True)
    scr.timeout(loop_timeout)
    if hasattr(curses, "set_escdelay"):
        try:
            curses.set_escdelay(25)
        except curses.error:
            pass
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    col = _init_colors()

    hotkeys_by_stage = {
        1: "[T]Test [F]MAC [U]PicoFW [W]Upd [P]PwrON [R]Read [E]ReadExt [L]Load [O]Temp [0]10GB [?]Help [Q]Quit",
        2: "[Spc]Tog [A]Core [Y]Yel [R]Red [X]Adv [M]HBM [Enter]Lock->3 [Bksp]Bk [?]Help [Q]Quit",
        3: "[L]LockLocal [S]Lock+Sync [Up/Dn]Scroll [Enter]Hunt->4 [Bksp]Back [?]Help [Q]Quit",
        4: "[1-6]Mode [A]Sub [L]Plan [X]Adv [U]Pico [G]Hunt [P]STOP [T]Probe [O]Temp [V/Enter]Gate [?]Help [Q]Quit",
        5: "[R]VerifyAll [A]ArmCheck(USES HOLD) [C]Confirm [B]Burn->6 [Bksp]Back [?]Help [Q]Quit",
        6: "[B]StepBurn [A]BurnAll [X]TestRow1 [Enter]Verify->7 [Bksp]Back [?]Help [Q]Quit",
        7: "[C]ColdCycle [V]Verify [U]UsePartial->2 [M]HBM [Bksp]Back [1-7]Go [?]Help [Q]Quit",
    }

    def _stage1_hotkeys(width: int = 120) -> str:
        pmode = (st.eff.get("power") or "").strip().lower()
        if width < 96:
            ptag = "[P]WoL" if pmode == "wol" else "[P]Pwr"
            return "[T]Tst [U]Pico [W]Upd %s [R]Rd [E]Ext [L]Ld [0]10G [?]Hlp [Q]Quit" % ptag
        if pmode == "wol":
            return hotkeys_by_stage[1].replace("[P]PwrON", "[P]Wake")
        return hotkeys_by_stage[1]

    def _stage2_hotkeys(width: int = 120) -> str:
        if st.red_unlocked:
            if width < 104:
                return "[Spc]Tg [A]Grn [Y]Yel [R]A100 [M]HBM [X]Adv [K]Bkp [Ent]Lk [?]Hlp [Q]Quit"
            return "[Spc]Tog [A]Grn [Y]Yel [R]A100 [M]HBM [X]Adv [D]Kit [K]Bkup [Enter]Lock [Bksp]Bk [?]Help [Q]Quit"
        if width < 86:
            return "[Spc]Tg [A]Cor [Y]Yel [R]Red [X]Adv [M]HBM [Ent]Lk [Bksp]Bk [?]Hlp [Q]Quit"
        return hotkeys_by_stage[2]

    def _stage4_hotkeys(width: int = 120) -> str:
        if width < 106:
            return "[1-6]Md [A]Sub [L]Pln [X]Adv [U]Pico [G]Hunt [P]Stop [V]Gate [?]Hlp [Q]Quit"
        return hotkeys_by_stage[4]

    def _run_stage7_media_test_flow(from_verify_prompt: bool = False) -> None:
        if st._refresh_bench_conflict():
            st.log(st._bench_conflict_refusal())
            return
        if st.hunt_alive():
            st.log("REFUSED: hunt is running; stop hunt before running media/ECC tests.")
            return
        if st._controller_lock_busy():
            st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
            return
        mf_cur = st._get_media_functional_owed()
        mf_dict = mf_cur if isinstance(mf_cur, dict) and not _is_conflict_sentinel(mf_cur) and not mf_cur.get("corrupt") else None
        def_groups = list(st.media_test_groups) or cm.infer_test_groups(
            plan_path=st.plan_path, after_snap_path=st.after_snap_path,
            mf_record=mf_dict, include_ecc=True,
        )
        grp_str = ",".join(def_groups)
        auto_allow_ecc_off, ecc_off_reason = _stage7_allow_ecc_disabled(st)
        if auto_allow_ecc_off:
            st.log("Stage 7 [T]: non-ECC card detected (%s) -> passing --allow-ecc-disabled." % ecc_off_reason)
        if from_verify_prompt:
            _flush_modal_input()
            go_ans = _call_prompt(
                scr,
                "Run in-app Decode/Image/ECC test now? [Y/n]",
                "Y",
                title="Fuses Verified on Silicon: Run Functional Decode / Image / ECC Test?",
                explain=[
                    "Detected test groups from this card/plan: %s" % grp_str,
                    "Tests real NVDEC video decode, NVJPG hardware JPEG decode, OFA optical flow, and/or HBM2e ECC sweep.",
                    "Note: MIG (sys_pipe) is not tested here (requires A100 VBIOS + nvidia-smi -mig 1).",
                    "Press Enter / Y to run now, or N / Esc to skip for later (Stage 7 [T] TestMedia is always available).",
                ],
            )
            _flush_modal_input()
            st.media_test_offer_pending = False
            if not go_ans or go_ans.strip().lower() in ("n", "no"):
                st.log("Decode/Image/ECC test deferred; press Stage 7 [T] TestMedia anytime.")
                return
        else:
            st.media_test_offer_pending = False

        _flush_modal_input()
        grp_in = _call_prompt(
            scr,
            "Test groups (nvdec,nvjpg_ofa,ecc | media | all)",
            grp_str,
            title="In-App Decode / Image / ECC Test (1/2: Select Groups)",
            explain=[
                "Groups: media (nvdec,nvjpg_ofa; recommended on CMP 0x20c2 firmware), ecc (HBM2e + HW ECC), or all.",
                "If ffmpeg is missing for NVDEC, CiMP will prompt [y/N] before downloading it. Esc cancels safely.",
            ] + (
                ["Non-ECC card (%s): --allow-ecc-disabled enabled automatically (HBM sweep & Xid checks still enforced)." % ecc_off_reason]
                if auto_allow_ecc_off else []
            ),
        )
        _flush_modal_input()
        if not grp_in:
            st.log("Media/ECC test cancelled.")
            return
        try:
            chosen_groups = cm.parse_groups(grp_in)
        except ValueError as e:
            st.log("REFUSED: %s" % e)
            return

        tgt_in = _call_prompt(
            scr,
            "Target host (bench | local | user@host)",
            "bench",
            title="In-App Decode / Image / ECC Test (2/2: Target Host)",
            explain=[
                "bench: tests the configured bench GPU (passive if nvidia loaded; guarded TEMP DRIVER prompt if pci-stub).",
                "local: runs directly on this machine if the GPU and nvidia driver are here.",
                "user@host: runs over SSH on another Linux host where this card and nvidia driver are loaded.",
                "Esc cancels safely.",
            ],
        )
        _flush_modal_input()
        if not tgt_in:
            st.log("Media/ECC test cancelled.")
            return

        ff_choice = {"asked": False, "allow": False}

        def _tui_confirm_fetch_ffmpeg(target_desc: str, is_remote: bool) -> bool:
            if ff_choice["asked"]:
                return ff_choice["allow"]
            _flush_modal_input()
            dest_note = (
                "and stage it to %s (/opt/cimp-tools/ffmpeg)" % target_desc
                if is_remote else "and cache it in ~/.config/cimp/tools/ffmpeg/ffmpeg"
            )
            ff_ans = _call_prompt(
                scr,
                "Download static ffmpeg (~62 MB from GitHub BtbN/FFmpeg-Builds) now? [y/N]",
                "N",
                title="Missing ffmpeg (Required for NVDEC Bit-Exact Decode)",
                explain=[
                    "ffmpeg was not found on %s." % target_desc,
                    "Answer y to download the newest Linux x86_64 GPL build from GitHub BtbN/FFmpeg-Builds",
                    "(integrity-checked against upstream checksums.sha256) %s." % dest_note,
                    "Default is N (cancel download and run `./cimp media fetch-ffmpeg` manually later).",
                ],
            )
            _flush_modal_input()
            allow_ff = bool(ff_ans and ff_ans.strip().lower() in ("y", "yes"))
            ff_choice["asked"] = True
            ff_choice["allow"] = allow_ff
            _paint_busy_status(scr, st, col, "Running in-app %s functional test on %s..." % (",".join(chosen_groups), tgt_in))
            return allow_ff

        _paint_busy_status(scr, st, col, "Running in-app %s functional test on %s..." % (",".join(chosen_groups), tgt_in))
        res = st.run_media_functional_test(
            groups=chosen_groups,
            target=tgt_in,
            allow_ecc_disabled=auto_allow_ecc_off,
            confirm_fetch_ffmpeg=_tui_confirm_fetch_ffmpeg,
        )

        if res.get("driver_not_loaded") and tgt_in.strip().lower() == "bench":
            ds = (res.get("report") or {}).get("driver_state") or {}
            ds_did = str(ds.get("pci_did") or "").strip().lower()
            bl_mods = list(ds.get("cmdline_module_blacklist") or [])
            drv_src = str(ds.get("staged_driver_dir") or "") or ("system" if ds.get("system_nvidia_available") else "")
            perm_rir_ok = bool(
                ds.get("dsov") == 0
                and ds.get("en_sw") == 0
                and ds.get("dsov_permanent_rir") is True
                and ds_did in cm.RIR_UNLOCK_DIDS
            )
            cold_state_ok = (ds.get("dsov") == 1 and ds.get("en_sw") == 0) or perm_rir_ok
            if (
                not bl_mods
                and cold_state_ok
                and ds_did in cm.TEMP_DRIVER_DIDS
                and drv_src
                and not st._verify_owed()
                and not st.has_active_hold()
            ):
                _flush_modal_input()
                if perm_rir_ok:
                    _td_prompt = "Bench 10 GB GPU is permanently RIR-unlocked (DSOV=0). Type TEMP DRIVER to test & auto-restore"
                    _td_title = "Guarded Temporary Driver Load (Permanent 10 GB RIR Unlock, Auto-Restore)"
                    _td_state = "permanent RIR unlock verified on silicon: DSOV=0x0, EN_SW=0x0 (not a live glitch hold)"
                    _td_rechk = "What this does: acquires Pico lock, re-verifies permanent RIR DSOV=0/EN_SW=0, loads nvidia + nvidia_uvm,"
                else:
                    _td_prompt = "Bench GPU is on pci-stub (DSOV=1). Type TEMP DRIVER to test & auto-restore pci-stub"
                    _td_title = "Guarded Cold-Boot Temporary Driver Load (pci-stub Auto-Restore)"
                    _td_state = "cold state verified: DSOV=0x1, EN_SW=0x0"
                    _td_rechk = "What this does: acquires Pico lock, re-checks DSOV=1/EN_SW=0, loads nvidia + nvidia-uvm,"
                td_ans = _call_prompt(
                    scr,
                    _td_prompt,
                    "",
                    title=_td_title,
                    explain=[
                        "Target: %s (%s) | %s | driver source: %s"
                        % (ds.get("bdf") or "?", ds.get("pci_did") or "?", _td_state, drv_src),
                        _td_rechk,
                        "runs the %s test, then UNCONDITIONALLY unloads nvidia and rebinds pci-stub on exit." % ",".join(chosen_groups),
                        "Type exact TEMP DRIVER to proceed (Esc or empty Enter cancels safely).",
                    ],
                    strip=False,
                )
                _flush_modal_input()
                if td_ans == "TEMP DRIVER":
                    _paint_busy_status(scr, st, col, "Guarded cold-boot %s test on bench (auto-restores pci-stub)..." % ",".join(chosen_groups))
                    res = st.run_media_functional_test(
                        groups=chosen_groups,
                        target="bench",
                        temp_driver=True,
                        driver_dir=drv_src,
                        allow_ecc_disabled=auto_allow_ecc_off,
                        confirm_fetch_ffmpeg=_tui_confirm_fetch_ffmpeg,
                    )
                else:
                    st.log("Temporary driver load cancelled; bench left on pci-stub.")
                    return

        summary_lines = list(cm.format_media_summary_lines(res))
        if auto_allow_ecc_off:
            summary_lines.append("Non-ECC mode: --allow-ecc-disabled active (%s)." % ecc_off_reason)
        standalone_pass = bool(res.get("pass") and not res.get("live_die_verified"))
        if standalone_pass and st._is_media_functional_owed():
            summary_lines = list(summary_lines) + [
                "Standalone diagnostic PASS (die ID not live-verified against bench silicon).",
                "Receipt-backed auto-ack is skipped; Stage 7 [K] AckMedia manual ack remains available.",
            ]
        _flush_modal_input()
        _call_prompt(
            scr,
            "Press Enter or Esc to return to Stage 7",
            "",
            title="In-App Media / ECC Test Result: %s" % (
                "PASS" if res.get("pass") else (
                    "REFUSED" if any(str(e or "").lstrip().upper().startswith("REFUSED:") for e in (res.get("errors") or []))
                    else ("DRIVER NEEDED" if res.get("driver_not_loaded") else "FAIL")
                )
            ),
            explain=summary_lines[:16],
        )
        _flush_modal_input()

        if st._is_media_functional_owed():
            if st.media_test_covers_owed(res):
                mf_now = st._get_media_functional_owed() or {}
                mf_card = str(mf_now.get("card") or st.card_label or "default").strip()
                want_tok = "MEDIA OK %s" % mf_card
                rcpt_path = str(res.get("receipt_path") or st.media_test_receipt_path or "")
                ans_ok = _call_prompt(
                    scr,
                    "All owed media tests PASSED (0 Xids). Type %s to acknowledge & clear" % want_tok,
                    "",
                    title="Media Verification Passed: Acknowledge & Clear media_functional_owed?",
                    explain=[
                        "Verified groups: %s | 0 new NVRM Xids | live die ID verified" % ", ".join(res.get("groups") or []),
                        "Receipt: %s" % (rcpt_path or "(none)"),
                        "What this does: journals this verified receipt (0600) and clears media_functional_owed.",
                        "Type exact %s to clear now, or Esc to keep owed and clear later with [K]." % want_tok,
                    ],
                    strip=False,
                )
                _flush_modal_input()
                if ans_ok:
                    st.ack_media_functional(ans_ok)
                else:
                    st.log("Media test passed; media_functional_owed left active (press [K] when ready).")
            elif standalone_pass:
                st.log(
                    "MEDIA/ECC PASS [%s] (standalone diagnostic; die ID not live-verified). "
                    "Manual Stage 7 [K] AckMedia remains available." % ",".join(res.get("groups") or [])
                )

    def _stage7_hotkeys(width: int = 120) -> str:
        narrow = (width < 98)
        parts = ["[C]Cyc" if narrow else "[C]ColdCycle"]
        vbios_active = bool(
            (st.a100_recovery_state and st.a100_recovery_state.get("a100_vbios_active"))
            or _snapshot_shows_working_a100(st)
        )
        in_rec = bool(st.a100_recovery_state and st.a100_recovery_state.get("in_recovery_mode"))
        if in_rec or (st.plan_targets_a100_devid() and not vbios_active):
            parts.append("[F]Flsh" if narrow else "[F]FlashA100")
        parts.append("[V]Ver" if narrow else "[V]Verify")
        if st._verify_owed() and st.can_abandon_verify_required()[0]:
            parts.append("[A]Abnd" if narrow else "[A]AbandonVerify")
        if st._is_suspect():
            parts.append("[S]Susp" if narrow else "[S]AckSuspect")
        if st.media_test_offer_pending:
            parts.append("[Y]Tst [N]No" if narrow else "[Y]TestNow [N]Later")
        else:
            parts.append("[T]Med" if narrow else "[T]TestMedia")
        if st._is_media_functional_owed():
            parts.append("[K]Ack" if narrow else "[K]AckMedia")
        parts.extend(["[U]Prt", "[M]HBM", "[D]Dg", "[Bksp]Bk"] if narrow else ["[U]UsePartial->2", "[M]HBM", "[D]Diag", "[Bksp]Back"])
        if not (st._verify_owed() or st._is_suspect()):
            parts.append("[1-7]" if narrow else "[1-7]Go")
        parts.extend(["[?]Hlp", "[Q]Quit"] if narrow else ["[?]Help", "[Q]Quit"])
        return " ".join(parts)

    def _handle_quit() -> bool:
        """Confirm quit when hunt/hold/armed state is active. Returns True to exit UI loop."""
        running = st.hunt_alive()
        detached = st.detached_hunt_active()
        if running or detached:
            run_dir = st.hunt_log_dir or st.detached_hunt_run_dir
            stop_path = st.hunt_stop_file or (os.path.join(run_dir, "STOP") if run_dir else "")
            tag = ("pid %d" % st.hunt_proc.pid) if running else (
                ("detached pid %d" % st.detached_hunt_pid) if st.detached_hunt_pid else "detached")
            ans = _call_prompt(
                scr,
                "Hunt %s running: type DETACH or STOP (anything else cancels)" % tag,
                "",
                title="Hunt Still Running - Confirm Quit",
                explain=[
                    "What this does: type DETACH to leave the hunt running in background, or STOP to write STOP (parks cleanly after this boot) and quit.",
                    "Full word required so stray keypresses or pasted text cannot abort an active hunt.",
                    "Cancel: press Esc or empty Enter to stay in the UI.",
                ],
            ).strip().upper()
            if ans == "STOP":
                st.pause_hunt_graceful()
                return True
            if ans == "DETACH":
                if stop_path:
                    st.detached_stop_hint = stop_path
                return True
            st.log("Quit cancelled; hunt continues.")
            return False

        live_session_hold = bool(
            st.goldilocks_seen
            or (st._active_session_run_dir()[0] and st.has_active_hold())
        )
        if _is_real_curses_window(scr) and (
            live_session_hold or st._armed_or_cold_cycle_required() or st._verify_owed()
        ):
            pp_q = st._get_partial_pending()
            if pp_q:
                state_desc = cp.format_partial_pending_warning(pp_q[0]) + " Burnstate marker stays persisted on disk."
            elif st._burn_fault_uncycled():
                state_desc = st._burn_fault_uncycled() + " Quitting does not touch the power."
            elif st._armed_or_cold_cycle_required():
                state_desc = "Bench is armed/burned and still requires a cold cycle (Stage 7 [C] or ./cimp cycle). Burnstate marker stays persisted on disk."
            elif st._verify_owed():
                state_desc = "Cold post-burn verification is still owed (Stage 7 [V] or ./cimp burn verify). verify_required stays persisted on disk."
            else:
                state_desc = "A live hold is active on the bench. Quitting leaves the bench held."
            ans = _call_prompt(
                scr,
                "Type QUIT to exit UI",
                "",
                title="Bench State Active - Confirm Quit",
                explain=[
                    "What this does: exits the terminal UI without changing bench state.",
                    state_desc,
                    "Reversible? Yes (bench state and markers stay safely preserved).",
                    "Cancel: press Esc or empty Enter to stay in the UI.",
                ],
                strip=False,
            )
            if ans == "QUIT":
                return True
            st.log("Quit cancelled; staying in UI.")
            return False
        return True

    def _run_update_flow(from_startup: bool = False) -> int | None:
        """Check/apply repo update. Returns exit code (0=updated, 2=post-merge verification failure) or None to stay in UI."""
        st.update_prompt_shown = True
        if not from_startup:
            _paint_busy_status(scr, st, col, "Checking repo for latest CiMP build...")
            st.check_update_sync()
        u = st.update_info or {}
        u_status = u.get("status") or "OFFLINE"
        if u_status != "UPDATE_AVAILABLE":
            if not from_startup:
                _call_prompt(
                    scr,
                    "Press Enter to close",
                    "",
                    title="CiMP Build & Update Status (%s)" % u_status,
                    explain=[
                        "Local build : %s (branch: %s)" % (
                            st.build_info.get("display", ""),
                            st.build_info.get("branch") or "unknown",
                        ),
                        "Remote check: %s (%s)" % (
                            cupd.redact_url(u.get("remote_url") or cupd.DEFAULT_REMOTE_URL),
                            u.get("branch") or cupd.DEFAULT_BRANCH,
                        ),
                        u.get("message") or ("Status: %s" % u_status),
                    ],
                )
            return None

        def _live_ui_activity_blocker() -> str:
            if st.hunt_alive():
                return "REFUSED: active hunt running; stop hunt before updating CiMP."
            if st.has_active_hold():
                return "REFUSED: an unburned hold is active; do not update CiMP while held."
            if st._armed_or_cold_cycle_required():
                return "REFUSED: bench is armed/burned; cold-cycle and verify before updating CiMP."
            if st._verify_owed():
                return "REFUSED: post-burn cold verification is owed; verify before updating CiMP."
            return ""

        why_u = _live_ui_activity_blocker() or ("REFUSED: controller bench lock busy." if st._controller_lock_busy() else "")
        if why_u:
            if not from_startup:
                st.log(why_u)
            return None

        if not u.get("can_pull", False):
            if not from_startup:
                why_no = (
                    "Working tree has local uncommitted changes; commit or stash them first."
                    if st.build_info.get("dirty")
                    else ("Not a git checkout; re-clone from %s." % cupd.DEFAULT_REMOTE_URL
                          if not st.build_info.get("is_git")
                          else "No git remote `origin` configured; run `./cimp update --remote-url <url>`.")
                )
                _call_prompt(
                    scr,
                    "Press Enter to close",
                    "",
                    title="CiMP Update Available (%s -> %s)" % (st.build_info.get("git_sha", ""), u.get("remote_sha", "")),
                    explain=[
                        "Current build: %s" % st.build_info.get("display", ""),
                        "Latest remote: %s (%s)" % (u.get("remote_sha", ""), u.get("branch", "main")),
                        "Auto-pull blocked: %s" % why_no,
                    ],
                )
            return None

        ans = _call_prompt(
            scr,
            "Type UPDATE to pull latest CiMP now (Esc or empty Enter to skip)",
            "",
            title="CiMP Update Available (%s -> %s)" % (st.build_info.get("git_sha", ""), u.get("remote_sha", "")),
            explain=[
                "Current build: %s" % st.build_info.get("display", ""),
                "Latest remote: %s on %s (%s)" % (
                    u.get("remote_sha", ""),
                    u.get("branch", "main"),
                    cupd.redact_url(u.get("remote_url", "")),
                ),
                "Action: verifies fetched commit against all 18 frozen core pins BEFORE advancing HEAD.",
                "After a successful update, CiMP exits cleanly so you restart on the new build.",
            ],
            strip=False,
        )
        if ans != "UPDATE":
            st.log("CiMP update skipped; press Stage 1 [W] anytime to update.")
            return None

        st._disable_live_temp()
        curses.flushinp()
        _set_bracketed_paste(False)
        curses.endwin()
        exit_rc: int | None = None
        prompt_tail = "return to CiMP UI"
        try:
            res = cupd.apply_update(
                branch=u.get("branch") or cupd.DEFAULT_BRANCH,
                precheck_fn=_live_ui_activity_blocker,
            )
            did_update = bool(res.get("updated"))
            if did_update:
                st.update_applied = True
                exit_rc = 0
                prompt_tail = "exit CiMP UI"
            st.build_info = res["new"]
            st.update_info = {
                **u,
                "status": "UP_TO_DATE",
                "update_available": False,
                "local": res["new"],
                "message": res["message"],
            }
            st.log(res["message"])
            if did_update:
                try:
                    print("\nCiMP was updated on disk (%s). Exiting UI now so you can restart `./cimp start` on the new build." % res["new"]["display"])
                except OSError:
                    pass
        except KeyboardInterrupt:
            st.update_applied = True
            exit_rc = 2
            prompt_tail = "exit CiMP UI"
            st.log("CiMP update interrupted (Ctrl-C).")
            try:
                print("\nUpdate interrupted (Ctrl-C). CiMP closes now, because its files may have changed. Start it again with "
                      "`./cimp start`; if that reports a problem, look at `git status`.")
            except OSError:
                pass
        except Exception as e:
            err_clean = cupd.redact_text(str(e))
            changed = bool(getattr(e, "checkout_changed", False))
            uncertain = bool(getattr(e, "checkout_uncertain", False))
            if changed or uncertain:
                st.update_applied = True
                exit_rc = 2
                prompt_tail = "exit CiMP UI (verification failed)"
            st.log("CiMP update failed: %s" % (err_clean.splitlines()[0][:90] if err_clean else "error"))
            try:
                print("\nERROR: %s" % err_clean)
                if changed or uncertain:
                    print("\nCHECKOUT STATE %s: exiting old CiMP UI with failure so stale code cannot run. Inspect `git status` and restart." % (
                        "CHANGED" if changed else "UNCERTAIN"
                    ))
            except OSError:
                pass
        try:
            input("\nPress Enter to %s..." % prompt_tail)
        except (EOFError, KeyboardInterrupt, OSError):
            pass
        if exit_rc is not None:
            return exit_rc
        try:
            curses.flushinp()
            scr.refresh()
        except (curses.error, OSError):
            _mark_tty_terminated(st)
        return None

    def _run_telemetry_consent_modal() -> None:
        ct = st._telemetry_mod()
        detail_lines = ct.consent_summary_lines()
        short_lines = [
            "Help tune CiMP's adaptive glitch hunter with anonymous run telemetry?",
            "Default is OFF. Nothing is sent unless you opt in with [Y].",
            "Sends only glitch timing, voltage, and outcome stats (never serials, UUIDs, ECIDs, or IPs).",
            "Press [D] for full field details, or change anytime with `./cimp telemetry on|off`.",
        ]
        show_details = False
        _flush_modal_input()
        _cons_fast_err = [0]
        while True:
            if _tty_gone(scr, st):
                _mark_tty_terminated(st)
                return
            try:
                scr.erase()
                mh, mw = scr.getmaxyx()
                hdr_lbl = (
                    " OPTIONAL GLITCH TELEMETRY (OPT-IN) - DETAILS "
                    if show_details else
                    " OPTIONAL GLITCH TELEMETRY (OPT-IN) "
                )
                _safe_add(scr, 0, 0, (hdr_lbl + " " * mw)[:mw], col["hdr"], mw)
                lines = detail_lines if show_details else short_lines
                y = 2
                for ln in lines:
                    if y >= mh - 6:
                        break
                    attr = (
                        col["yellow"] if ln.startswith(("NEVER sent:", "Default is OFF"))
                        else (col["cyan"] if ln.startswith(("Preview ", "Press [D]")) else 0)
                    )
                    _safe_add(scr, y, 2, ln[:max(1, mw - 4)], attr, mw - 4)
                    y += 1
                y = min(mh - 5, y + 1)
                _safe_add(scr, y, 2, "[Y] Yes, opt in to anonymous glitch telemetry", col["green"], mw - 4)
                _safe_add(scr, y + 1, 2, "[N] No, keep telemetry OFF (default; Enter or Esc also declines)", col["dim"], mw - 4)
                _safe_add(
                    scr, y + 2, 2,
                    "[D] Hide details" if show_details else "[D] Show full details (exact fields sent & never sent)",
                    col["cyan"], mw - 4,
                )
                bar_txt = " [Y] Opt In   [N/Enter/Esc] Keep OFF (Default)   [D] %s" % ("Summary" if show_details else "Details")
                _safe_add(scr, mh - 1, 0, (bar_txt + " " * mw)[:mw], col["bar"], mw)
                scr.refresh()
            except curses.error:
                _mark_tty_terminated(st)
                return
            except OSError as exc:
                if _is_tty_hangup_error(exc, scr, st):
                    _mark_tty_terminated(st)
                    return
                raise
            try:
                ch_t = _read_curses_key(scr, st, fast_err_state=_cons_fast_err)
            except KeyboardInterrupt:
                return
            if ch_t == _KEY_HANGUP:
                return
            if ch_t in (-1, curses.KEY_RESIZE):
                continue
            if ch_t in (ord("d"), ord("D")):
                show_details = not show_details
                continue
            if ch_t in (ord("y"), ord("Y")):
                st.set_telemetry_consent("enabled")
                return
            if ch_t in (ord("n"), ord("N"), 10, 13, 27, curses.KEY_ENTER):
                st.set_telemetry_consent("disabled")
                return

    if not getattr(st, "demo_mode", False):
        st.start_background_update_check()
    last_watch_t = 0.0
    prev_drawn_stage = 0
    _main_fast_err = [0]
    while True:
        if _tty_gone(scr, st):
            _mark_tty_terminated(st)
            break
        now = time.time()
        if now - last_watch_t >= 1.5:
            _ui_tick(st, on_beep=lambda: curses.beep() if hasattr(curses, "beep") else None)
            last_watch_t = now

        h, w = scr.getmaxyx()
        if w < 72 or h < 18:
            scr.erase()
            msgs = (
                ("SIMULATED EXAMPLE - " if getattr(st, "demo_mode", False) else "") + ("Terminal too small (%dx%d)." % (w, h)),
                "Enlarge to at least 80x24 (100x30 recommended).",
                "Press Q to quit.",
            )
            mid = max(0, h // 2 - 1)
            for idx, ln in enumerate(msgs):
                if mid + idx < h:
                    _safe_add(scr, mid + idx, max(0, (w - len(ln)) // 2), ln, col["yellow"] if idx < 2 else col["dim"])
            try:
                scr.refresh()
            except curses.error:
                _mark_tty_terminated(st)
                break
            except OSError as exc:
                if _is_tty_hangup_error(exc, scr, st):
                    _mark_tty_terminated(st)
                    break
                raise
            try:
                ch_small = _read_curses_key(scr, st, fast_err_state=_main_fast_err)
            except KeyboardInterrupt:
                if _handle_quit():
                    break
                continue
            if ch_small == _KEY_HANGUP:
                break
            if ch_small in (ord("q"), ord("Q")):
                if _handle_quit():
                    break
            continue

        if (not getattr(st, "demo_mode", False)) and getattr(st, "prompt_telemetry_on_launch", False) and st.needs_telemetry_prompt():
            st.prompt_telemetry_on_launch = False
            try:
                _run_telemetry_consent_modal()
            except Exception:
                pass
            if _tty_gone(scr, st):
                _mark_tty_terminated(st)
                break

        scr.erase()
        if st.stage == 7 and prev_drawn_stage != 7:
            st.reload_cold_cycle_from_burnstate()
        prev_drawn_stage = st.stage
        has_conflict = st._refresh_bench_conflict()
        if getattr(st, "demo_mode", False):
            dc = getattr(st, "demo_controller", None)
            auto_lbl = "Auto:ON" if (dc is not None and getattr(dc, "auto_play", False)) else "Auto:OFF"
            stage_hk = "[N]NextScene [P]PrevScene [1-7]Stage [Space]%s [?]Help [Q]Quit" % auto_lbl
        elif has_conflict:
            stage_hk = "[1-7]Go [?]Help [Q]Quit  (run: %s)" % (
                st.bench_conflict_rebind_cmd or ("./cimp burnstate rebind --profile %s" % st.profile)
            )
        else:
            _cur_w = scr.getmaxyx()[1]
            if st.stage == 1:
                stage_hk = _stage1_hotkeys(_cur_w)
            elif st.stage == 2:
                stage_hk = _stage2_hotkeys(_cur_w)
            elif st.stage == 3 and _cur_w < 86:
                stage_hk = "[L]Lock [S]Sync [Up/Dn]Scrl [Ent]Hunt->4 [Bksp]Bk [?]Hlp [Q]Quit"
            elif st.stage == 4:
                stage_hk = _stage4_hotkeys(_cur_w)
            elif st.stage == 5 and _cur_w < 86:
                stage_hk = "[R]VerAll [A]Arm(HOLD) [C]Conf [B]Burn->6 [Bksp]Bk [?]Hlp [Q]Quit"
            elif st.stage == 6 and _cur_w < 86:
                stage_hk = "[B]Step [A]BurnAll [X]Row1 [Ent]Ver->7 [Bksp]Bk [?]Hlp [Q]Quit"
            elif st.stage == 7:
                stage_hk = _stage7_hotkeys(_cur_w)
            else:
                stage_hk = hotkeys_by_stage.get(st.stage, "[?]Help [Q]Quit")
        top, bot = _draw_header_and_footer(scr, st, col, stage_hk)
        if has_conflict:
            _draw_bench_conflict_panel(scr, st, col, top, bot)
        elif st.stage == 1:
            _draw_stage1(scr, st, col, top, bot)
        elif st.stage == 2:
            _draw_stage2(scr, st, col, top, bot)
        elif st.stage == 3:
            _draw_stage3(scr, st, col, top, bot)
        elif st.stage == 4:
            _draw_stage4(scr, st, col, top, bot)
        elif st.stage == 5:
            _draw_stage5(scr, st, col, top, bot)
        elif st.stage == 6:
            _draw_stage6_launcher(scr, st, col, top, bot)
        elif st.stage == 7:
            _draw_stage7(scr, st, col, top, bot)
        scr.refresh()
        if (not getattr(st, "demo_mode", False)) and st.can_prompt_update_now():
            upd_rc = _run_update_flow(from_startup=True)
            if upd_rc is not None:
                return upd_rc
            continue

        try:
            ch = _read_curses_key(scr, st, use_paste_guard=True, fast_err_state=_main_fast_err)
        except KeyboardInterrupt:
            if _handle_quit():
                break
            continue
        if ch == _KEY_HANGUP:
            break
        if ch == _PASTE_SWALLOWED:
            st.log("Ignored pasted text burst (bracketed paste guard); hunt/bench untouched.")
            continue
        if ch == -1 or ch == curses.KEY_RESIZE:
            continue
        if ch == ord("?"):
            _draw_help_overlay(scr, st, col)
            continue
        if ch == ord("!"):
            _draw_doctor_overlay(scr, st, col)
            if _tty_gone(scr, st):
                _mark_tty_terminated(st)
                break
            continue
        if ch in (ord("q"), ord("Q")):
            if getattr(st, "demo_mode", False):
                break
            if _handle_quit():
                break
            continue

        if getattr(st, "demo_mode", False):
            dc = getattr(st, "demo_controller", None)
            if ch in (ord("n"), ord("N"), ord("]"), curses.KEY_RIGHT, 10, 13, curses.KEY_ENTER):
                if dc is not None:
                    dc.next_scene()
            elif ch in (ord("p"), ord("P"), ord("["), curses.KEY_LEFT, curses.KEY_BACKSPACE, 127, 8):
                if dc is not None:
                    dc.prev_scene()
            elif ch == ord(" "):
                if dc is not None:
                    dc.toggle_auto_play()
            elif ch in (ord("s"), ord("S")) and dc is not None and hasattr(dc, "step_hunt_shot"):
                if not dc.step_hunt_shot():
                    st.log("SIMULATED EXAMPLE: press [N] for next scene or [P] for previous scene.")
            elif ord("1") <= ch <= ord("7"):
                st.stage = ch - ord("0")
                st.brief_scroll = 0
                st.log("SIMULATED EXAMPLE: viewing Stage %d (offline demo; press [N]/[P] to change scene)." % st.stage)
            elif ch == curses.KEY_UP:
                if st.stage == 2:
                    st.fuse_cursor = max(0, st.fuse_cursor - 1)
                else:
                    st.brief_scroll = max(0, st.brief_scroll - 1)
            elif ch == curses.KEY_DOWN:
                if st.stage == 2:
                    st.fuse_cursor = min(len(cp.ALL_BURNABLE_GROUPS) - 1, st.fuse_cursor + 1)
                else:
                    st.brief_scroll = st.brief_scroll + 1
            else:
                st.log("SIMULATED EXAMPLE: live bench/hardware actions are disabled ([N]/[P] step scenes, [1-7] stage, [Q] quit).")
            continue

        # Global live-temp toggle (opt-in) in stages 1, 4, 5
        if ch in (ord("o"), ord("O")) and st.stage in (1, 4, 5):
            if st._live_temp_blocked_by_hold():
                st._disable_live_temp()
                st.log("REFUSED: live temp disabled while a hold is up or controller is armed (takes the Pico lock).")
                continue
            if st._live_temp_blocked_by_arm():
                st._disable_live_temp()
                st.log("REFUSED: live temp disabled while the controller is armed (takes the Pico lock). %s"
                       % cp.LIVE_TEMP_ARMED_NEXT)
                continue
            if not st.live_temp_enabled:
                _paint_busy_status(scr, st, col, "Checking bench identity and state before live temp...")
                why_lt = st._live_temp_gate_on()
                if why_lt:
                    st._disable_live_temp()
                    st.log(why_lt)
                    continue
            st.live_temp_enabled = not st.live_temp_enabled
            st.live_temp_hold_optin = False
            if not st.live_temp_enabled and st.watch is not None:
                st.watch.o["live_temp"] = False
            st.log("Opt-in live Pico temp polling: %s" % ("ON" if st.live_temp_enabled else "OFF"))
            continue

        # Global stage jumps (Stage 4 uses 1-6 for hunt modes; it has its own [7])
        if st.stage != 4 and ord("1") <= ch <= ord("7"):
            st.stage = ch - ord("0")
            st.brief_scroll = 0
            continue

        if st.stage == 1:
            if ch in (ord("t"), ord("T")):
                _paint_busy_status(scr, st, col, "Running bench health checks (SSH / Pico / HotPlug+)...")
                st.run_bench_checks()
            elif ch in (ord("u"), ord("U")):
                _run_pico_overlay(scr, st, col)
            elif ch in (ord("w"), ord("W")):
                upd_rc = _run_update_flow(from_startup=False)
                if upd_rc is not None:
                    return upd_rc
            elif ch in (ord("f"), ord("F")):
                _paint_busy_status(scr, st, col, "Scanning LAN for bench MAC & verifying strict SSH host key...")
                st.find_bench_mac()
            elif ch in (ord("p"), ord("P")):
                ok_pf_p, why_pf_p = st._check_local_bench_preflight(check_extended=True)
                if not ok_pf_p:
                    st.log(why_pf_p)
                elif st.hunt_alive():
                    st.log("REFUSED: hunt is running; cannot power on bench.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                elif st._armed_or_cold_cycle_required():
                    st.log(st._no_cold_advice(
                        "REFUSED: controller was armed/burned; run Stage 7 [C] cold power cycle before powering on."))
                else:
                    pmode_p = (st.eff.get("power") or "").strip().lower()
                    is_wol_p = (pmode_p == "wol")
                    act_desc = "sends Wake-on-LAN magic packets (UDP ports 9 & 7) to the bench NIC" if is_wol_p else "sends IPMI chassis power ON to the bench host"
                    has_hold = st.has_active_hold()
                    if has_hold:
                        want = "DISCARD HOLD"
                        prompt = (
                            "Type DISCARD HOLD to send Wake-on-LAN packet (anything else cancels)"
                            if is_wol_p else
                            "Type DISCARD HOLD to power on bench (anything else cancels)"
                        )
                        modal_title = "WARNING: Active Hold - Wake-on-LAN" if is_wol_p else "WARNING: Active Hold - Power ON"
                        explain = [
                            "What this does: %s." % act_desc,
                            "WARNING: an unburned hold is active; powering on/cycling drops that hold.",
                            "Reversible? Yes (no fuses written).",
                            "Cancel: press Esc or empty Enter to cancel safely.",
                        ]
                    else:
                        want = "POWERON"
                        prompt = (
                            "Type POWERON to send Wake-on-LAN packet (anything else cancels)"
                            if is_wol_p else
                            "Type POWERON to send IPMI power ON (anything else cancels)"
                        )
                        modal_title = "Wake-on-LAN Power ON" if is_wol_p else "IPMI Chassis Power ON"
                        explain = [
                            "What this does: %s (normal boot, no glitch)." % act_desc,
                            "Reversible? Yes (no fuses written).",
                            "Cancel: press Esc or empty Enter to cancel safely.",
                        ]
                    ans = _call_prompt(scr, prompt, "", title=modal_title, explain=explain, strip=False)
                    if ans == want:
                        _paint_busy_status(scr, st, col, "Sending Wake-on-LAN magic packet..." if is_wol_p else "Sending IPMI chassis power ON...")
                        st.power_on_bench(discard_hold=has_hold)
                    else:
                        st.log("Power ON cancelled.")
            elif ch in (ord("r"), ord("R")):
                if not (st.hunt_alive() or st._controller_lock_busy()
                        or st.has_active_hold() or st._armed_or_cold_cycle_required() or st._verify_owed()):
                    _paint_busy_status(scr, st, col, "Capturing live cold 512-row snapshot from bench (~15s)...")
                st.capture_live_snapshot(ext=False)
            elif ch in (ord("e"), ord("E")):
                if not (st.hunt_alive() or st.cimp.controller_lock_busy(st.profile)
                        or st.has_active_hold() or st._armed_or_cold_cycle_required()):
                    _paint_busy_status(scr, st, col, "Capturing live cold 512-row --ext snapshot from bench (~15s)...")
                st.capture_live_snapshot(ext=True)
            elif ch in (ord("l"), ord("L")):
                if st._verify_owed():
                    st.log(st._verify_owed_replace_refusal())
                else:
                    p = _call_prompt(
                        scr,
                        "Cold snapshot JSON path",
                        st.snap_path,
                        title="Load Cold Snapshot JSON",
                        explain=[
                            "What this does: loads a 512-row cold vfi_snap.py --rows JSON file from disk.",
                            "Expected file: a cold-boot snapshot (DSOV=0x1) captured before unlocking.",
                            "Reversible? Yes (read-only inspection; no fuses or bench state modified).",
                            "Cancel: press Esc to cancel safely (empty Enter uses the shown default path).",
                        ],
                    )
                    if p:
                        st.load_snapshot(p)
            elif ch == ord("0"):
                _sw_block = ""
                if st._refresh_bench_conflict():
                    st.log(st._bench_conflict_refusal())
                    continue
                _bs_corrupt = (st._persisted_armed_boot_id() == "__corrupt__")
                if st.hunt_alive():
                    _sw_block = "8 GB hunt is active (pid %d); stop hunt first." % st.hunt_proc.pid
                elif st.detached_hunt_active():
                    _sw_block = "an adopted/detached 8 GB hunt is active; stop it first."
                elif st._controller_lock_busy():
                    _sw_block = "controller bench lock is busy (another hunt/burn/cycle is active)."
                elif _bs_corrupt:
                    _sw_block = "bench-burnstate.json is unreadable/corrupt; resolve burnstate before switching modes."
                elif st._armed_or_cold_cycle_required():
                    _sw_block = "bench was armed/burned on this boot; run Stage 7 [C] cold cycle first."
                elif st._verify_owed():
                    _sw_block = "Stage 7 [V] cold verify is owed on this bench."
                elif st._is_suspect() or st._get_partial_pending():
                    _sw_block = "unresolved suspect/partial-burn state on this bench."
                elif st.has_active_hold():
                    _sw_block = "an unburned 8 GB hold is on record: Stage 7 [C], type DISCARD HOLD."
                if _sw_block:
                    st.log(st._no_cold_advice("REFUSED: cannot switch to 10 GB mode while %s" % _sw_block))
                else:
                    try:
                        st.reload_profile()
                    except Exception:
                        pass
                    st.switch_to_10g = True
                    break
            elif ch in (10, 13, curses.KEY_ENTER):
                if st.info and st.retired_snapshot_reason:
                    st.log("REFUSED: the loaded snapshot is retired and cannot be planned; press [R] for a fresh cold capture.")
                elif st.info:
                    st.stage = 2
                else:
                    st.log("Load or read a cold snapshot first ([R] or [L]).")

        elif st.stage == 2:
            if ch == curses.KEY_UP:
                st.fuse_cursor = max(0, st.fuse_cursor - 1)
            elif ch == curses.KEY_DOWN:
                st.fuse_cursor = min(len(st.ext_fuses) - 1, st.fuse_cursor + 1)
            elif ch == ord(" "):
                if st.ext_fuses and 0 <= st.fuse_cursor < len(st.ext_fuses):
                    cur_item = st.ext_fuses[st.fuse_cursor]
                    cur_key = cur_item["key"]
                    override_done = False
                    if (
                        cur_item.get("burnable")
                        and not st.groups.get(cur_key, False)
                        and cur_item.get("has_change") is False
                    ):
                        if cur_item.get("live_regs_ok") is False:
                            st.toggle_fuse_at_cursor()
                            continue
                        ov = _call_prompt(
                            scr,
                            "%s is already at target. Type OVERRIDE to select anyway (anything else cancels)"
                            % cur_item["label"],
                            "",
                            title="Already Active on Silicon",
                            explain=[
                                "This fuse group already matches target on silicon (0 records needed).",
                                "Type OVERRIDE to select it anyway, or press Enter/Esc to leave it OFF.",
                            ],
                        )
                        if (ov or "").strip().upper() != "OVERRIDE":
                            st.log("%s kept OFF (already at target on silicon)." % cur_item["label"])
                            continue
                        override_done = True
                    if cur_item.get("burnable") and cur_item.get("opt_in") and cur_item.get("tier") != "red" and not st.groups.get(cur_key, False):
                        ok_green, pending_green = cp.check_green_complete_for_ext(st.info, selected_groups=st.groups)
                        if not ok_green:
                            st.log(
                                "REFUSED: extended group %s requires every pending Green Core group "
                                "(compute/memory/pcie) already complete cold or selected in the same plan (%s)."
                                % (cur_item["label"], ", ".join(pending_green[:3]) or "Green incomplete")
                            )
                            continue
                        if cur_item.get("live_regs_ok") is False:
                            st.log(
                                "REFUSED: %s requires a cold --ext snapshot (capture via Stage 1 [E] or vfi_snap.py --rows --ext first)."
                                % cur_item["label"]
                            )
                            continue
                        mko_val = None
                        ms_abs = ""
                        if cur_key in cp.MEDIA_GROUPS:
                            ms_abs = st.default_media_sweep_path()
                            if not os.path.exists(ms_abs):
                                ok_w, why_w = write_media_select_record(st, ms_abs)
                                if not ok_w:
                                    st.log("%s left OFF: %s" % (cur_item["label"], why_w))
                                    continue
                            ok_m, mko_or_err = st.media_mask_from_record(ms_abs, cur_key)
                            if not ok_m:
                                st.log(mko_or_err)
                                continue
                            mko_val = mko_or_err
                        st.toggle_fuse_at_cursor(
                            confirm_token=cur_key.upper(), media_keep_off_val=mko_val,
                            media_sweep_path=ms_abs, override_done=override_done,
                        )
                    else:
                        st.toggle_fuse_at_cursor(override_done=override_done)
                else:
                    st.toggle_fuse_at_cursor()
            elif ch in (ord("a"), ord("A")):
                st.select_all_green()
            elif ch in (ord("y"), ord("Y")):
                ok_y, why_y = st.yellow_all_ready()
                if not ok_y:
                    st.log(why_y)
                else:
                    ms_y = st.default_media_sweep_path()
                    ok_w, why_w = (True, "") if os.path.exists(ms_y) else write_media_select_record(st, ms_y)
                    if ok_w:
                        st.enable_all_yellow(ms_y)
                    else:
                        st.log("All Yellow not turned on: %s" % why_w)
            elif ch in (ord("r"), ord("R")):
                if not st.red_unlocked:
                    st.unlock_red()
                else:
                    ans_r = _call_prompt(
                        scr,
                        "Type ALL (1-shot Green+Yellow+Red A100) or A100 (Red A100; Esc cancels)",
                        "",
                        title="Select A100 Conversion Preset (1-Shot or Pass 2)",
                        explain=[
                            "ALL  : 1-shot full A100 (pending Green Core + Yellow MIG/NVDEC/NVJPG/OFA + Red A100).",
                            "       Typing ALL writes an ACCEPT UNTESTED owner-attestation media record (masks 0x00/0);",
                            "       NVDEC/NVJPG/OFA functional testing happens after burn + A100 VBIOS flash.",
                            "A100 : pending Green Core (if stock) + Red A100 (speed_select, reconfig, FP64, ECC, row-remap, DevID).",
                            "Already-set [=] or b29 ECC-locked fuses are skipped automatically. Back up stock VBIOS with [K] first.",
                            "Type ALL or A100 to apply, or press Enter/Esc to toggle items individually with Space.",
                        ],
                    )
                    tok_r = (ans_r or "").strip().upper()
                    if tok_r == "ALL":
                        ms_all = st.default_media_sweep_path()
                        by_k_r = {it["key"]: it for it in st.ext_fuses}
                        need_ms = any(
                            by_k_r.get(g) is None or (by_k_r[g].get("has_change") is not False and by_k_r[g].get("live_regs_ok") is not False)
                            for g in cp.MEDIA_GROUPS
                        )
                        if need_ms and not os.path.exists(ms_all):
                            ok_w, why_w = write_media_select_record(st, ms_all)
                        else:
                            ok_w, why_w = True, ""
                        if ok_w:
                            st.enable_red_a100_preset(include_yellow=True, media_sweep_path=ms_all)
                        else:
                            st.log("1-shot ALL A100 preset cancelled: %s" % why_w)
                    elif tok_r == "A100":
                        st.enable_red_a100_preset(include_yellow=False)
                    else:
                        st.log("A100 preset cancelled (items unchanged; use Space to toggle individually).")
            elif ch in (ord("d"), ord("D")):
                _paint_busy_status(scr, st, col, "Fetching & SHA-256 verifying A100 kit from cmp.wiki (~5s)...")
                try:
                    fk = ca.fetch_a100_kit()
                    st.log("A100 kit ready in %s (autoload active; pinned SHA-256 verified)." % fk["kit_dir"])
                except Exception as e:
                    st.log("A100 fetch-kit failed: %s" % e)
            elif ch in (ord("k"), ord("K")):
                if st.hunt_alive():
                    st.log("REFUSED: hunt is running; stop hunt before stock VBIOS backup.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy.")
                elif not st.snap_path or not os.path.isfile(st.snap_path):
                    st.log("REFUSED: capture or load a cold snapshot in Stage 1 before backing up stock VBIOS.")
                else:
                    _paint_busy_status(scr, st, col, "Backing up stock CMP VBIOS + InfoROM from bench (~30s)...")
                    try:
                        bk_res = ca.run_remote_a100_backup(
                            st.cimp, st.profile, st.eff, st.cards,
                            card_label=st.card_label,
                            snap_path=st.snap_path,
                            log=st.log,
                        )
                        if bk_res.get("cached"):
                            st.log("A100 stock backup already verified in %s." % bk_res["backup_dir"])
                        else:
                            st.log("A100 stock backup saved & verified in %s." % bk_res["backup_dir"])
                    except (Exception, SystemExit) as e:
                        st.log("A100 remote backup failed: %s" % e)
            elif ch in (ord("m"), ord("M")):
                _run_hbm_overlay(scr, st, col)
            elif ch in (ord("x"), ord("X")):
                _run_advanced_drawer(scr, st, col)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 1
            elif ch in (10, 13, curses.KEY_ENTER):
                if st._refresh_bench_conflict():
                    st.log(st._bench_conflict_refusal())
                elif st._verify_owed():
                    st.log(st._verify_owed_replace_refusal())
                elif st.retired_snapshot_reason:
                    st.log(
                        st.retired_snapshot_reason
                        if st.retired_snapshot_reason.upper().startswith("REFUSED:")
                        else ("REFUSED: %s" % st.retired_snapshot_reason)
                    )
                else:
                    prev_chk = st.recompute_preview()
                    if not prev_chk or prev_chk.get("state") != "ok" or not prev_chk.get("plan_bytes"):
                        st.log("Cannot lock plan: %s" % ((prev_chk or {}).get("detail") or "Select at least one unlock group to compute a burn plan."))
                        continue
                    cand_psha = hashlib.sha256(prev_chk["plan_bytes"]).hexdigest().lower()
                    cand_ssha = ((st.info or {}).get("snap_sha") or st.snap_sha or "").strip().lower()
                    ok_ab2, why_ab2 = st._check_plan_not_abandoned(
                        plan_sha=cand_psha, snap_sha=cand_ssha, snap_path=st.snap_path,
                        require_cleared_replan=False,
                    )
                    if not ok_ab2:
                        st.log(why_ab2)
                        continue
                    diffs = _diff_card_identity_safe(st.card_cfg, st.info, st.snap_path)
                    proceed_lock = True
                    if diffs:
                        diff_lines = ["  " + d for d in diffs]
                        ans = _call_prompt(
                            scr,
                            "Card identity changes. Type UPDATE to confirm",
                            "",
                            title="Confirm Profile Card Identity Update",
                            explain=[
                                "What this does: locks the fuse plan and updates card '%s' profile identity:" % st.card_label,
                            ] + diff_lines + [
                                "Any existing plan file with different bytes will be backed up (.bak-*) first.",
                                "Reversible? Yes (no fuses written).",
                                "Cancel: press Esc or empty Enter to keep the current profile unchanged.",
                            ],
                            strip=False,
                        )
                        if ans != "UPDATE":
                            st.log("Plan lock cancelled; card profile identity unchanged.")
                            proceed_lock = False
                    if proceed_lock:
                        _paint_busy_status(scr, st, col, "Computing & cross-checking fuse plan (Python + Node)...")
                        if st.lock_plan_and_brief(sync_bench=False):
                            st.stage = 3
                            st.brief_scroll = 0

        elif st.stage == 3:
            if ch == curses.KEY_UP:
                st.brief_scroll = max(0, st.brief_scroll - 1)
            elif ch == curses.KEY_DOWN:
                st.brief_scroll += 1
            elif ch in (ord("l"), ord("L")):
                if not st._verify_owed():
                    _paint_busy_status(scr, st, col, "Locking plan locally & running Python + Node cross-check...")
                st.lock_plan_and_brief(sync_bench=False)
            elif ch in (ord("s"), ord("S")):
                if not st._verify_owed():
                    _paint_busy_status(scr, st, col, "Locking plan, syncing to bench & verifying remote SHA-256...")
                st.lock_plan_and_brief(sync_bench=True)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 2
            elif ch in (10, 13, curses.KEY_ENTER):
                if st.plan_synced:
                    st.stage = 4
                else:
                    ans = _call_prompt(
                        scr,
                        "Plan not synced yet. Type SYNC to sync now, or SKIP to view Stage 4",
                        "",
                        title="Bench Sync Required Before Hunting",
                        explain=[
                            "What this does: Stage 4 auto-hunt verifies that your plan & snapshot exist on the bench with matching SHA-256.",
                            "Type SYNC to lock & sync to bench now (recommended), or SKIP to open Stage 4 view-only.",
                            "Reversible? Yes (copies plan/snapshot JSON only; no fuses written).",
                            "Cancel: press Esc or empty Enter to stay on Stage 3.",
                        ],
                    ).upper()
                    if ans == "SYNC":
                        _paint_busy_status(scr, st, col, "Locking plan, syncing to bench & verifying remote SHA-256...")
                        if st.lock_plan_and_brief(sync_bench=True):
                            st.stage = 4
                    elif ans == "SKIP":
                        st.stage = 4
                        st.log("Opened Stage 4 without bench sync (press [Backspace] -> [S] before hunting).")
                    else:
                        st.log("Stayed on Stage 3. Press [S] to lock & sync plan to bench.")

        elif st.stage == 4:
            if ord("1") <= ch <= ord("6"):
                idx = ch - ord("1")
                if idx < len(HUNT_MODES):
                    st.hunt_mode_idx = idx
                    st.log("Hunt mode: %s" % HUNT_MODES[idx]["label"])
            elif ch in (ord("a"), ord("A")):
                cur_i = ADAPTIVE_SUBMODES.index(st.adaptive_submode) if st.adaptive_submode in ADAPTIVE_SUBMODES else 0
                st.adaptive_submode = ADAPTIVE_SUBMODES[(cur_i + 1) % len(ADAPTIVE_SUBMODES)]
                st.hunt_mode_idx = 0
                st.log("Adaptive sub-mode: %s" % st.adaptive_submode)
            elif ch in (ord("l"), ord("L")):
                if st.hunt_alive():
                    st.log("REFUSED: stop active hunt before changing custom plan.")
                else:
                    ans = _call_prompt(
                        scr,
                        "Path to custom hunt plan JSON (empty Enter clears custom plan)",
                        st.hunt_plan_custom or "",
                        title="Stage 4: Load Custom Hunt Plan JSON",
                        explain=[
                            "Accepts any JSON plan generated by `goldilocks_hunt.py` (train/slow/overlap/dwell/adaptive).",
                            "Submit an empty path to return to the built-in Stage 4 hunt modes.",
                            "Press Esc to cancel without changes.",
                        ],
                    )
                    if ans is not None:
                        st.set_custom_hunt_plan(ans)
            elif ch == ord("7"):
                if (st._armed_or_cold_cycle_required() or st._verify_owed() or st._is_suspect() or st._is_media_functional_owed()
                        or st.has_active_hold() or not (st.hunt_alive() or st.detached_hunt_active())):
                    st.stage = 7
                    st.brief_scroll = 0
                else:
                    st.log("A hunt is running: press [P] to stop it, then [7].")
            elif ch in (ord("t"), ord("T")):
                st.trace_probe_on = not st.trace_probe_on
                st.log("Probe mode: %s" % (
                    "TRACE/PROBE-ON (for calibration sessions; toggle [T] off for production hunts)"
                    if st.trace_probe_on else
                    "PROBE-OFF (production hunts)"))
            elif ch in (ord("g"), ord("G")):
                mode = HUNT_MODES[st.hunt_mode_idx]
                if mode["key"] == "watch":
                    st.start_hunt(check_locks=False, check_remote_plan=False)
                elif not st._check_local_bench_preflight(check_extended=True)[0]:
                    st.log(st._check_local_bench_preflight(check_extended=True)[1])
                elif st.hunt_alive():
                    st.log("REFUSED: hunt already running (pid %d)." % st.hunt_proc.pid)
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                elif st._armed_or_cold_cycle_required():
                    st.log(st._no_cold_advice(
                        "REFUSED: controller was armed/burned; run Stage 7 [C] cold power cycle before starting a new hunt."))
                elif st._verify_owed():
                    _ok_v, why_v = st._check_verify_not_owed()
                    st.log(why_v or "REFUSED: cold verify owed: run Stage 7 [V]")
                elif st._has_bench_conflict():
                    st.log(st._bench_conflict_refusal())
                elif st._is_suspect():
                    _ok_s, why_s = st._check_not_suspect()
                    st.log(why_s or "REFUSED: card marked SUSPECT; clear via Stage 7 [S] or [U]")
                elif not st._check_plan_not_abandoned()[0]:
                    st.log(st._check_plan_not_abandoned()[1])
                elif st.plan_already_completed:
                    st.log(
                        "REFUSED: plan already verified COMPLETE on silicon; "
                        "capture a fresh cold snapshot in Stage 1 [R] before starting a new hunt."
                    )
                elif st.hunt_plan_custom and st.hunt_plan_error:
                    st.log("REFUSED: %s" % st.hunt_plan_error)
                elif st.hunt_plan_custom and not st.check_custom_hunt_plan_conflicts()[0]:
                    st.log(st.check_custom_hunt_plan_conflicts()[1])
                else:
                    _tr, desc = st.effective_hunt_plan_info()
                    has_hold = st.has_active_hold()
                    want = "DISCARD HOLD" if has_hold else "HUNT"
                    shot_cap = st.hunt_plan_shot_cap if st.hunt_plan_custom else int(mode.get("shot_cap") or 120)
                    tmin = float(st.eff.get("tmin_c", 39.5))
                    tstart = float(st.eff.get("tstart_c", 40.6))
                    explain = [
                        "What this does: launches '%s' (%s)." % (
                            os.path.basename(st.hunt_plan_custom) if st.hunt_plan_custom else mode["label"],
                            desc if st.hunt_plan_custom else mode["desc"],
                        ),
                        "Limits: max %d shots/boot | temp band %.1f-%.1f C | NO_ON_HOLD=1 (hunting NEVER burns)." % (
                            shot_cap, tmin, tstart),
                    ]
                    if has_hold:
                        explain.append("WARNING: an active hold exists on the bench; this power-cycles the bench and the hold is gone.")
                        explain.append("Reversible? No, only another hunt can find a new hold. Nothing is written to the card.")
                    else:
                        explain.append("Reversible? Yes (glitch hunt only; pauses automatically on Goldilocks hold).")
                    explain.append("Cancel: press Esc or empty Enter to cancel safely.")
                    ans = _call_prompt(
                        scr,
                        "Launch %s (%s)? Type %s" % (mode["key"], desc, want),
                        "",
                        title="WARNING: Discard Hold & Hunt" if has_hold else "Launch Goldilocks Auto-Hunt",
                        explain=explain,
                        strip=False,
                    )
                    if ans == want:
                        _paint_busy_status(scr, st, col, "Checking bench locks, remote plan SHA & launching hunt...")
                        st.start_hunt(discard_hold=(want == "DISCARD HOLD"))
                    else:
                        st.log("Hunt launch cancelled.")
            elif ch in (ord("p"), ord("P"), ord("k"), ord("K")):
                st.pause_hunt_graceful()
            elif ch in (ord("x"), ord("X")):
                _run_advanced_drawer(scr, st, col)
            elif ch in (ord("v"), ord("V"), 10, 13, curses.KEY_ENTER):
                phase_k, phase_msg = (st.watch_snap.get("phase") or ("", ""))
                if phase_k == "HOLD" and "NOT a burn window" in str(phase_msg):
                    st.log("REFUSED: current hold is NOT a Goldilocks write window (CRC 0x44 / STALL); cannot enter Hold Gate.")
                else:
                    st.stage = 5
                    st.brief_scroll = 0
            elif ch in (ord("u"), ord("U")):
                _run_pico_overlay(scr, st, col)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 3

        elif st.stage == 5:
            if ch == curses.KEY_UP:
                st.brief_scroll = max(0, st.brief_scroll - 1)
            elif ch == curses.KEY_DOWN:
                st.brief_scroll += 1
            elif ch in (ord("r"), ord("R")):
                st._disable_live_temp()
                if not st._verify_owed() and not st._is_suspect():
                    _paint_busy_status(scr, st, col, "Probing live controller window, git tree, tool SHAs & plan...")
                st.run_preburn_verification()
            elif ch in (ord("a"), ord("A")):
                ok_pf_a, why_pf_a = st._check_local_bench_preflight(check_extended=True)
                if not ok_pf_a:
                    st.log(why_pf_a)
                elif not st.plan_path or not st.snap_path:
                    st.log("REFUSED: lock plan and snapshot in Stage 3 before arm-check.")
                elif st.hunt_alive():
                    st.log("REFUSED: wait for active hunt to finish before arm-check.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                else:
                    blocked, why_b = st.persisted_boot_blocked()
                    ok_v, why_v = st._check_verify_not_owed()
                    ok_s, why_s = st._check_not_suspect()
                    ok_abp, why_abp = st._check_plan_not_abandoned()
                    ok_pp, why_pp = st._check_partial_pending_not_owed()
                    ok_mf, why_mf = st._check_media_functional_not_owed()
                    if blocked:
                        st.log(why_b)
                    elif not ok_pp:
                        st.log(why_pp)
                    elif st.window_consumed:
                        st.log(st._no_cold_advice("REFUSED: held window was already consumed; cold-cycle (Stage 7 [C]) first."))
                    elif st.require_cold_cycle:
                        st.log(st._no_cold_advice("REFUSED: cold power cycle required (Stage 7 [C]) before arm-check."))
                    elif not ok_v:
                        st.log(why_v)
                    elif not ok_s:
                        st.log(why_s)
                    elif not ok_abp:
                        st.log(why_abp)
                    elif not ok_mf:
                        st.log(why_mf)
                    elif not st._check_plan_lock_current()[0]:
                        st.log(st._check_plan_lock_current()[1] + " before arm-check.")
                    else:
                        ans = _call_prompt(
                            scr,
                            "arm-check USES UP THE HOLD (cold cycle needed after). Type ARM-CHECK",
                            "",
                            title="Non-Destructive Silicon Arm-Check (USES UP HOLD)",
                            explain=[
                                "What this does: arms & senses the fuse controller with PROGRAM/FUSEWDATA blocked.",
                                "Reversible? NO FUSES WRITTEN, BUT CONSUMES THIS HOLD WINDOW.",
                                "After arm-check: Stage 6 stays locked until Stage 7 [C] cold cycle + fresh Stage 4 hunt.",
                                "Cancel: press Esc or empty Enter to keep this hold ready for burning.",
                            ],
                            strip=False,
                        )
                        if ans == "ARM-CHECK":
                            st._disable_live_temp()
                            curses.flushinp()
                            _set_bracketed_paste(False)
                            curses.endwin()
                            try:
                                run_interactive_arm_check_screen(st)
                            finally:
                                curses.flushinp()
                                scr.refresh()
                                _set_bracketed_paste(True)
                        else:
                            st.log("arm-check cancelled; hold unchanged.")
            elif ch in (ord("c"), ord("C")):
                st.confirm_ai_signoff()
            elif ch in (ord("b"), ord("B"), 10, 13, curses.KEY_ENTER):
                ok, why = st.preburn_ready_for_stage6()
                if ok:
                    st.stage = 6
                else:
                    st.log(why)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 4

        elif st.stage == 6:
            if ch in (ord("b"), ord("B"), ord("x"), ord("X")):
                ok, why = st.preburn_ready_for_stage6()
                if not ok:
                    st.log(why)
                else:
                    test_only = ch in (ord("x"), ord("X"))
                    st._disable_live_temp()
                    curses.flushinp()
                    _set_bracketed_paste(False)
                    curses.endwin()
                    try:
                        rc = run_interactive_burn_screen(st, test_row_only=test_only)
                    finally:
                        curses.flushinp()
                        scr.refresh()
                        _set_bracketed_paste(True)
                    if rc == vb.RC_OK and not test_only:
                        st.stage = 7
            elif ch in (ord("a"), ord("A")):
                ok, why = st.preburn_ready_for_stage6()
                if not ok:
                    st.log(why)
                else:
                    ok_ba, why_ba = _stage6_plan_allows_burn_all(st)
                    if not ok_ba:
                        st.log(why_ba)
                    else:
                        brief_src = st.preburn_brief or st.prehunt_brief or {}
                        _recs = brief_src.get("records") or ()
                        _cols = brief_src.get("column_writes") or ()
                        n_ff = len(_recs)
                        n_col = len(_cols)
                        n_total = n_ff + n_col
                        _pgs = list(brief_src.get("groups") or ())
                        _tiers = []
                        if any(g in cp.PROVEN_GROUPS for g in _pgs):
                            _tiers.append("Green")
                        if any(g in cp.EXTENDED_GROUPS for g in _pgs):
                            _tiers.append("Yellow")
                        if any(g in cp.RED_GROUPS for g in _pgs) or n_col:
                            _tiers.append("Red")
                        _tier_lbl = "+".join(_tiers) if _tiers else "Locked"
                        _parts = []
                        if n_col:
                            _parts.append("%d column write(s)" % n_col)
                        if n_ff:
                            _parts.append("%d FF row(s) (%d..%d)" % (n_ff, _recs[0]["row"], _recs[-1]["row"]))
                        _detail = " + ".join(_parts) if _parts else "locked rows"
                        ans = _call_prompt(
                            scr,
                            "Type BURN ALL to confirm",
                            "",
                            title="CONFIRM BURN ALL (%d %s write(s))" % (n_total, _tier_lbl),
                            explain=[
                                "Burn all %d locked write(s) (%s) continuously without per-row GO <row> prompts." % (n_total, _detail),
                                "Groups: %s." % (", ".join(_pgs) if _pgs else "-"),
                                "vfi_burn still requires typing BURN %d once on the live TTY (never --yes), then programs in order." % n_total,
                                "After EVERY write, vfi_burn verifies OTP read-back + controller health (DSOV=0, CRC=0x55, EFP=1) and aborts on any anomaly.",
                                "Type BURN ALL below to proceed, or press Esc / empty Enter to cancel (hold remains untouched).",
                            ],
                        )
                        if ans is None or ans.strip() != "BURN ALL":
                            st.log("BurnAll cancelled (exact 'BURN ALL' not entered); hold unchanged.")
                        else:
                            st._disable_live_temp()
                            curses.flushinp()
                            _set_bracketed_paste(False)
                            curses.endwin()
                            try:
                                rc = run_interactive_burn_screen(
                                    st, test_row_only=False, burn_all=True, burn_all_confirmed=True,
                                )
                            finally:
                                curses.flushinp()
                                scr.refresh()
                                _set_bracketed_paste(True)
                            if rc == vb.RC_OK:
                                st.stage = 7
            elif ch in (10, 13, curses.KEY_ENTER):
                st.stage = 7
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 5

        elif st.stage == 7:
            if ch in (ord("c"), ord("C")):
                ok_pf_c, why_pf_c = st._check_local_bench_preflight(check_extended=True, for_cycle=True)
                if not ok_pf_c:
                    st.log(why_pf_c)
                elif st.hunt_alive():
                    st.log("REFUSED: hunt is running; stop hunt before cold power cycle.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                else:
                    curses.flushinp()
                    _set_bracketed_paste(False)
                    curses.endwin()
                    try:
                        run_cold_ipmi_cycle_screen(st)
                    finally:
                        curses.flushinp()
                        scr.refresh()
                        _set_bracketed_paste(True)
            elif ch in (ord("f"), ord("F")):
                if st.hunt_alive():
                    st.log("REFUSED: hunt is running; stop hunt before flashing VBIOS.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy.")
                else:
                    paths = ca.resolve_a100_paths(st.profile, st.card_label, card_cfg=st.card_cfg, eff=st.eff)
                    if not (paths["flasher"] and paths["rom"] and paths["backup_dir"]):
                        st.log("A100 kit or backup missing (flasher=%s rom=%s backup=%s); use Stage 2 [D] Kit and [K] Backup (or `cimp a100 fetch-kit` / `remote-backup`)."
                               % (bool(paths["flasher"]), bool(paths["rom"]), bool(paths["backup_dir"])))
                    else:
                        curses.flushinp()
                        _set_bracketed_paste(False)
                        curses.endwin()
                        try:
                            rc_f = ca.run_remote_a100_flash(
                                st.cimp, st.profile, st.eff, st.cards,
                                card_label=st.card_label,
                                snap_path=st.snap_path,
                                flasher_path=paths["flasher"],
                                rom_path=paths["rom"],
                                backup_dir=paths["backup_dir"],
                                nvflash_path=paths["nvflash"],
                                enable_ecc=None,
                            )
                            if rc_f == 0:
                                st.a100_recovery_state = None
                                st.log("A100 VBIOS + InfoROM flash complete! Next: press [C] Cold Cycle (45s), then [V] Cold Verify.")
                            else:
                                st.log("A100 flash exited rc=%d; inspect output before proceeding." % rc_f)
                            if sys.stdin.isatty():
                                try:
                                    input("\nPress Enter to return to CiMP Stage 7...")
                                except (EOFError, KeyboardInterrupt, OSError):
                                    pass
                        except (Exception, SystemExit) as e:
                            st.log("A100 VBIOS flash error: %s" % e)
                        finally:
                            curses.flushinp()
                            scr.refresh()
                            _set_bracketed_paste(True)
            elif ch in (ord("v"), ord("V")):
                st._disable_live_temp()
                st.reload_cold_cycle_from_burnstate()
                ver_ms_path = ""
                vr_v = st._get_verify_required()
                v_plan_path = st.plan_path
                if isinstance(vr_v, dict) and not _is_raw_corrupt_vr(vr_v) and str(vr_v.get("plan_path") or "").strip():
                    v_plan_path = str(vr_v.get("plan_path") or "").strip()
                plan_media = [g for g in cp.MEDIA_GROUPS if g in st._plan_file_groups(plan_path=v_plan_path)]
                if (
                    plan_media
                    and not (st.hunt_alive() or st._controller_lock_busy()
                             or st.has_active_hold() or not st.cold_cycled or not st.cycle_boot_id)
                ):
                    resolved_ms = st._resolve_verify_media_sweep(plan_path=v_plan_path)
                    if not resolved_ms:
                        ans_ms = _call_prompt(
                            scr,
                            "Path to ga100-media-sweep-v1 JSON for verify",
                            st.media_sweep_path or st.card_cfg.get("media_sweep") or "",
                            title="Media Sweep Artifact Required for Stage 7 Verify",
                            explain=[
                                "This locked plan includes media group(s): %s." % ", ".join(plan_media),
                                "Enter the path to the ga100-media-sweep-v1 JSON file matching plan.media_sweep.",
                                "Cancel: press Esc or empty Enter to stay on Stage 7.",
                            ],
                        )
                        if not ans_ms:
                            st.log("Cold verify cancelled (media sweep JSON path not provided).")
                            continue
                        ver_ms_path = ans_ms
                    else:
                        ver_ms_path = resolved_ms
                if not (st.hunt_alive() or st._controller_lock_busy()
                        or st.has_active_hold() or not st.cold_cycled or not st.cycle_boot_id):
                    _paint_busy_status(scr, st, col, "Capturing 512-row post-burn cold snapshot & verifying (~15s)...")
                try:
                    st.run_cold_verify_capture(media_sweep_path=ver_ms_path)
                except Exception as _v_exc:
                    import traceback as _tb
                    st.verify_rc = vb.RC_FAULT
                    st.last_verify_rc = vb.RC_FAULT
                    try:
                        _invalidate_verified_post_burn_snapshot(st, reason="verify_unexpected_exception")
                    except Exception:
                        pass
                    _tb_lines = [ln.strip() for ln in _tb.format_exc().strip().splitlines() if ln.strip()]
                    _tb_tail = " | ".join(_tb_lines[-3:]) if _tb_lines else (str(_v_exc) or type(_v_exc).__name__)
                    st.log("Cold verify failed unexpectedly: %s (%s)" % (str(_v_exc) or type(_v_exc).__name__, _tb_tail))
            elif ch in (ord("a"), ord("A")):
                _flush_modal_input()
                ok_can, why_can = st.can_abandon_verify_required()
                if not ok_can:
                    _call_prompt(
                        scr,
                        "Abandon verify REFUSED (press Esc or Enter to dismiss)",
                        "",
                        title="Abandon Owed Cold Verify: REFUSED",
                        explain=[
                            why_can,
                            "No changes were made to burnstate.",
                            "Press Esc or Enter to return to Stage 7 (any typed text is ignored safely).",
                        ],
                        strip=False,
                    )
                    _flush_modal_input()
                    st.log(why_can)
                else:
                    vr = st._get_verify_required() or {}
                    vr_card = str(vr.get("card") or "").strip()
                    tok_card = vr_card or (st.card_label or "").strip() or "default"
                    vr_rc = vr.get("rc")
                    vr_rc_s = str(vr_rc) if vr_rc is not None else "unknown"
                    vr_bid = str(vr.get("burn_boot_id") or st.burn_boot_id or "unknown")[:16]
                    eff_lvr = st._effective_last_verify_rc()
                    last_vrc_s = str(eff_lvr) if eff_lvr is not None else "none"
                    want_tok = "ABANDON %s" % tok_card
                    ans = _call_prompt(
                        scr,
                        "Owner-only escape: type %s to abandon verify_required" % want_tok,
                        "",
                        title="WARNING: Abandon Owed Cold Verify (Owner-Only)",
                        explain=[
                            "Stored verify_required: card=%s  burn_rc=%s  burn_boot_id=%s  last_verify_rc=%s"
                            % (tok_card, vr_rc_s, vr_bid, last_vrc_s),
                            "What this does: replaces verify_required with a persisted SUSPECT record and appends a 0600 journal entry.",
                            "Card stays blocked on Stages 4-6 until owner review + Stage 7 [S] AckSuspect (or [U] after verified PARTIAL).",
                            "Also retires this plan and snapshot permanently; after SUSPECT you must cold cycle (Stage 7 [C]) and "
                            "take a fresh Stage 1 [R] read on the new boot to make a new plan.",
                            "Use ONLY if cold verify cannot complete (e.g. card unresponsive or plan/snapshot SHA mismatch).",
                            "Type exact '%s' to proceed (Esc or empty Enter cancels safely)." % want_tok,
                        ],
                        strip=False,
                    )
                    _flush_modal_input()
                    if not ans:
                        st.log("Abandon verify cancelled; verify_required still active.")
                    else:
                        st.abandon_verify_required(ans)
            elif ch in (ord("s"), ord("S")):
                if st._refresh_bench_conflict():
                    st.log(st._bench_conflict_refusal())
                    continue
                sp = st._get_suspect()
                if sp is None:
                    st.log("No persisted SUSPECT marker is active.")
                elif isinstance(sp, dict) and _is_conflict_sentinel(sp):
                    st.log("REFUSED: bench identity conflict: %s" % sp.get("conflict"))
                elif isinstance(sp, dict) and sp.get("corrupt"):
                    st.log(_CORRUPT_BURNSTATE_MSG)
                elif st.hunt_alive():
                    st.log("REFUSED: hunt is running; cannot acknowledge suspect.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                else:
                    sp_card = str(sp.get("card") or st.card_label or "default").strip()
                    sp_rc = sp.get("burn_rc") if sp.get("burn_rc") is not None else sp.get("rc")
                    sp_rc_s = str(sp_rc) if sp_rc is not None else "unknown"
                    sp_reason = str(sp.get("reason") or "post_fault_verify").strip()
                    sp_bid = str(sp.get("burn_boot_id") or "")[:16]
                    _flush_modal_input()
                    ans = _call_prompt(
                        scr,
                        "Card %s marked SUSPECT (%s, rc=%s). Type SUSPECT to acknowledge & clear"
                        % (sp_card, sp_reason, sp_rc_s),
                        "",
                        title="WARNING: Acknowledge Persisted SUSPECT Marker",
                        explain=[
                            "Persisted suspect: card=%s  reason=%s  burn_rc=%s%s"
                            % (sp_card, sp_reason, sp_rc_s, ("  burn_boot_id=%s" % sp_bid) if sp_bid else ""),
                            "What this does: appends a 0600 journal entry and clears the persisted SUSPECT block on Stages 4-6.",
                            "Review the burn journal and cold verify output with the owner BEFORE clearing SUSPECT.",
                            "Type exact 'SUSPECT' to acknowledge and clear (Esc or empty Enter cancels safely).",
                        ],
                        strip=False,
                    )
                    if not ans:
                        st.log("Ack suspect cancelled; card remains SUSPECT.")
                    else:
                        st.ack_suspect(ans)
            elif ch in (ord("t"), ord("T")):
                _run_stage7_media_test_flow(from_verify_prompt=False)
            elif ch in (ord("y"), ord("Y")) and st.media_test_offer_pending:
                _run_stage7_media_test_flow(from_verify_prompt=False)
            elif ch in (ord("n"), ord("N")) and st.media_test_offer_pending:
                st.media_test_offer_pending = False
                st.log("Decode/Image/ECC test deferred; press Stage 7 [T] TestMedia anytime.")
            elif ch in (ord("k"), ord("K")):
                if st._refresh_bench_conflict():
                    st.log(st._bench_conflict_refusal())
                    continue
                mf = st._get_media_functional_owed()
                if mf is None:
                    st.log("No persisted media_functional_owed marker is active.")
                elif isinstance(mf, dict) and _is_conflict_sentinel(mf):
                    st.log("REFUSED: bench identity conflict: %s" % mf.get("conflict"))
                elif isinstance(mf, dict) and mf.get("corrupt"):
                    st.log(_CORRUPT_BURNSTATE_MSG)
                elif st.hunt_alive():
                    st.log("REFUSED: hunt is running; cannot acknowledge media verification.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy (another cimp hunt or burn is active).")
                else:
                    mf_card = str(mf.get("card") or st.card_label or "default").strip()
                    mf_vrc = mf.get("verify_rc", 7)
                    mf_bid = str(mf.get("after_boot_id") or "")[:16]
                    want_tok = "MEDIA OK %s" % mf_card
                    _flush_modal_input()
                    ans = _call_prompt(
                        scr,
                        "Card %s has unverified media engines (rc=%s). Type %s to acknowledge & clear"
                        % (mf_card, mf_vrc, want_tok),
                        "",
                        title="Acknowledge Functional Media Verification (Owner-Only)",
                        explain=[
                            "Stored media_functional_owed: card=%s  verify_rc=%s%s"
                            % (mf_card, mf_vrc, ("  after_boot_id=%s" % mf_bid) if mf_bid else ""),
                            "What this does: appends a 0600 journal entry and clears the media_functional_owed block.",
                            "Confirm that functional NVDEC / NVJPG / OFA decode tests passed on the bench BEFORE clearing.",
                            "Type exact '%s' to acknowledge and clear (Esc or empty Enter cancels safely)." % want_tok,
                        ],
                        strip=False,
                    )
                    _flush_modal_input()
                    if not ans:
                        st.log("Ack media cancelled; media_functional_owed remains active.")
                    else:
                        st.ack_media_functional(ans)
            elif ch in (ord("u"), ord("U")):
                if st._verify_owed() or st.verify_rc != vb.RC_PARTIAL or not st.after_snap_path or not st.after_info:
                    st.use_verified_postburn_snapshot()
                elif st.partial_requires_suspect_confirm() or st._is_suspect():
                    eff_rc = st._effective_last_burn_rc()
                    rc_lbl = str(eff_rc) if eff_rc is not None else "unknown"
                    _flush_modal_input()
                    ans = _call_prompt(
                        scr,
                        "Prior burn fault (rc=%s). Type SUSPECT to acknowledge & reload" % rc_lbl,
                        "",
                        title="WARNING: Partial After Fault - Card Suspect",
                        explain=[
                            "WARNING: the burn that led to this PARTIAL exited with fault/unknown rc=%s." % rc_lbl,
                            "Do NOT retry burning remaining rows without reviewing the burn journal with the owner.",
                            "What this does: acknowledges & journals persisted SUSPECT and reloads the verified cold post-burn snapshot into Stage 2.",
                            "Type exact SUSPECT to acknowledge the card fault (Esc or empty cancels safely).",
                        ],
                        strip=False,
                    )
                    if ans == "SUSPECT":
                        st.use_verified_postburn_snapshot(confirm_suspect=True)
                    else:
                        st.log("Post-fault reload cancelled; card snapshot unchanged.")
                else:
                    st.use_verified_postburn_snapshot()
            elif ch in (ord("m"), ord("M")):
                _run_hbm_overlay(scr, st, col)
            elif ch in (ord("d"), ord("D")):
                if st.hunt_alive():
                    st.log("REFUSED: hunt is running; stop hunt before running GPU diagnostics.")
                elif st._controller_lock_busy():
                    st.log("REFUSED: controller bench lock busy.")
                else:
                    bhost_d = str((st.eff or {}).get("bench_host") or "").strip()
                    def_diag_tgt = "bench" if (bhost_d and bhost_d not in ("127.0.0.1", "localhost", "::1")) else "local"
                    _flush_modal_input()
                    tgt_d = _call_prompt(
                        scr,
                        "Diag target (bench / local)",
                        def_diag_tgt,
                        title="Stage 7 [D] GPU Diagnostics (SM/BF16, Leakage, AER, ECC/Xid)",
                        explain=[
                            "What this does: runs `cimp diag qualify --skip-vram` and saves a private 0600 receipt.",
                            "  bench = run over SSH on configured bench host (%s)" % (bhost_d or "unset"),
                            "  local = run on this local controller host",
                            "Press Enter for [%s] or Esc to cancel safely." % def_diag_tgt,
                        ],
                    )
                    if tgt_d:
                        curses.flushinp()
                        _set_bracketed_paste(False)
                        curses.endwin()
                        try:
                            _rc_d, _msg_d = run_stage7_diag(st, target_mode=tgt_d.strip().lower())
                            st.log(_msg_d)
                            if sys.stdin.isatty():
                                try:
                                    input("\nPress Enter to return to CiMP Stage 7...")
                                except (EOFError, KeyboardInterrupt, OSError):
                                    pass
                        except (Exception, SystemExit) as e:
                            st.log("Stage 7 Diag error: %s" % e)
                        finally:
                            curses.flushinp()
                            scr.refresh()
                            _set_bracketed_paste(True)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.stage = 6
    return 0


def _diag_config_root() -> str:
    import cimp as _cimp_cfg
    return _cimp_cfg._config_root()


def _diag_verified_snap_meta_path(profile: str, card_label: str) -> str:
    cfg_root = _diag_config_root()
    safe_prof = re.sub(r"[^A-Za-z0-9._-]+", "_", str(profile or "default")).strip("_") or "default"
    safe_card = re.sub(r"[^A-Za-z0-9._-]+", "_", str(card_label or "")).strip("_")
    if not safe_card:
        return ""
    return os.path.join(cfg_root, "profiles", safe_prof, "verified_postburn_%s.json" % safe_card)


def _invalidate_verified_post_burn_snapshot(st: UIState, *, rejected_path: str = "", reason: str = "invalidated", raise_on_error: bool = False) -> None:
    card_lbl = str(getattr(st, "card_label", "") or "").strip()
    if not card_lbl:
        return
    meta_p = _diag_verified_snap_meta_path(getattr(st, "profile", "default"), card_lbl)
    if not meta_p:
        return
    rejected_paths: list[str] = []
    if os.path.isfile(meta_p) and not os.path.islink(meta_p):
        try:
            prev = json.loads(open(meta_p, encoding="utf-8").read())
            if isinstance(prev, dict):
                for rp in prev.get("rejected_paths") or []:
                    if isinstance(rp, str) and rp and rp not in rejected_paths:
                        rejected_paths.append(rp)
        except Exception:
            pass
    if rejected_path:
        ap = os.path.abspath(rejected_path)
        if ap not in rejected_paths:
            rejected_paths.append(ap)
    meta_dir = os.path.dirname(meta_p)
    tmp_p = ""
    try:
        os.makedirs(meta_dir, mode=0o700, exist_ok=True)
        payload = {
            "status": "invalidated",
            "card_label": card_lbl,
            "reason": str(reason or "invalidated"),
            "rejected_paths": rejected_paths[-32:],
        }
        fd, tmp_p = tempfile.mkstemp(prefix=".verified_postburn_", suffix=".tmp", dir=meta_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_p, meta_p)
    except OSError as exc:
        if tmp_p:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
        _warn_msg = "WARNING: failed to write invalidated diagnostic record %s: %s" % (meta_p, exc)
        _log_fn = getattr(st, "log", None)
        if callable(_log_fn):
            _log_fn(_warn_msg)
        else:
            print(_warn_msg, file=sys.stderr)
        if raise_on_error:
            raise


def _persist_verified_post_burn_snapshot(st: UIState, after_path: str) -> None:
    card_lbl = str(getattr(st, "card_label", "") or "").strip()
    if not card_lbl or not after_path or os.path.islink(after_path) or not os.path.isfile(after_path):
        return
    import hashlib
    raw = open(after_path, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    die_sha = ""
    try:
        die_sha = cp.snapshot_die_id_sha256(after_path) or ""
    except Exception:
        die_sha = ""
    meta_p = _diag_verified_snap_meta_path(getattr(st, "profile", "default"), card_lbl)
    if not meta_p:
        return
    os.makedirs(os.path.dirname(meta_p), mode=0o700, exist_ok=True)
    bs_hint = {}
    if getattr(st, "cimp", None) is not None:
        try:
            _bs_p = _load_burnstate_safe(
                st.cimp, getattr(st, "profile", "default"), card_lbl, cfg=getattr(st, "eff", None)
            )
            if isinstance(_bs_p, dict):
                bs_hint = _bs_p
        except Exception:
            bs_hint = {}
    _lv_map_p = bs_hint.get("last_verified_by_card") if isinstance(bs_hint.get("last_verified_by_card"), dict) else {}
    _lb_map_p = bs_hint.get("last_burn_by_card") if isinstance(bs_hint.get("last_burn_by_card"), dict) else {}
    _lv_ent_p = _lv_map_p.get(card_lbl) if (card_lbl and isinstance(_lv_map_p.get(card_lbl), dict)) else {}
    _lb_ent_p = _lb_map_p.get(card_lbl) if (card_lbl and isinstance(_lb_map_p.get(card_lbl), dict)) else {}
    _top_lv_c = str(bs_hint.get("last_verified_card") or bs_hint.get("card") or "").strip()
    _top_lv_ok = (not _top_lv_c) or (not card_lbl) or (_top_lv_c == card_lbl)
    _top_arm_c = str(bs_hint.get("card") or "").strip()
    _top_arm_ok = (not _top_arm_c) or (not card_lbl) or (_top_arm_c == card_lbl)
    payload = {
        "status": "verified",
        "card_label": card_lbl,
        "path": os.path.abspath(after_path),
        "sha256": sha,
        "die_id_sha256": die_sha,
        "burn_boot_id": str(
            _lv_ent_p.get("burn_boot_id")
            or (_top_lv_ok and bs_hint.get("last_verified_burn_boot_id") or "")
            or getattr(st, "burn_boot_id", "")
            or _lb_ent_p.get("boot_id")
            or (_top_arm_ok and bs_hint.get("armed_boot_id") or "")
            or ""
        ).strip(),
        "burn_plan_sha256": str(
            _lv_ent_p.get("plan_sha256")
            or (_top_lv_ok and bs_hint.get("last_verified_plan_sha256") or "")
            or getattr(st, "plan_sha", "")
            or _lb_ent_p.get("plan_sha256")
            or (_top_arm_ok and bs_hint.get("plan_sha256") or "")
            or ""
        ).strip().lower(),
        "after_boot_id": str(
            _lv_ent_p.get("after_boot_id")
            or (_top_lv_ok and bs_hint.get("last_verified_after_boot_id") or "")
            or getattr(st, "after_boot_id", "")
            or (_top_arm_ok and bs_hint.get("cycled_boot_id") or "")
            or ""
        ).strip(),
        "last_verified_at": str(
            _lv_ent_p.get("at")
            or (_top_lv_ok and bs_hint.get("last_verified_at") or "")
            or ""
        ).strip(),
    }
    meta_dir = os.path.dirname(meta_p)
    fd, tmp_p = tempfile.mkstemp(prefix=".verified_postburn_", suffix=".tmp", dir=meta_dir)
    try:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_p, meta_p)
    except Exception:
        try:
            os.unlink(tmp_p)
        except OSError:
            pass
        raise


def _is_valid_post_burn_snapshot_file(path: str, pre_sp: str, expected_die_sha: str = "") -> bool:
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        if os.lstat(path).st_nlink > 1:
            return False
    except OSError:
        return False
    if pre_sp and os.path.abspath(path) == os.path.abspath(pre_sp):
        return False
    base = os.path.basename(path).lower()
    if (
        base.endswith("-refused.json")
        or ".refused." in base
        or "-fault" in base
        or "_fault" in base
        or ".fault." in base
    ):
        return False
    try:
        data = json.loads(open(path, encoding="utf-8").read())
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    # MUST explicitly carry DSOV == 1 (never accept missing DSOV or DSOV=0 glitch-window captures!)
    regs = data.get("regs") if isinstance(data.get("regs"), dict) else data
    dsov_raw = regs.get("DSOV", data.get("dsov"))
    if dsov_raw is None:
        return False
    try:
        dsov_v = int(dsov_raw, 0) if isinstance(dsov_raw, str) else int(dsov_raw)
    except (TypeError, ValueError):
        return False
    if dsov_v != 1:
        return False
    try:
        from ten_gb.qualify import extract_expected_sm_count_from_snapshot, is_preburn_stock_snapshot
        if is_preburn_stock_snapshot(data):
            return False
        if extract_expected_sm_count_from_snapshot(data) is None:
            return False
    except Exception:
        pass
    if expected_die_sha:
        try:
            cand_die = cp.snapshot_die_id_sha256(path) or ""
        except Exception:
            cand_die = ""
        # Fail closed when expected_die_sha is known: candidate MUST carry a matching die ID!
        if not cand_die or cand_die != expected_die_sha:
            return False
    return True


def _snapshot_filename_sort_key(fp: str) -> tuple[int, float, float]:
    """Sort post-burn captures by unambiguous JSON UTC timestamp first, then embedded filename timestamp, then mtime.

    Real vfi_snap captures embed an ISO-8601 UTC `"utc"` field, avoiding bench-vs-controller timezone and DST skew.
    """
    from datetime import datetime, timezone
    mtime = 0.0
    try:
        mtime = os.path.getmtime(fp)
    except OSError:
        mtime = 0.0
    now_cap_utc = time.time() + 14400.0
    now_cap = time.time() + 3600.0
    try:
        if os.path.isfile(fp) and not os.path.islink(fp):
            data = json.loads(open(fp, encoding="utf-8").read())
            if isinstance(data, dict):
                raw_utc = str(data.get("utc") or "").strip()
                if raw_utc:
                    dt_u = datetime.fromisoformat(raw_utc.replace("Z", "+00:00"))
                    if dt_u.tzinfo is not None:
                        ts_u = dt_u.timestamp()
                        if ts_u <= now_cap_utc:
                            return (1, ts_u, mtime)
    except Exception:
        pass
    base = os.path.basename(fp)
    m = re.search(r"(\d{8}T\d{6})(Z?)", base)
    if m:
        ts_str, z_suf = m.group(1), m.group(2)
        try:
            dt_obj = datetime.strptime(ts_str, "%Y%m%dT%H%M%S")
            if z_suf == "Z":
                dt_ts = dt_obj.replace(tzinfo=timezone.utc).timestamp()
            else:
                dt_ts = dt_obj.astimezone().timestamp()
            if dt_ts <= now_cap:
                return (1, dt_ts, mtime)
        except Exception:
            pass
    return (0, 0.0, mtime)


def _select_post_burn_diag_snapshot(st: UIState) -> str:
    """Return a verified post-burn cold snapshot (DSOV=1, die-matched) for Stage 7 [D], NEVER pre-burn snap_path.

    Checks (1) in-memory st.after_snap_path (refusing failed/partial verify_rc), (2) persisted
    verified_postburn_<card>.json record (64-hex SHA + card_label + die-ID verified; stops closed if
    invalidated by a failed/partial verify or new burn), and (3) fallback scan ONLY when no failed
    verify or invalidation record exists for this card.
    """
    pre_sp = str(getattr(st, "snap_path", "") or "").strip()
    expected_die_sha = ""
    try:
        expected_die_sha = _snapshot_die_id_sha256(pre_sp, getattr(st, "info", None)) or ""
    except Exception:
        expected_die_sha = ""

    vrc = getattr(st, "verify_rc", None)
    # Fail closed immediately when the current session's verify did not fully pass (rc 1, 3, 6, 8, etc.)!
    if vrc is not None and vrc not in (0, 7):
        return ""

    card_lbl = str(getattr(st, "card_label", "") or "").strip()
    prof = str(getattr(st, "profile", "default") or "default").strip()

    # Fail closed whenever cold verification is owed (including after CLI `./cimp burn run`) or burnstate is corrupt!
    if getattr(st, "verify_persist_failed", False):
        return ""
    bs_cur: dict | None = None
    _vo_fn = getattr(st, "_verify_owed", None)
    if callable(_vo_fn):
        try:
            if _vo_fn():
                return ""
        except Exception:
            return ""
    _cimp_obj = getattr(st, "cimp", None)
    _has_real_cimp = False
    if _cimp_obj is not None and callable(getattr(_cimp_obj, "profile_dir", None)):
        try:
            _pd_chk = _cimp_obj.profile_dir(prof)
            _has_real_cimp = isinstance(_pd_chk, (str, os.PathLike))
        except Exception:
            _has_real_cimp = False
    if _has_real_cimp:
        try:
            vr_disk = cp.get_verify_required(_cimp_obj, prof, card_lbl, cfg=getattr(st, "eff", None))
            if vr_disk is not None:
                return ""
            if cp.get_suspect(_cimp_obj, prof, card_lbl, cfg=getattr(st, "eff", None)):
                return ""
            if cp.get_replan_required(_cimp_obj, prof, card_lbl, cfg=getattr(st, "eff", None)):
                return ""
        except Exception:
            return ""
        try:
            bs_loaded = _load_burnstate_safe(_cimp_obj, prof, card_lbl, cfg=getattr(st, "eff", None))
            if isinstance(bs_loaded, dict):
                bs_cur = bs_loaded
                armed_cur = str(bs_cur.get("armed_boot_id") or "").strip()
                if _is_bad_sentinel_bid(armed_cur):
                    return ""
                if (
                    armed_cur
                    and str(bs_cur.get("reason") or "").strip() == "burn"
                    and not str(bs_cur.get("cycled_boot_id") or "").strip()
                ):
                    return ""
        except Exception:
            return ""
    meta_exists = False
    meta_invalidated = False
    meta_data: dict | None = None
    if card_lbl:
        meta_p = _diag_verified_snap_meta_path(prof, card_lbl)
        if meta_p and (os.path.isfile(meta_p) or os.path.islink(meta_p)):
            meta_exists = True
            if os.path.islink(meta_p):
                return ""
            try:
                loaded = json.loads(open(meta_p, encoding="utf-8").read())
                if isinstance(loaded, dict):
                    meta_data = loaded
                    if str(loaded.get("status") or "").lower() == "invalidated":
                        meta_invalidated = True
                else:
                    return ""
            except Exception:
                return ""

    def _card_journal_supersedes(rec_bbid: str, rec_psha: str, rec_lva: str) -> bool:
        """Fail closed if burnstate-journal.jsonl records a newer abandon/ack/replan event for this card."""
        if not card_lbl:
            return False
        try:
            jpath = cp.burnstate_journal_path(_cimp_obj, prof) if (_has_real_cimp and hasattr(cp, "burnstate_journal_path")) else ""
            if not jpath:
                return False
            if os.path.lexists(jpath) and (os.path.islink(jpath) or not os.path.isfile(jpath)):
                _jlog = getattr(st, "log", None)
                if callable(_jlog):
                    _jlog("WARNING: non-regular burnstate journal %s; refusing stale diagnostic capture" % jpath)
                return True
            if not os.path.isfile(jpath):
                return False
            with open(jpath, encoding="utf-8") as jfh:
                for raw_ln in jfh:
                    raw_ln = raw_ln.strip()
                    if not raw_ln:
                        continue
                    try:
                        ev = json.loads(raw_ln)
                    except ValueError:
                        _jlog = getattr(st, "log", None)
                        if callable(_jlog):
                            _jlog("WARNING: corrupt burnstate journal line in %s; refusing stale diagnostic capture" % jpath)
                        return True
                    if not isinstance(ev, dict):
                        _jlog = getattr(st, "log", None)
                        if callable(_jlog):
                            _jlog("WARNING: non-object burnstate journal line in %s; refusing stale diagnostic capture" % jpath)
                        return True
                    ev_kind = str(ev.get("event") or "").strip()
                    if ev_kind not in ("abandon_verify", "ack_suspect", "replan_cleared"):
                        continue
                    ev_card = str(ev.get("card") or "").strip()
                    if ev_card and ev_card != card_lbl:
                        continue
                    ev_ts = str(ev.get("ts") or "").strip()
                    ev_vr = ev.get("verify_required") if isinstance(ev.get("verify_required"), dict) else {}
                    ev_susp = ev.get("suspect") if isinstance(ev.get("suspect"), dict) else {}
                    ev_bbid = str(ev_vr.get("burn_boot_id") or ev_susp.get("burn_boot_id") or "").strip()
                    ev_psha = str(ev_vr.get("plan_sha256") or ev.get("new_plan_sha256") or "").strip().lower()
                    if rec_lva and ev_ts and ev_ts > rec_lva:
                        return True
                    if not rec_lva:
                        if ev_bbid and (not rec_bbid or ev_bbid != rec_bbid):
                            return True
                        if ev_psha and (not rec_psha or ev_psha != rec_psha):
                            return True
        except Exception as _jexc:
            _jlog = getattr(st, "log", None)
            if callable(_jlog):
                _jlog("WARNING: unreadable burnstate journal (%s); refusing stale diagnostic capture" % _jexc)
            return True
        return False

    def _card_bs_binding() -> tuple[dict | None, dict | None, bool]:
        """Return (lb_entry, lv_entry, has_per_card_maps) for card_lbl from bs_cur."""
        if not isinstance(bs_cur, dict):
            return None, None, False
        lb_map = bs_cur.get("last_burn_by_card") if isinstance(bs_cur.get("last_burn_by_card"), dict) else None
        lv_map = bs_cur.get("last_verified_by_card") if isinstance(bs_cur.get("last_verified_by_card"), dict) else None
        has_maps = bool(lb_map or lv_map)
        lb_ent = lb_map.get(card_lbl) if (card_lbl and isinstance(lb_map, dict) and isinstance(lb_map.get(card_lbl), dict)) else None
        lv_ent = lv_map.get(card_lbl) if (card_lbl and isinstance(lv_map, dict) and isinstance(lv_map.get(card_lbl), dict)) else None
        return lb_ent, lv_ent, has_maps

    def _record_matches_burnstate(
        rec_psha: str, rec_bbid: str, rec_abid: str, rec_lva: str, *, require_bound: bool = True
    ) -> bool:
        if not isinstance(bs_cur, dict):
            return True
        lb_ent, lv_ent, has_maps = _card_bs_binding()

        # Check legacy unscoped / foreign-writer watermark: card must have been verified strictly AFTER _uvat
        _uvat = str(bs_cur.get("legacy_unscoped_verified_at") or "").strip()
        if _uvat:
            _own_vat = str((lv_ent or {}).get("at") or "").strip()
            if (not rec_lva) or (not cp._ts_after(rec_lva, _uvat)) or (not _own_vat) or (not cp._ts_after(_own_vat, _uvat)):
                _wlog = getattr(st, "log", None)
                if callable(_wlog):
                    _wlog(
                        "Diagnostics: refused prior capture for %s (burnstate written by another or older build; "
                        "run Stage 7 [V] or `./cimp burn verify --capture` to re-verify)" % (card_lbl or "card")
                    )
                return False

        # Check mixed-version abandon/retired history (older-build abandon+ack+replan without updating last_burn)
        if card_lbl or expected_die_sha:
            for _re_ent in (cp._extract_retired_entries(bs_cur) if hasattr(cp, "_extract_retired_entries") else ()):
                _rc = str(_re_ent.get("card") or "").strip()
                _rd = str(_re_ent.get("die_id_sha256") or "").strip().lower()
                _match_c = (bool(card_lbl) and _rc == card_lbl) or (bool(expected_die_sha) and _rd and _rd == expected_die_sha.lower()) or (not _rc and not _rd)
                if not _match_c:
                    continue
                _r_ts = str(_re_ent.get("ts") or _re_ent.get("abandoned_at") or "").strip()
                _r_psha = str(_re_ent.get("abandoned_plan_sha256") or "").strip().lower()
                _r_bbid = str(_re_ent.get("burn_boot_id") or _re_ent.get("abandoned_burn_boot_id") or "").strip()
                if rec_lva and _r_ts and _r_ts > rec_lva:
                    return False
                if _r_bbid and (not rec_bbid or _r_bbid != rec_bbid):
                    if not (rec_lva and _r_ts and rec_lva > _r_ts):
                        return False
                if _r_psha and (not rec_psha or _r_psha != rec_psha):
                    if not (rec_lva and _r_ts and rec_lva > _r_ts):
                        return False
            if _card_journal_supersedes(rec_bbid, rec_psha, rec_lva):
                return False

        # Per-card binding authoritative when present
        if has_maps and card_lbl:
            if lb_ent is not None:
                _c_lbb = str(lb_ent.get("boot_id") or "").strip()
                if _c_lbb and (not rec_bbid or rec_bbid != _c_lbb):
                    return False
            if lv_ent is not None:
                _c_psha = str(lv_ent.get("plan_sha256") or "").strip().lower()
                _c_bbid = str(lv_ent.get("burn_boot_id") or "").strip()
                _c_abid = str(lv_ent.get("after_boot_id") or "").strip()
                _c_at = str(lv_ent.get("at") or "").strip()
                if _c_psha or _c_bbid or _c_abid or _c_at:
                    if require_bound and not (rec_psha or rec_bbid or rec_abid or rec_lva):
                        return False
                    if _c_psha and (not rec_psha or rec_psha != _c_psha):
                        return False
                    if _c_bbid and (not rec_bbid or rec_bbid != _c_bbid):
                        return False
                    if _c_abid and rec_abid and rec_abid != _c_abid:
                        return False
                    if _c_at and (not rec_lva or rec_lva != _c_at):
                        return False
            else:
                # Per-card maps exist on this profile, but card_lbl has no verified entry (e.g. unverified burn,
                # or older build wiped per-card maps during this card's Pass 2 before another card recreated them).
                return False

        _bs_card = str(bs_cur.get("card") or "").strip()
        _bs_same_card = (not _bs_card) or (not card_lbl) or (_bs_card == card_lbl)
        _bs_reason = str(bs_cur.get("reason") or "").strip()
        _bs_psha = str(bs_cur.get("plan_sha256") or "").strip().lower()
        if _bs_same_card and _bs_psha and _bs_reason != "burn-refused":
            if not rec_psha or rec_psha != _bs_psha:
                return False
        _lb_card = str(bs_cur.get("last_burn_card") or _bs_card or "").strip()
        _lb_same_card = (not _lb_card) or (not card_lbl) or (_lb_card == card_lbl)
        _bs_last_burn_bid = str(bs_cur.get("last_burn_boot_id") or "").strip()
        if _lb_same_card and _bs_last_burn_bid:
            if not rec_bbid or rec_bbid != _bs_last_burn_bid:
                return False
        _lv_card_raw = str(bs_cur.get("last_verified_card") or "").strip()
        _lv_card = _lv_card_raw if has_maps else (_lv_card_raw or _bs_card)
        _lv_same_card = (
            (bool(_lv_card_raw) and _lv_card_raw == card_lbl)
            if (has_maps and card_lbl)
            else ((not _lv_card) or (not card_lbl) or (_lv_card == card_lbl))
        )
        if _lv_same_card:
            _lv_psha = str(bs_cur.get("last_verified_plan_sha256") or "").strip().lower()
            _lv_bbid = str(bs_cur.get("last_verified_burn_boot_id") or "").strip()
            _lv_abid = str(bs_cur.get("last_verified_after_boot_id") or "").strip()
            _lv_at = str(bs_cur.get("last_verified_at") or "").strip()
            if _lv_psha or _lv_bbid or _lv_abid or _lv_at:
                if require_bound and not (rec_psha or rec_bbid or rec_abid or rec_lva):
                    return False
                if _lv_psha and (not rec_psha or rec_psha != _lv_psha):
                    return False
                if _lv_bbid and (not rec_bbid or rec_bbid != _lv_bbid):
                    return False
                if _lv_abid and rec_abid and rec_abid != _lv_abid:
                    return False
                if _lv_at and (not rec_lva or rec_lva != _lv_at):
                    return False
        return True

    # 1. Persisted verified post-burn snapshot record is authoritative across TUI & CLI sessions!
    #    Check it BEFORE in-memory st.after_snap_path so an open TUI session can never mask a newer
    #    Pass-2 burn or verify done from another terminal.
    if meta_exists:
        if meta_invalidated or meta_data is None:
            # Last burn/verify was invalidated (e.g. rc 1/3/6/8, bad-pair, or new burn start):
            # NEVER fall back to stale in-memory state or scanning unverified postburn files on disk!
            return ""
        try:
            cand_p = str(meta_data.get("path") or "").strip()
            want_sha = str(meta_data.get("sha256") or "").strip().lower()
            meta_lbl = str(meta_data.get("card_label") or "").strip()
            meta_die = str(meta_data.get("die_id_sha256") or "").strip().lower()
            sha_valid = bool(re.fullmatch(r"[0-9a-f]{64}", want_sha))
            lbl_ok = (meta_lbl == card_lbl) if card_lbl else bool(meta_lbl)
            die_ok = (not expected_die_sha) or (meta_die == expected_die_sha.lower())
            bs_fresh = _record_matches_burnstate(
                str(meta_data.get("burn_plan_sha256") or "").strip().lower(),
                str(meta_data.get("burn_boot_id") or "").strip(),
                str(meta_data.get("after_boot_id") or "").strip(),
                str(meta_data.get("last_verified_at") or "").strip(),
                require_bound=True,
            )
            if cand_p and not os.path.islink(cand_p) and os.path.isfile(cand_p) and sha_valid and lbl_ok and die_ok and bs_fresh:
                import hashlib
                got_sha = hashlib.sha256(open(cand_p, "rb").read()).hexdigest()
                if got_sha == want_sha and _is_valid_post_burn_snapshot_file(cand_p, pre_sp, expected_die_sha):
                    return cand_p
        except Exception:
            pass
        # A persisted record existed but failed SHA/label/die/freshness/symlink checks: fail closed!
        return ""

    # 2. In-memory verified post-burn snapshot from current TUI session (only when no persisted record exists)
    after_sp = str(getattr(st, "after_snap_path", "") or "").strip()
    if (
        after_sp
        and _is_valid_post_burn_snapshot_file(after_sp, pre_sp, expected_die_sha)
    ):
        _mem_psha = str(getattr(st, "plan_sha", "") or "").strip().lower()
        _mem_bbid = str(getattr(st, "burn_boot_id", "") or "").strip()
        _mem_abid = str(getattr(st, "after_boot_id", "") or "").strip()
        _mem_lva = str(getattr(st, "last_verified_at", "") or "").strip()
        _mem_fresh = True
        if isinstance(bs_cur, dict):
            _m_lb, _m_lv, _m_has = _card_bs_binding()
            _m_uvat = str(bs_cur.get("legacy_unscoped_verified_at") or "").strip()
            if _m_uvat:
                _m_own_vat = str((_m_lv or {}).get("at") or "").strip()
                if (not _m_own_vat) or (not cp._ts_after(_m_own_vat, _m_uvat)) or (_mem_lva and not cp._ts_after(_mem_lva, _m_uvat)):
                    _mem_fresh = False
            if card_lbl or expected_die_sha:
                for _mre in (cp._extract_retired_entries(bs_cur) if hasattr(cp, "_extract_retired_entries") else ()):
                    _mrc = str(_mre.get("card") or "").strip()
                    _mrd = str(_mre.get("die_id_sha256") or "").strip().lower()
                    _mmatch = (bool(card_lbl) and _mrc == card_lbl) or (bool(expected_die_sha) and _mrd and _mrd == expected_die_sha.lower()) or (not _mrc and not _mrd)
                    if not _mmatch:
                        continue
                    _mr_ts = str(_mre.get("ts") or _mre.get("abandoned_at") or "").strip()
                    _mr_psha = str(_mre.get("abandoned_plan_sha256") or "").strip().lower()
                    _mr_bbid = str(_mre.get("burn_boot_id") or _mre.get("abandoned_burn_boot_id") or "").strip()
                    if _mem_lva and _mr_ts and _mr_ts > _mem_lva:
                        _mem_fresh = False
                    if _mr_bbid and (not _mem_bbid or _mr_bbid != _mem_bbid):
                        if not (_mem_lva and _mr_ts and _mem_lva > _mr_ts):
                            _mem_fresh = False
                    if _mr_psha and (not _mem_psha or _mr_psha != _mem_psha):
                        if not (_mem_lva and _mr_ts and _mem_lva > _mr_ts):
                            _mem_fresh = False
            if _m_has and card_lbl:
                if _m_lb is not None:
                    _mc_lbb = str(_m_lb.get("boot_id") or "").strip()
                    if _mc_lbb and (not _mem_bbid or _mem_bbid != _mc_lbb):
                        _mem_fresh = False
                if _m_lv is not None:
                    _mc_psha = str(_m_lv.get("plan_sha256") or "").strip().lower()
                    _mc_bbid = str(_m_lv.get("burn_boot_id") or "").strip()
                    _mc_abid = str(_m_lv.get("after_boot_id") or "").strip()
                    _mc_at = str(_m_lv.get("at") or "").strip()
                    if _mc_psha and _mem_psha and _mem_psha != _mc_psha:
                        _mem_fresh = False
                    if _mc_bbid and _mem_bbid and _mem_bbid != _mc_bbid:
                        _mem_fresh = False
                    if _mc_abid and _mem_abid and _mem_abid != _mc_abid:
                        _mem_fresh = False
                    if _mc_at and _mem_lva and _mem_lva != _mc_at:
                        _mem_fresh = False
                    if (_mc_psha or _mc_bbid) and not (_mem_psha or _mem_bbid):
                        _mem_fresh = False
                else:
                    _mem_fresh = False
            _lv_psha = str(bs_cur.get("last_verified_plan_sha256") or "").strip().lower()
            _lv_bbid = str(bs_cur.get("last_verified_burn_boot_id") or "").strip()
            _lv_abid = str(bs_cur.get("last_verified_after_boot_id") or "").strip()
            _lv_at = str(bs_cur.get("last_verified_at") or "").strip()
            _lv_card_raw = str(bs_cur.get("last_verified_card") or "").strip()
            _lv_card = _lv_card_raw if _m_has else (_lv_card_raw or str(bs_cur.get("card") or "").strip())
            _lv_same = (
                (bool(_lv_card_raw) and _lv_card_raw == card_lbl)
                if (_m_has and card_lbl)
                else ((not _lv_card) or (not card_lbl) or (_lv_card == card_lbl))
            )
            _lb_card = str(bs_cur.get("last_burn_card") or bs_cur.get("card") or "").strip()
            _lb_same = (not _lb_card) or (not card_lbl) or (_lb_card == card_lbl)
            _bs_last_burn_bid = str(bs_cur.get("last_burn_boot_id") or "").strip()
            if _lb_same and _bs_last_burn_bid and (not _mem_bbid or _mem_bbid != _bs_last_burn_bid):
                _mem_fresh = False
            if _lv_same and _lv_psha and _mem_psha and _mem_psha != _lv_psha:
                _mem_fresh = False
            if _lv_same and _lv_bbid and _mem_bbid and _mem_bbid != _lv_bbid:
                _mem_fresh = False
            if _lv_same and _lv_abid and _mem_abid and _mem_abid != _lv_abid:
                _mem_fresh = False
            if _lv_same and _lv_at and _mem_lva and _mem_lva != _lv_at:
                _mem_fresh = False
            if _lv_same and (_lv_psha or _lv_bbid) and not (_mem_psha or _mem_bbid):
                _mem_fresh = False
            if _card_journal_supersedes(_mem_bbid, _mem_psha, _mem_lva):
                _mem_fresh = False
        if _mem_fresh:
            return after_sp
        # In-memory after_snap_path existed but failed burnstate freshness: fail closed!
        return ""

    # Never fall back to unverified file scans if a newer burn boot_id has not been verified!
    if isinstance(bs_cur, dict):
        _f_lb, _f_lv, _f_has = _card_bs_binding()
        _f_uvat = str(bs_cur.get("legacy_unscoped_verified_at") or "").strip()
        if _f_uvat:
            _f_own_vat = str((_f_lv or {}).get("at") or "").strip()
            if (not _f_own_vat) or (not cp._ts_after(_f_own_vat, _f_uvat)):
                return ""
        if card_lbl or expected_die_sha:
            _f_own_vat2 = str((_f_lv or {}).get("at") or "").strip()
            for _fre in (cp._extract_retired_entries(bs_cur) if hasattr(cp, "_extract_retired_entries") else ()):
                _frc = str(_fre.get("card") or "").strip()
                _frd = str(_fre.get("die_id_sha256") or "").strip().lower()
                _fmatch = (bool(card_lbl) and _frc == card_lbl) or (bool(expected_die_sha) and _frd and _frd == expected_die_sha.lower()) or (not _frc and not _frd)
                if not _fmatch:
                    continue
                _fr_ts = str(_fre.get("ts") or _fre.get("abandoned_at") or "").strip()
                if not (_f_own_vat2 and _fr_ts and _f_own_vat2 > _fr_ts):
                    return ""
        if _f_has and card_lbl:
            if _f_lb is not None:
                _fc_lbb = str(_f_lb.get("boot_id") or "").strip()
                _fc_lvbb = str((_f_lv or {}).get("burn_boot_id") or "").strip()
                if _fc_lbb and _fc_lbb != _fc_lvbb:
                    return ""
            elif _f_lv is None:
                return ""
        _fb_card = str(bs_cur.get("last_burn_card") or bs_cur.get("card") or "").strip()
        _fb_same = (not _fb_card) or (not card_lbl) or (_fb_card == card_lbl)
        _fb_lbb = str(bs_cur.get("last_burn_boot_id") or "").strip()
        _fb_lvbb = str(bs_cur.get("last_verified_burn_boot_id") or "").strip()
        if _fb_same and _fb_lbb and _fb_lbb != _fb_lvbb:
            return ""
        if _card_journal_supersedes("", "", ""):
            return ""

    # 3. Fallback scan: newest DSOV=1, die-matched or exact-label-boundary post-burn JSON
    scan_dirs: list[str] = []
    if pre_sp and os.path.isdir(os.path.dirname(os.path.abspath(pre_sp))):
        scan_dirs.append(os.path.dirname(os.path.abspath(pre_sp)))
    cfg_root = _diag_config_root()
    prof_plans = os.path.join(cfg_root, "profiles", prof, "plans")
    if os.path.isdir(prof_plans) and prof_plans not in scan_dirs:
        scan_dirs.append(prof_plans)
    candidates: list[tuple[tuple[int, str, float], str]] = []
    lbl_low = card_lbl.lower()
    lbl_re = re.compile(r"^" + re.escape(lbl_low) + r"(?:[-_.]|$)") if lbl_low else None
    for sdir in scan_dirs:
        try:
            for fn in os.listdir(sdir):
                low = fn.lower()
                if (
                    not low.endswith(".json")
                    or low.endswith("-refused.json")
                    or ".refused." in low
                    or "-fault" in low
                    or "_fault" in low
                    or ".fault." in low
                ):
                    continue
                if "after" not in low and "postburn" not in low and "post-burn" not in low and "verify" not in low:
                    continue
                if lbl_re is not None and not expected_die_sha and not lbl_re.match(low):
                    continue
                fp = os.path.join(sdir, fn)
                if _is_valid_post_burn_snapshot_file(fp, pre_sp, expected_die_sha):
                    candidates.append((_snapshot_filename_sort_key(fp), fp))
        except OSError:
            pass
    if candidates:
        candidates.sort(key=lambda t: t[0], reverse=True)
        return candidates[0][1]
    return ""


def _parse_snap_row_u32(rows, idx: int) -> int | None:
    if not isinstance(rows, list) or idx >= len(rows):
        return None
    raw = rows[idx]
    try:
        v = int(raw, 0) if isinstance(raw, str) else int(raw)
    except (TypeError, ValueError):
        return None
    if v < 0 or v >= 0xFFFFFFFF:
        return None
    return v


def _parse_snap_reg_int(regs: dict, *keys: str) -> int | None:
    if not isinstance(regs, dict):
        return None
    for k in keys:
        if k in regs:
            raw = regs[k]
            try:
                return int(raw, 0) if isinstance(raw, str) else int(raw)
            except (TypeError, ValueError):
                return None
    return None


def _snapshot_ecc_fuses_inactive(snap_path: str) -> tuple[bool, str]:
    """Inspect a verified cold post-burn snapshot to check if hardware ECC fuses are provably inactive.

    Fails closed -> (False, "") on missing/unreadable snapshots, missing or non-cold DSOV/EN_SW_OVERRIDE
    (requires DSOV==1 and EN_SW_OVERRIDE==0), all-ones rows, all-zero die-ID stubs, or active ECC fuses.
    """
    if not snap_path or not os.path.isfile(snap_path):
        return False, ""
    try:
        with open(snap_path, encoding="utf-8") as _sfh:
            doc = json.load(_sfh)
    except (OSError, ValueError):
        return False, ""
    if not isinstance(doc, dict):
        return False, ""
    regs = doc.get("regs") if isinstance(doc.get("regs"), dict) else {}
    dsov = _parse_snap_reg_int(regs, "DSOV", "dsov")
    en_sw = _parse_snap_reg_int(regs, "EN_SW_OVERRIDE", "en_sw_override")
    if dsov != 1 or en_sw is None or (en_sw & 1) != 0:
        return False, ""
    rows = doc.get("rows")
    r6 = _parse_snap_row_u32(rows, 6)
    r7 = _parse_snap_row_u32(rows, 7)
    if r6 is None or r7 is None:
        return False, ""
    # Require non-zero die-ID rows (rows 8..15) so all-zero placeholder stubs never relax strict ECC checks.
    has_die_id = any((_parse_snap_row_u32(rows, i) or 0) != 0 for i in range(8, 16))
    if not has_die_id:
        return False, ""
    b29_r6, b29_r7 = (r6 >> 29) & 1, (r7 >> 29) & 1
    if b29_r6 or b29_r7:
        return True, "die is (1,1) ECC-locked (r6/r7 b29=%d/%d)" % (b29_r6, b29_r7)
    b28_r6, b28_r7 = (r6 >> 28) & 1, (r7 >> 28) & 1
    if not (b28_r6 and b28_r7):
        return True, "cold post-burn snapshot shows col_ecc not burned (r6/r7 b28=%d/%d)" % (b28_r6, b28_r7)
    opt_ecc = _parse_snap_reg_int(regs, "OPT_ECC_EN", "opt_ecc_en")
    if opt_ecc is not None and (opt_ecc & 1) == 0:
        return True, "cold post-burn snapshot shows OPT_ECC_EN=0"
    return False, ""


def _stage7_allow_ecc_disabled(st: UIState, *, diag_snap: str | None = None) -> tuple[bool, str]:
    """Return (True, reason) for Stage 7 [T]/[D] ONLY from the verified post-burn cold snapshot.

    Never falls back to unverified st.snap_path; keeps strict ECC-enabled default whenever no verified
    post-burn snapshot is present, ECC fuses are active, or any burn/verify/hold is pending.
    """
    vrc = getattr(st, "verify_rc", None)
    if vrc is not None and vrc not in (0, 7):
        return False, ""
    if getattr(st, "verify_persist_failed", False):
        return False, ""
    for fn_name in ("_verify_owed", "has_active_hold"):
        fn = getattr(st, fn_name, None)
        if callable(fn):
            try:
                if fn():
                    return False, ""
            except Exception:
                return False, ""
    post_snap = diag_snap.strip() if diag_snap is not None else _select_post_burn_diag_snapshot(st)
    if not post_snap:
        return False, ""
    return _snapshot_ecc_fuses_inactive(post_snap)


def run_stage7_diag(
    st: UIState,
    *,
    target_mode: str | None = None,
    runner=None,
) -> tuple[int, str]:
    """Run Stage 7 [D] GPU diagnostics on the configured bench host (or local when no remote bench)."""
    bhost = str((st.eff or {}).get("bench_host") or "").strip()
    has_remote_bench = bool(bhost and bhost not in ("127.0.0.1", "localhost", "::1"))
    mode = (target_mode or ("bench" if has_remote_bench else "local")).strip().lower()
    if mode not in ("bench", "local"):
        return 1, "REFUSED: unknown Stage 7 Diag target %r (expected 'bench' or 'local')" % (mode,)

    # Target the profile/card/snapshot BDF; REFUSE if unknown so multi-GPU hosts are never hit blindly.
    target_bdf = str((st.eff or {}).get("bdf") or (st.eff or {}).get("gpu_bdf") or "").strip()
    if not target_bdf and isinstance(st.cards, dict) and st.card_label:
        _crec = st.cards.get(st.card_label) or {}
        if isinstance(_crec, dict):
            target_bdf = str(_crec.get("bdf") or _crec.get("gpu_bdf") or "").strip()
    if not target_bdf and isinstance(getattr(st, "after_info", None), dict):
        target_bdf = str(st.after_info.get("bdf") or st.after_info.get("pci_bdf") or "").strip()
    if not target_bdf and isinstance(st.info, dict):
        target_bdf = str(st.info.get("bdf") or st.info.get("pci_bdf") or "").strip()
    if not target_bdf:
        for _cand_sp in (getattr(st, "after_snap_path", ""), getattr(st, "snap_path", "")):
            if _cand_sp and os.path.isfile(_cand_sp):
                try:
                    _snap_d = json.loads(open(_cand_sp, encoding="utf-8").read())
                    target_bdf = str(_snap_d.get("bdf") or (_snap_d.get("pci") or {}).get("bdf") or "").strip()
                    if target_bdf:
                        break
                except Exception:
                    target_bdf = ""
    if not target_bdf:
        return 1, (
            "REFUSED: Stage 7 Diag requires a known card BDF (select a card or configure bdf before running Diag; "
            "refusing to qualify every GPU on the host)."
        )

    # Only send verified post-burn cold snapshot (after_snap_path), NEVER pre-burn baseline st.snap_path!
    diag_snap = _select_post_burn_diag_snapshot(st)
    snap_note = (
        ("snapshot=%s" % os.path.basename(diag_snap))
        if diag_snap
        else "snapshot=none (run Stage 7 [C] then [V] to verify a post-burn cold snapshot first)"
    )
    allow_ecc_off, ecc_off_reason = _stage7_allow_ecc_disabled(st, diag_snap=diag_snap)
    ecc_off_note = ("; allow_ecc_disabled=1 (%s)" % ecc_off_reason) if allow_ecc_off else ""
    if allow_ecc_off:
        print("  [diag] Non-ECC card detected (%s) -> passing --allow-ecc-disabled." % ecc_off_reason)

    def _first_present(*vals):
        for _v in vals:
            if _v is not None and str(_v).strip() != "":
                return _v
        return None

    # Per-bench PCIe gen/width floor (e.g. diag_min_pcie_gen=1 on Gen1 risers, 2 on Gen2 benches; default 3).
    raw_min_gen = _first_present(
        (st.eff or {}).get("diag_min_pcie_gen"),
        (st.eff or {}).get("min_pcie_gen"),
        os.environ.get("CIMP_DIAG_MIN_PCIE_GEN"),
        3,
    )
    _s7_lbl = str(getattr(st, "card_label", "") or "")
    if isinstance(getattr(st, "cards", None), dict) and _s7_lbl and isinstance(st.cards.get(_s7_lbl), dict):
        _c_mg = _first_present(
            st.cards[_s7_lbl].get("diag_min_pcie_gen"),
            st.cards[_s7_lbl].get("min_pcie_gen"),
        )
        if _c_mg is not None:
            raw_min_gen = _c_mg
    if isinstance(raw_min_gen, bool):
        return 1, "REFUSED: invalid diag_min_pcie_gen=%r (expected integer 1..4, not bool)" % (raw_min_gen,)
    try:
        min_pcie_gen = int(raw_min_gen)
    except (TypeError, ValueError):
        return 1, "REFUSED: invalid diag_min_pcie_gen=%r (expected 1..4)" % (raw_min_gen,)
    if not (1 <= min_pcie_gen <= 4):
        return 1, "REFUSED: diag_min_pcie_gen=%d out of range 1..4" % (min_pcie_gen,)

    raw_min_w = _first_present(
        (st.eff or {}).get("diag_min_pcie_width"),
        (st.eff or {}).get("min_pcie_width"),
        os.environ.get("CIMP_DIAG_MIN_PCIE_WIDTH"),
    )
    if isinstance(getattr(st, "cards", None), dict) and _s7_lbl and isinstance(st.cards.get(_s7_lbl), dict):
        _c_mw = _first_present(
            st.cards[_s7_lbl].get("diag_min_pcie_width"),
            st.cards[_s7_lbl].get("min_pcie_width"),
        )
        if _c_mw is not None and str(_c_mw).strip() != "":
            raw_min_w = _c_mw
    min_pcie_width: int | None = None
    if raw_min_w is not None and str(raw_min_w).strip() != "":
        if isinstance(raw_min_w, bool):
            return 1, "REFUSED: invalid diag_min_pcie_width=%r (expected integer 1, 4, 8, or 16, not bool)" % (raw_min_w,)
        try:
            min_pcie_width = int(raw_min_w)
        except (TypeError, ValueError):
            return 1, "REFUSED: invalid diag_min_pcie_width=%r (expected 1, 4, 8, or 16)" % (raw_min_w,)
        if min_pcie_width not in (1, 4, 8, 16):
            return 1, "REFUSED: diag_min_pcie_width=%d not in (1, 4, 8, 16)" % (min_pcie_width,)

    # Idle cooldown settle before power check (default 600s so warm post-memtest cards cool below 50 C)
    raw_settle = (st.eff or {}).get("diag_idle_settle_s")
    if raw_settle is None or str(raw_settle).strip() == "":
        raw_settle = os.environ.get("CIMP_DIAG_IDLE_SETTLE_S")
    if isinstance(getattr(st, "cards", None), dict) and _s7_lbl and isinstance(st.cards.get(_s7_lbl), dict):
        _c_st = st.cards[_s7_lbl].get("diag_idle_settle_s")
        if _c_st is not None and str(_c_st).strip() != "":
            raw_settle = _c_st
    if raw_settle is None or str(raw_settle).strip() == "":
        idle_settle_s = 600
    else:
        if isinstance(raw_settle, bool):
            return 1, "REFUSED: invalid diag_idle_settle_s=%r (expected number 0..3600, not bool)" % (raw_settle,)
        try:
            idle_settle_f = float(raw_settle)
        except (TypeError, ValueError):
            return 1, "REFUSED: invalid diag_idle_settle_s=%r (expected finite 0..3600)" % (raw_settle,)
        import math as _math
        if not _math.isfinite(idle_settle_f) or idle_settle_f < 0.0 or idle_settle_f > 3600.0:
            return 1, "REFUSED: diag_idle_settle_s=%r out of range 0..3600" % (raw_settle,)
        idle_settle_s = int(round(idle_settle_f))

    if mode == "local":
        import cimp_diag as _cd  # noqa: E402
        d_argv = [
            "qualify", "--skip-vram", "--bdf", target_bdf,
            "--min-pcie-gen", str(min_pcie_gen),
            "--idle-settle", str(idle_settle_s),
        ]
        if min_pcie_width is not None:
            d_argv.extend(["--min-pcie-width", str(min_pcie_width)])
        if allow_ecc_off:
            d_argv.append("--allow-ecc-disabled")
        if diag_snap:
            d_argv.extend(["--snapshot", diag_snap])
        rc_d = int(_cd.main(d_argv))
        if rc_d == 75:
            return 75, "Stage 7 Diag (local) REFUSED: hardware lock /run/lock/vfi-burn.lock is busy (rc=75)."
        if rc_d != 0:
            return rc_d, "Stage 7 Diag (local) FAILED/REFUSED (rc=%d; %s; min_pcie_gen=%d; idle_settle=%ds%s)." % (rc_d, snap_note, min_pcie_gen, idle_settle_s, ecc_off_note)
        return 0, "Stage 7 Diag (local) completed (rc=0; %s; min_pcie_gen=%d; idle_settle=%ds%s; receipt saved under ~/.config/cimp/ten-gb/qualify/)." % (snap_note, min_pcie_gen, idle_settle_s, ecc_off_note)

    if not has_remote_bench:
        return 1, "REFUSED: Stage 7 Diag target 'bench' requested, but no remote bench_host is configured."

    ssh_cmd: list[str] | None = None
    ssh_env: dict[str, str] | None = None
    if st.cimp is not None and hasattr(st.cimp, "bench_env"):
        try:
            _gen, env, batch = _bench_ssh_env(
                st.cimp, st.profile, st.eff, st.cards, getattr(st, "session_sshpass", "")
            )
            ssh_cmd = ["ssh"] + list(batch) + ["cimp-bench"]
            ssh_env = dict(env)
        except Exception:
            ssh_cmd = None
            ssh_env = None
    if ssh_cmd is None and st.cimp is not None and hasattr(st.cimp, "ssh_base"):
        try:
            ssh_cmd = list(st.cimp.ssh_base(st.eff))
        except Exception:
            ssh_cmd = None
    if ssh_cmd is None:
        return 1, "REFUSED: unable to build SSH command for bench %s." % bhost

    import io
    from pathlib import Path
    import tarfile
    tools_root = Path(__file__).resolve().parents[1]
    buf = io.BytesIO()

    def _tar_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        parts = Path(ti.name).parts
        if "__pycache__" in parts or ti.name.endswith(".pyc") or ti.name.endswith(".pyo"):
            return None
        return ti

    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in ("ten_gb", "diag", "cimp/cimp_diag.py"):
            p = tools_root / rel
            if p.exists():
                tf.add(str(p), arcname="tools/" + rel, filter=_tar_filter)
        if diag_snap:
            tf.add(diag_snap, arcname="card_snapshot.json")
    payload = buf.getvalue()

    import shlex as _shlex
    extra_flags = " --bdf " + _shlex.quote(target_bdf) + (" --min-pcie-gen %d --idle-settle %d" % (min_pcie_gen, idle_settle_s))
    if min_pcie_width is not None:
        extra_flags += (" --min-pcie-width %d" % min_pcie_width)
    if allow_ecc_off:
        extra_flags += " --allow-ecc-disabled"
    if diag_snap:
        extra_flags += ' --snapshot "$d/card_snapshot.json"'
    # Run as root (via sudo -n if bench_user is non-root) so cimp_diag.py takes /run/lock/vfi-burn.lock
    # as root with O_NOFOLLOW/uid checks and exits rc=75 when the lock is busy (no double-flock self-deadlock).
    inner_cmd = (
        'env PYTHONPATH="$d/tools" python3 "$d/tools/cimp/cimp_diag.py" qualify --skip-vram --json'
        + extra_flags
    )
    remote_sh = (
        'set -e; d=$(mktemp -d /tmp/cimp-diag.XXXXXX); '
        'trap \'rm -rf "$d"\' EXIT; '
        'tar -xzf - -C "$d"; '
        'if [ "$(id -u)" -eq 0 ]; then '
        + inner_cmd
        + '; else sudo -n '
        + inner_cmd
        + '; fi'
    )
    full_cmd = list(ssh_cmd) + [remote_sh]
    run_fn = runner if runner is not None else subprocess.run
    lock_fd = None
    if st.cimp is not None and hasattr(st.cimp, "acquire_controller_lock") and st.profile:
        lock_fd = st.cimp.acquire_controller_lock(st.profile)
    try:
        proc = run_fn(full_cmd, input=payload, capture_output=True, env=ssh_env, check=False)
    finally:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
    stdout_s = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, (bytes, bytearray)) else str(proc.stdout or "")
    stderr_s = proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, (bytes, bytearray)) else str(proc.stderr or "")
    if int(proc.returncode) == 75 and not stdout_s.strip():
        return 75, "Stage 7 Diag (bench %s) REFUSED: hardware lock /run/lock/vfi-burn.lock is busy (rc=75)." % bhost
    if stdout_s.strip():
        try:
            rep = json.loads(stdout_s.strip())
            if not isinstance(rep, dict) or not isinstance(rep.get("cards"), list):
                raise ValueError("bench diag JSON missing cards list")
            from ten_gb.state import FleetWorkspace, atomic_write_json, utc_now  # noqa: E402
            import secrets as _secrets
            ws = FleetWorkspace.open(None)
            stamp = utc_now().replace(":", "").replace("-", "").replace(".", "_")
            out_p = ws.root / "qualify" / ("qualify_bench_%s_%s.json" % (stamp, _secrets.token_hex(3)))
            rep["bench_host"] = bhost
            rep["allow_ecc_disabled"] = bool(allow_ecc_off)
            if allow_ecc_off and ecc_off_reason:
                rep["allow_ecc_disabled_reason"] = ecc_off_reason
            atomic_write_json(out_p, rep)
            if rep.get("error") and not rep.get("cards"):
                rc_err = int(proc.returncode) or 1
                print("  [bench %s] REFUSED: %s" % (bhost, rep["error"]), file=sys.stderr)
                return rc_err, "Stage 7 Diag (bench %s) REFUSED: %s (rc=%d)." % (bhost, rep["error"], rc_err)
            for c in rep.get("cards", []):
                lk = c.get("idle_leakage") or {}
                idle_s = ("%.1fW" % lk["idle_w"]) if lk.get("idle_w") is not None else "N/A"
                if lk.get("temp_c") is not None:
                    idle_s += " @%.0fC" % lk["temp_c"]
                vh = c.get("vram_health") or {}
                vh_st = vh.get("status", "?")
                if c.get("vram_stress") is None and vh_st == "PASS":
                    vh_st = "SKIPPED"
                print("  [bench %s] GPU %s %s: %s | SM=%s | Idle=%s (%s) | VRAM=%s" % (
                    bhost, c.get("index"), c.get("bdf"),
                    "PASS" if c.get("passed") else "FAIL",
                    "PASS" if (c.get("sm_health") or {}).get("passed") else "FAIL",
                    idle_s, lk.get("status", "?"), vh_st,
                ))
                for wrn in (c.get("card_spec_check") or {}).get("warnings") or []:
                    print("    SPEC WARN: %s" % wrn)
                if not c.get("passed"):
                    for iss in (c.get("card_spec_check") or {}).get("issues") or []:
                        print("    SPEC FAIL: %s" % iss)
                    if not lk.get("passed") and lk.get("note"):
                        print("    IDLE FAIL: %s" % lk["note"])
                    aer_d = c.get("aer") or {}
                    if not aer_d.get("aer_readable") or aer_d.get("has_uncorrectable_aer"):
                        print("    AER FAIL: %s" % (aer_d.get("error") or aer_d.get("uesta") or "uncorrectable AER"))
                    for rsn in vh.get("reasons") or []:
                        if rsn == "vram_stress_skipped":
                            continue
                        print("    VRAM FAIL: %s" % rsn)
                    sm_d = c.get("sm_health") or {}
                    if sm_d and not sm_d.get("passed") and sm_d.get("error"):
                        print("    SM FAIL: %s" % sm_d["error"])
            rc_eff = int(proc.returncode)
            if rc_eff == 0 and not bool(rep.get("all_passed")):
                rc_eff = 1
            snap_part = "; " + snap_note + ecc_off_note
            return rc_eff, "Stage 7 Diag (bench %s) completed (rc=%d; %d/%d passed; receipt=%s%s)." % (
                bhost, rc_eff, int(rep.get("passed_cards", 0)), int(rep.get("total_cards", 0)), out_p, snap_part
            )
        except Exception as exc:
            print(stdout_s)
            if stderr_s.strip():
                print(stderr_s, file=sys.stderr)
            rc_fail = int(proc.returncode) or 1
            return rc_fail, "Stage 7 Diag (bench %s) FAILED: invalid JSON report (%s; rc=%d)." % (bhost, exc, rc_fail)
    if stderr_s.strip():
        print(stderr_s, file=sys.stderr)
    rc_fail = int(proc.returncode) or 1
    return rc_fail, "Stage 7 Diag (bench %s) FAILED: no JSON report produced (rc=%d)." % (bhost, rc_fail)

def print_headless_summary(st: UIState) -> int:
    """Non-curses text summary for small terminals, scripts, or quick inspection."""
    if getattr(st, "demo_mode", False):
        dc = getattr(st, "demo_controller", None)
        sc_line = dc.banner_line(120).strip() if (dc is not None and hasattr(dc, "banner_line")) else "SIMULATED EXAMPLE - OFFLINE DEMO"
        print("=== %s ===" % sc_line)
    print("=== CiMP AIO SUMMARY (profile=%s, card=%s, bench=%s) ===" % (
        st.profile, st.card_label, st.eff.get("bench_host") or "unset"))
    det = st.detected_cls if isinstance(st.detected_cls, dict) else None
    if det and det.get("summary"):
        print("Detected: %s" % det["summary"])
    elif (st.eff.get("bench_host") or "").strip():
        print("Detected: not probed (run [T] or ./cimp config --test)")
    if not st.info:
        print("snapshot: none loaded (pass --snapshot <cold.json> or run interactively with `cimp start`)")
        return 0
    cp.print_inspection(st.info, st.snap_path)
    cp.print_extended_fuse_table(st.info)
    prev = st.preview or {}
    print("\nLive green-tier plan preview (%s):" % prev.get("state", "none"))
    if prev.get("state") == "ok" and prev.get("plan"):
        for i, r in enumerate(prev["plan"]["records"]):
            tag = "  <- test row" if i == 0 else ""
            print("  %2d. row %3d  %#010x  c%d b%2d  %#06x -> %#06x  %s%s" % (
                i + 1, r["row"], r["word"], r["chain"], r["block"], r["old"], r["new"],
                ",".join(r["fields"]), tag))
    elif prev.get("detail"):
        print("  %s" % prev["detail"])
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="cimp start",
        description="Unified single-screen AIO terminal UI: card read -> fuse checkboxes -> auto-hunt -> verify -> burn.",
    )
    ap.add_argument("--card", default=None, help="card label in the CiMP profile (default: profile card)")
    ap.add_argument("--snapshot", default="", help="cold vfi_snap.py --rows snapshot JSON to pre-load")
    ap.add_argument("--plan", default="", help="existing burn plan JSON path")
    ap.add_argument("--hunt-plan", default="", help="optional custom hunt plan JSON for Stage 4")
    ap.add_argument("--stage", type=int, default=1, choices=range(1, 8), help="initial stage 1..7 (default: 1)")
    ap.add_argument("--mode", choices=("auto", "8g", "10g"), default="auto",
                    help="TUI mode: auto-detect 8 GB vs 10 GB locally, or force 8g (Pico VFI) / 10g (Software RIR)")
    ap.add_argument("--state-dir", default="",
                    help="optional 10 GB workspace directory when running in 10 GB mode (default: ~/.config/cimp/ten-gb)")
    ap.add_argument("--summary", "--no-curses", dest="summary", action="store_true",
                    help="print a non-interactive text summary (all 9 fuses + live plan preview, or 10 GB summary) and exit")
    return ap


def _clear_exit_screen(st: UIState) -> None:
    """Clear stale primary-screen direct-TTY output (e.g. cycle/burn text) cleanly when quitting the UI."""
    if not getattr(st, "_used_direct_tty", False):
        return
    try:
        if sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()
    except (OSError, ValueError):
        pass


def main(cimp_mod, profile: str, argv: list[str]) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    eff, _src, cards_cfg = cimp_mod.resolve(profile)
    has_remote_bench = bool(str(eff.get("bench_host") or "").strip())
    explicit_stage = any(tok == "--stage" or tok.startswith("--stage=") for tok in argv)
    explicit_8g_flags = bool(a.snapshot or a.plan or a.hunt_plan or (explicit_stage and a.mode != "10g"))

    import cimp_10g_ui  # noqa: E402
    active_mode, det_cls = cimp_10g_ui.resolve_start_mode(
        a.mode,
        has_remote_bench=has_remote_bench,
        explicit_8g_flags=explicit_8g_flags,
    )

    sess_pw = ""
    if (
        not a.summary
        and has_remote_bench
        and sys.stdin.isatty() and sys.stdout.isatty()
        and eff.get("ssh_auth") == "password"
        and not cimp_mod.ssh_password(profile)
    ):
        try:
            sess_pw = getpass.getpass("ssh password for %s@%s (held in memory for this session only): " % (
                eff.get("bench_user"), eff.get("bench_host")))
        except (EOFError, KeyboardInterrupt, OSError):
            sess_pw = ""
    if sess_pw:
        cimp_mod.set_session_ssh_password(profile, sess_pw)

    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    if a.summary or not is_tty:
        if active_mode == "10g":
            return int(cimp_10g_ui.run_10g_tui(
                cimp_mod=cimp_mod,
                profile=profile,
                eff=eff,
                cards_cfg=cards_cfg,
                session_sshpass=sess_pw,
                state_dir=a.state_dir,
                summary=True,
                start_stage=min(6, a.stage),
            ) or 0)
        st = UIState(
            cimp_mod, profile,
            card_label=a.card or "",
            snap_path=a.snapshot or "",
            plan_path=a.plan or "",
            hunt_plan=a.hunt_plan or "",
            start_stage=a.stage,
            session_sshpass=sess_pw,
        )
        if det_cls.get("mode") != "none" or det_cls.get("other_nvidia_ids") or det_cls.get("unreadable_count"):
            st.detected_cls = det_cls
        return print_headless_summary(st)

    st_8g: UIState | None = None
    started_in_10g = (active_mode == "10g")
    while True:
        if active_mode == "10g":
            cur_eff, _cur_src, cur_cards = cimp_mod.resolve(profile)
            res_10g = cimp_10g_ui.run_10g_tui(
                cimp_mod=cimp_mod,
                profile=profile,
                eff=cur_eff,
                cards_cfg=cur_cards,
                session_sshpass=sess_pw,
                state_dir=a.state_dir,
                summary=False,
                start_stage=min(6, a.stage) if st_8g is None else 1,
            )
            if res_10g == cimp_10g_ui.SWITCH_TO_8G:
                active_mode = "8g"
                continue
            return int(res_10g or 0)

        if st_8g is None:
            st_8g = UIState(
                cimp_mod, profile,
                card_label=a.card or "",
                snap_path=a.snapshot or "",
                plan_path=a.plan or "",
                hunt_plan=a.hunt_plan or "",
                start_stage=(1 if started_in_10g else a.stage),
                session_sshpass=sess_pw,
            )
            if det_cls.get("mode") != "none" or det_cls.get("other_nvidia_ids") or det_cls.get("unreadable_count"):
                st_8g.detected_cls = det_cls
            st_8g.prompt_telemetry_on_launch = True
        else:
            st_8g.switch_to_10g = False
            st_8g.prompt_telemetry_on_launch = False

        global _ACTIVE_TERMINATED
        os.environ.setdefault("ESCDELAY", "25")
        prev_in_curses = os.environ.get("CIMP_IN_CURSES")
        os.environ["CIMP_IN_CURSES"] = "1"
        rc = 0
        _ACTIVE_TERMINATED = False
        st_8g._terminated_signal = False
        st_8g._was_tty = _stdin_is_live_tty()
        prev_hup = None
        prev_term = None
        prev_tstp = None

        def _on_term(_signum: int, _frame) -> None:
            _mark_tty_terminated(st_8g)

        sig_installed = False
        try:
            prev_tstp = signal.signal(signal.SIGTSTP, signal.SIG_IGN)  # Ctrl-Z (undo on Windows) must not suspend curses inside a typed question
            prev_hup = signal.signal(signal.SIGHUP, _on_term)
            prev_term = signal.signal(signal.SIGTERM, _on_term)
            sig_installed = True
        except (ValueError, OSError):
            pass
        st_8g._sig_installed = sig_installed

        stdscr = None
        curses_init_err: curses.error | None = None
        try:
            _set_bracketed_paste(True)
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
            rc = _curses_main(stdscr, st_8g)
        except curses.error as exc:
            if _tty_gone(stdscr, st_8g):
                _mark_tty_terminated(st_8g)
                rc = 0
            elif stdscr is None:
                curses_init_err = exc
                rc = 1
            else:
                raise
        except OSError as exc:
            if _is_tty_hangup_error(exc, stdscr, st_8g):
                _mark_tty_terminated(st_8g)
                rc = 0
            else:
                raise
        finally:
            st_8g._disable_live_temp()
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
            _set_bracketed_paste(False)
            st_8g._sig_installed = False
            _ACTIVE_TERMINATED = False
            if prev_tstp is not None:
                try:
                    signal.signal(signal.SIGTSTP, prev_tstp)
                except (ValueError, OSError):
                    pass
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
            if prev_in_curses is None:
                os.environ.pop("CIMP_IN_CURSES", None)
            else:
                os.environ["CIMP_IN_CURSES"] = prev_in_curses
        if curses_init_err is not None:
            print(
                "ERROR: curses failed to initialize (%s). Set TERM=xterm-256color, or use ./cimp start --summary."
                % curses_init_err,
                file=sys.stderr,
            )
            return 1
        _clear_exit_screen(st_8g)
        if st_8g._terminated_signal:
            return int(rc or 0)
        if st_8g.switch_to_10g:
            st_8g.switch_to_10g = False
            active_mode = "10g"
            continue
        if st_8g.detached_stop_hint:
            try:
                print("Hunt detached. To stop it after the current boot: touch %s" % st_8g.detached_stop_hint)
            except OSError:
                pass
        return rc


def run_demo_curses(st: UIState) -> int:
    """Run the real curses TUI locked into offline SIMULATED EXAMPLE mode."""
    global _ACTIVE_TERMINATED
    st.demo_mode = True
    st.prompt_telemetry_on_launch = False
    os.environ.setdefault("ESCDELAY", "25")
    prev_in_curses = os.environ.get("CIMP_IN_CURSES")
    os.environ["CIMP_IN_CURSES"] = "1"
    rc = 0
    _ACTIVE_TERMINATED = False
    st._terminated_signal = False
    st._was_tty = _stdin_is_live_tty()
    prev_hup = None
    prev_term = None

    def _on_term(_signum: int, _frame) -> None:
        _mark_tty_terminated(st)

    sig_installed = False
    try:
        prev_hup = signal.signal(signal.SIGHUP, _on_term)
        prev_term = signal.signal(signal.SIGTERM, _on_term)
        sig_installed = True
    except (ValueError, OSError):
        pass
    st._sig_installed = sig_installed

    stdscr = None
    curses_init_err: curses.error | None = None
    try:
        _set_bracketed_paste(True)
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
        rc = _curses_main(stdscr, st)
    except curses.error as exc:
        if _tty_gone(stdscr, st):
            _mark_tty_terminated(st)
            rc = 0
        elif stdscr is None:
            curses_init_err = exc
            rc = 1
        else:
            raise
    except OSError as exc:
        if _is_tty_hangup_error(exc, stdscr, st):
            _mark_tty_terminated(st)
            rc = 0
        else:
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
        _set_bracketed_paste(False)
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
        if prev_in_curses is None:
            os.environ.pop("CIMP_IN_CURSES", None)
        else:
            os.environ["CIMP_IN_CURSES"] = prev_in_curses
    if curses_init_err is not None:
        print(
            "ERROR: curses failed to initialize (%s). Set TERM=xterm-256color, or use ./cimp demo --summary."
            % curses_init_err,
            file=sys.stderr,
        )
        return 1
    _clear_exit_screen(st)
    return int(rc or 0)
