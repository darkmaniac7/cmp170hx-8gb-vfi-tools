"""CiMP fuse planner and feature selector: inspect a cold vfi_snap.py --rows snapshot, choose unlock groups
(core: compute, memory, pcie; opt-in extended: sys_pipe, nvdec, nvjpg_ofa), generate a plan via
fuseplan_export.js, verify with vfi_burn check (Python ffcheck + Node cross-check), save mode 0600,
optionally register into the CiMP card profile, and emit a concise verification brief or JSON summary.

Read-only with respect to the card except when --snap runs vfi_snap.py --rows on a cold boot (CMD_READ only).
Never prints die IDs (fuse rows 8-15). Standard library only (plus Node for fuseplan_export.js).
"""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import getpass
import glob
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)
BURN_DIR = os.path.join(TOOLS, "burn")
FUSEPLAN_HTML = os.path.join(TOOLS, "fuseplan", "fuseplan.html")
FUSEPLAN_EXPORT = os.path.join(BURN_DIR, "fuseplan_export.js")

for _d in (HERE, TOOLS, BURN_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import cardlock  # noqa: E402
import ffcheck as fc  # noqa: E402
import vfi_burn as vb  # noqa: E402

PROVEN_GROUPS = getattr(fc, "CORE_GROUPS", ("compute", "memory", "pcie"))
EXTENDED_GROUPS = getattr(fc, "EXTENDED_GROUPS", ("sys_pipe", "nvdec", "nvjpg_ofa"))
ALL_BURNABLE_GROUPS = PROVEN_GROUPS + EXTENDED_GROUPS
RED_FF_GROUPS = getattr(fc, "RED_FF_GROUPS", ("speed_select", "reconfig", "nvlink", "a100_devid"))
RED_COL_GROUPS = getattr(fc, "RED_COL_GROUPS", ("col_ecc", "col_row_remap", "col_fp64", "col_opengl"))
RED_GROUPS = getattr(fc, "RED_GROUPS", RED_FF_GROUPS + RED_COL_GROUPS)
ALL_SELECTABLE_GROUPS = ALL_BURNABLE_GROUPS + RED_GROUPS
_DEFAULT_EXTENDED_REGS = {
    "sys_pipe": ("OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_DEFECTIVE", "OPT_SYS_PIPE_STATUS"),
    "nvdec": ("OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS"),
    "nvjpg_ofa": ("OPT_NVJPG_DISABLE", "OPT_NVJPG_STATUS", "OPT_OFA_DISABLE", "OPT_OFA_STATUS"),
}
MEDIA_GROUPS = getattr(fc, "MEDIA_GROUPS", ("nvdec", "nvjpg_ofa"))
EXTENDED_REGS = getattr(fc, "EXTENDED_REGS", _DEFAULT_EXTENDED_REGS)
NVLINK_REGS = getattr(fc, "NVLINK_REGS", ("OPT_NVLINK_DISABLE", "OPT_NVLINK_DEFECTIVE", "OPT_NVLINK_STATUS"))


def _extended_regs() -> dict:
    return getattr(fc, "EXTENDED_REGS", _DEFAULT_EXTENDED_REGS)


def _nvlink_regs() -> tuple[str, ...]:
    return tuple(getattr(fc, "NVLINK_REGS", NVLINK_REGS))


def parse_media_keep_off_value(group: str, raw) -> int:
    """Parse and range-check a single media_keep_off value for nvdec (0..31) or nvjpg_ofa (0|1)."""
    if group == "nvdec":
        if isinstance(raw, int) and not isinstance(raw, bool):
            if 0 <= raw <= 0x1F:
                return raw
            raise ValueError("--media-keep-off-nvdec out of range: %r (want 0..31)" % (raw,))
        try:
            return vb.nvdec_keep_off_type(str(raw))
        except argparse.ArgumentTypeError as e:
            raise ValueError(str(e))
    if group == "nvjpg_ofa":
        if isinstance(raw, int) and not isinstance(raw, bool):
            if raw in (0, 1):
                return raw
            raise ValueError("--media-keep-off-nvjpg-ofa out of range: %r (want 0 or 1)" % (raw,))
        try:
            return vb.nvjpg_ofa_keep_off_type(str(raw))
        except argparse.ArgumentTypeError as e:
            raise ValueError(str(e))
    raise ValueError("unknown media_keep_off group: %r" % (group,))


def normalize_media_keep_off(media_keep_off: dict | None, selected_groups) -> dict | None:
    """Validate media_keep_off dict against selected groups; returns clean dict or None if no media groups."""
    sel = set(selected_groups or ())
    media_sel = [g for g in MEDIA_GROUPS if g in sel]
    raw = {} if media_keep_off is None else dict(media_keep_off)
    present = {k: v for k, v in raw.items() if v is not None}
    bad_keys = sorted(set(present) - set(MEDIA_GROUPS))
    if bad_keys:
        raise ValueError("unknown media_keep_off key(s): %s" % ", ".join(bad_keys))
    stray = sorted(set(present) - set(media_sel))
    if stray:
        raise ValueError("media_keep_off provided for unselected group(s): %s" % ", ".join(stray))
    if not media_sel:
        return None
    out = {}
    for g in media_sel:
        if g not in present:
            if g == "nvdec":
                raise ValueError(
                    "nvdec defect state cannot be read before burning; pass --media-keep-off-nvdec <0..31> "
                    "from a volatile functional sweep"
                )
            raise ValueError(
                "nvjpg_ofa defect state cannot be read before burning; pass --media-keep-off-nvjpg-ofa <0|1> "
                "from a volatile functional sweep"
            )
        out[g] = parse_media_keep_off_value(g, present[g])
    return out


def validate_media_sweep_file(media_sweep_path: str | None, selected_groups,
                              media_keep_off: dict | None = None,
                              expected_die_id: str | None = None,
                              expected_snap_sha256: str | None = None,
                              expected_snap_utc=None) -> tuple[str | None, dict | None]:
    """Validate optional ga100-media-sweep-v1 JSON path via shared ffcheck.validate_media_sweep_obj.
    Returns (abs_path_or_None, sweep_info_or_None); raises ValueError on missing, stray, or mismatched sweep."""
    sel = set(selected_groups or ())
    media_sel = [g for g in MEDIA_GROUPS if g in sel]
    raw_path = (media_sweep_path or "").strip()
    if not media_sel:
        if raw_path:
            raise ValueError("--media-sweep was passed, but neither nvdec nor nvjpg_ofa is selected")
        return None, None
    if not raw_path:
        raise ValueError(
            "media group(s) (%s) require --media-sweep <file> (ga100-media-sweep-v1 JSON from a volatile functional sweep)"
            % ", ".join(media_sel)
        )
    abs_path = os.path.abspath(os.path.expanduser(raw_path))
    try:
        obj, sha, _raw = fc.load_json_sha(abs_path)
    except (OSError, ValueError) as e:
        raise ValueError("--media-sweep: %s" % e)
    mko_valid = None
    if isinstance(media_keep_off, dict):
        mko_valid = {g: media_keep_off[g] for g in media_sel if media_keep_off.get(g) is not None} or None
    errs, info = fc.validate_media_sweep_obj(
        obj, media_sel,
        is_plan_entry=False,
        file_sha256=sha,
        mko_valid=mko_valid,
        expected_die_id=expected_die_id,
        expected_snap_sha256=expected_snap_sha256,
        expected_snap_utc=expected_snap_utc,
        sweep_path=abs_path,
    )
    if errs or info is None:
        raise ValueError("--media-sweep: %s" % (errs[0] if errs else "invalid media sweep"))
    return abs_path, info


# Complete GA100 CMP 170HX 8 GB fuse catalog (coordinates from docs/FUSES.md).
# Green core items (compute, memory, pcie) default ON; green opt-in items (sys_pipe, nvdec, nvjpg_ofa)
# default OFF and require live snapshot registers plus --allow-group at burn time.
# Red items are decoded read-only from the 512-row FF replay and cannot be burned.
FUSE_CATALOG = (
    {
        "key": "compute",
        "label": "Compute / SM Unlock",
        "tier": "green",
        "burnable": True,
        "opt_in": False,
        "default_on": True,
        "coords": "chain 1 blk 8, 11-17 (GPC/TPC/PES)",
        "detail": "Targets each floorsweep field defective word; GPC block 8 burned last.",
        "lock_reason": "",
    },
    {
        "key": "memory",
        "label": "Memory / 80 GB HBM Unlock",
        "tier": "green",
        "burnable": True,
        "opt_in": False,
        "default_on": True,
        "coords": "chain 1 blk 5-8, 19-21 (FBIO/FBPA/ROP/FBP)",
        "detail": "Expands 8/12 FBPs (64 GB) to 10/12 FBPs (80 GB) with pair-expand check; FBP burned last.",
        "lock_reason": "",
    },
    {
        "key": "pcie",
        "label": "PCIe Gen3 / Gen4 Unlock",
        "tier": "green",
        "burnable": True,
        "opt_in": False,
        "default_on": True,
        "coords": "chain 2 blk 39 bit 9, blk 47 bit 3, blk 49 bits 6-7",
        "detail": "Clears the 4 PCIe Gen3/Gen4 disable bits (preserves all other MAGIC_BITS_D bits).",
        "lock_reason": "",
    },
    {
        "key": "sys_pipe",
        "label": "MIG / SYS_PIPE Unlock",
        "tier": "green",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 1 blk 23 bits 4-11 (OPT_SYS_PIPE_DISABLE 0x8203A4)",
        "detail": "Opt-in (OFF by default; separate post-Green pass): enables GR1-GR7 MIG slices; target = OPT_SYS_PIPE_DEFECTIVE 0x8203AC (never OR GPC_DISABLE; primary SYS_PIPE 0 stays enabled unless defective); requires --ext snapshot + --allow-group sys_pipe.",
        "lock_reason": "",
    },
    {
        "key": "nvdec",
        "label": "NVDEC Video Decode (5x)",
        "tier": "green",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 1 blk 8 bits 11-15 (OPT_NVDEC_DISABLE 0x820378)",
        "detail": "Opt-in (OFF by default; separate post-Green pass): defect state cannot be read before burning; requires --media-sweep (ga100-media-sweep-v1) + media_keep_off mask (shares blk 8; --ext + --allow-group nvdec).",
        "lock_reason": "",
    },
    {
        "key": "nvjpg_ofa",
        "label": "NVJPG + OFA Media Pair",
        "tier": "green",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 1 blk 9 bit 2 + blk 23 bit 3 (0x820370 / 0x8202D8)",
        "detail": "Opt-in (OFF by default; separate post-Green pass): defect state cannot be read before burning; requires --media-sweep (ga100-media-sweep-v1) + media_keep_off (0=enable pair, 1=keep off; --ext + --allow-group nvjpg_ofa).",
        "lock_reason": "",
    },
    {
        "key": "nvlink",
        "label": "NVLink Enable",
        "tier": "red",
        "burnable": False,
        "opt_in": False,
        "default_on": False,
        "coords": "chain 1 blk 23 bits 0-2 (OPT_NVLINK_DISABLE 0x820684)",
        "detail": "3 NVLink disable bits in block 23.",
        "lock_reason": "Not offered: lab volatile test cleared NVLink disable and got no NVLink; burning it wastes a row in block 23.",
    },
    {
        "key": "a100_magic",
        "label": "A100 PCIE_MAGIC_BITS_D Full Word",
        "tier": "red",
        "burnable": False,
        "opt_in": False,
        "default_on": False,
        "coords": "chain 2 bits 730-761 (blk 45 bits 10-15, blk 46, blk 47 bits 0-9; OPT_PCIE_MAGIC_BITS_D 0x820520)",
        "detail": "Full A100 community magic word across blocks 45-47.",
        "lock_reason": "Not offered: untested by the lab; lab Green PCIe unlock clears only bit 25 (pcie_magic_gen4_dis).",
    },
    {
        "key": "a100_devid",
        "label": "A100 PCIe DevID (0x20B5 / 0x20F1)",
        "tier": "red",
        "burnable": False,
        "opt_in": False,
        "default_on": False,
        "coords": "chain 2 blk 37-39 (OPT_PCIE_DEVIDA 0x8204D8 / DEVIDB 0x82056C)",
        "detail": "Changes PCI Device ID from 0x20C2 (CMP 170HX) to 0x20B5 (A100 80GB) or 0x20F1 (40GB).",
        "lock_reason": "Not offered: NO-POST on CMP VBIOS without A100 VBIOS + 64-bit BAR; tools match 10de:20c2 so recovery is blocked.",
    },
)
FUSE_BY_KEY = {item["key"]: item for item in FUSE_CATALOG}

RED_FUSE_CATALOG = (
    {
        "key": "speed_select",
        "label": "Native Compute Speed Selects",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 2 blk 78-79 (C2/O78-79; preserves die upper byte O79[15:8])",
        "detail": "Red FF opt-in: clears CMP speed-select cap (O78=0x0000, O79&=0xFF00); required before A100 DevID.",
        "lock_reason": "",
    },
    {
        "key": "reconfig",
        "label": "Native 4-SM RECONFIG Clear",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 1 blk 24-28 (OPT_TPC_GPC0..7_RECONFIG)",
        "detail": "Red FF opt-in: clears every non-zero RECONFIG block dynamically; required before A100 DevID.",
        "lock_reason": "",
    },
    {
        "key": "nvlink",
        "label": "NVLink Enable",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 1 blk 23 bits 0-2 (OPT_NVLINK_DISABLE 0x820684)",
        "detail": "Red FF opt-in: clears OPT_NVLINK_DISABLE (requires NVLink bridge + U11 mod on 8 GB cards; skip for standalone PCIe).",
        "lock_reason": "",
    },
    {
        "key": "a100_devid",
        "label": "A100 PCIe DevID (0x20B5/0x20F5)",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "chain 2 blk 37-38 (OPT_PCIE_DEVIDA / DEVIDB)",
        "detail": "Red FF opt-in: rebrands 0x20C2 -> 0x20B5 (or rollback 0x20B5 -> 0x20C2); requires A100 preflight + >=12 FF rows free.",
        "lock_reason": "",
    },
    {
        "key": "col_fp64",
        "label": "Column: FP64 Control Undo",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "column rows 6/7 bit 27 (delta 0x08000000, 0 FF rows)",
        "detail": "Red one-shot column fuse: sets OPT_SM_SPEED_SELECT_DP_CONTROL bit 27 (delta-only write, irreversible).",
        "lock_reason": "",
    },
    {
        "key": "col_ecc",
        "label": "Column: Native HBM ECC Enable",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "column rows 6/7 bit 28 (OPT_ECC_EN, delta 0x10000000, 0 FF rows)",
        "detail": "Red one-shot column fuse: enables hardware ECC (refuses if bit 29 kill bit is set; delta-only, irreversible).",
        "lock_reason": "",
    },
    {
        "key": "col_row_remap",
        "label": "Column: HBM Row Remapper Enable",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "column rows 48/49 bit 5 (OPT_ROW_REMAPPER_EN, delta 0x00000020, 0 FF rows)",
        "detail": "Red one-shot column fuse: sets bit 5 per row independently (requires OPT_ECC_EN; refused if r6/r7 bit 29 kill bit is set; delta-only, irreversible).",
        "lock_reason": "",
    },
    {
        "key": "col_opengl",
        "label": "Column: OpenGL Enable",
        "tier": "red",
        "burnable": True,
        "opt_in": True,
        "default_on": False,
        "coords": "column rows 6/7 bit 18 (OPT_OPENGL_EN, delta 0x00040000, 0 FF rows)",
        "detail": "Red one-shot column fuse: sets OPT_OPENGL_EN bit 18 (delta-only write, irreversible).",
        "lock_reason": "",
    },
)
RED_FUSE_BY_KEY = {item["key"]: item for item in RED_FUSE_CATALOG}


def _fsync_dir(parent: str) -> None:
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _write_private_bytes(path: str, data: bytes, mode: int = 0o600) -> str:
    parent = os.path.abspath(os.path.dirname(path) or ".")
    old = os.umask(0o077)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = None
        fd = None
        for attempt in range(16):
            cand = "%s.tmp.%d.%d" % (path, os.getpid(), time.time_ns() + attempt)
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
                tmp = cand
                break
            except FileExistsError:
                if attempt == 15:
                    raise
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            os.chmod(path, mode)
        except BaseException:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            raise
        _fsync_dir(parent)
    finally:
        os.umask(old)
    return path


_CORRUPT_BURNSTATE = {"armed_boot_id": "__corrupt__", "reason": "unreadable burnstate file"}
_SIDECAR_QUARANTINE_NOTE = (
    "; that [C] quarantines an unreadable or unsupported media-owed/retired sidecar of this bench "
    "(renamed <name>.corrupt-<utc>, kept) and records conservative owed state in its place"
)
_CORRUPT_REFUSAL_MSG = (
    "REFUSED: burnstate file is unreadable/corrupt; cold-cycle via Stage 7 [C] or ./cimp cycle "
    "(preserves/sets verify_required until Stage 7 [V] or clear-verify); never delete bench-burnstate.json by hand"
) + _SIDECAR_QUARANTINE_NOTE


def _format_corrupt_refusal(corrupt_paths: list[str] | tuple[str, ...] | None = None) -> str:
    paths = [str(x) for x in (corrupt_paths or ()) if x]
    if not paths:
        return _CORRUPT_REFUSAL_MSG
    return (
        "REFUSED: burnstate file is unreadable/corrupt (%s); cold-cycle via Stage 7 [C] or ./cimp cycle "
        "(preserves/sets verify_required until Stage 7 [V] or clear-verify); never delete bench-burnstate.json by hand"
        % ", ".join(paths)
    ) + _SIDECAR_QUARANTINE_NOTE


def _is_sidecar_name(path: str) -> bool:
    """True for a media-owed or retired sidecar file name (never a *-burnstate.json gate file of a bench)."""
    bn = os.path.basename(str(path or ""))
    if bn in ("burnstate.retired.json", "retired-burnstate.json", "burnstate.media-owed.json"):
        return True
    return bool(re.fullmatch(r"(?:retired|media-owed)-[A-Za-z0-9._-]+\.json", bn))


def _format_source_suffix(sources: list[str] | tuple[str, ...] | None = None) -> str:
    items = [str(x) for x in (sources or ()) if x]
    if not items:
        return ""
    return " [source: %s]" % ", ".join(items)


BURNSTATE_FORMAT_VERSION = 2
_BENCH_ID_RE = re.compile(r"[A-Za-z0-9._:@-]{1,128}", re.ASCII)
_SENTINEL_ARMED = ("__corrupt__", "__conflict__", "__unsupported_format__")
_EXTENDED_OWED_KEYS = ("media_functional_owed", "partial_pending")
_KNOWN_BURNSTATE_KEYS = frozenset({
    "armed_boot_id", "armed_live_macs", "acked_burn_boot_ids", "bench_addr",
    "bench_endpoints", "bench_hka", "bench_host", "bench_id", "bench_key",
    "bench_mac", "bench_port", "burnstate_format", "card", "cycled_boot_id",
    "die_id_sha256", "fresh_cold_captures", "ipmi_host", "jump_host",
    "last_burn_boot_id", "last_burn_card", "last_burn_by_card",
    "prev_last_burn_boot_id", "prev_last_burn_card",
    "last_suspect_ack_at", "last_verified_after_boot_id", "last_verified_at",
    "last_verified_burn_boot_id", "last_verified_by_card", "last_verified_card",
    "last_verified_sync_at", "legacy_unscoped_verified_at", "writer_stamp",
    "last_verified_plan_sha256", "last_verified_rc",
    "last_verify_boot_id", "last_verify_card", "last_verify_detail",
    "last_verify_dsov", "last_verify_plan_sha256", "last_verify_rc",
    "last_media_ack_at", "last_verify_snapshot_sha256", "last_verify_ts",
    "live_macs", "mac_set", "media_functional_owed", "partial_pending",
    "plan_path", "plan_sha256", "reason", "rebound_at", "rebound_by_profile",
    "replan_required", "resolved_bench_id", "retired_entries",
    "retired_plan_shas", "retired_snapshot_canonical_shas",
    "retired_snapshot_raw_shas", "snapshot_canonical_sha256", "snapshot_path",
    "snapshot_sha256", "source_profile", "suspect", "suspect_list", "ts",
    "verify_required", "verify_required_list", "write_token",
})

_LOCK_REG_MUTEX = threading.RLock()
_HELD_LOCK_DEPTH: dict[str, int] = {}
_HELD_LOCK_FDS: dict[str, int] = {}
_HELD_PATH_RLOCKS: dict[str, threading.RLock] = {}
_EXTERNAL_HELD_FDS: dict[str, set[tuple[int, int, int]]] = {}


def _record_has_extended_state(d: dict) -> list[str]:
    """Return list of non-empty extended-branch state keys present in a burnstate dict."""
    if not isinstance(d, dict):
        return []
    found: list[str] = []
    for k in _EXTENDED_OWED_KEYS:
        val = d.get(k)
        if val:
            found.append(k)
    return found


def _preserve_unknown_keys(dst: dict, *sources: dict) -> dict:
    """Copy/merge unknown top-level keys (such as media_functional_owed / partial_pending) from sources into dst."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        for k, v in src.items():
            ks = str(k)
            if ks.startswith("_") or ks in _KNOWN_BURNSTATE_KEYS:
                continue
            if ks not in dst or not dst[ks]:
                if isinstance(v, dict):
                    dst[ks] = dict(v)
                elif isinstance(v, list):
                    dst[ks] = [dict(x) if isinstance(x, dict) else x for x in v]
                else:
                    dst[ks] = v
            elif isinstance(dst[ks], list) and isinstance(v, list):
                seen = {json.dumps(x, sort_keys=True, default=str) for x in dst[ks]}
                merged_list = list(dst[ks])
                for item in v:
                    sig = json.dumps(item, sort_keys=True, default=str)
                    if sig not in seen:
                        seen.add(sig)
                        merged_list.append(dict(item) if isinstance(item, dict) else item)
                dst[ks] = merged_list
            elif isinstance(dst[ks], dict) and isinstance(v, dict):
                merged_dict = dict(dst[ks])
                for mk, mv in v.items():
                    if mk not in merged_dict or not merged_dict[mk]:
                        merged_dict[mk] = mv
                dst[ks] = merged_dict
    return dst




def _compute_writer_stamp(d: dict) -> dict:
    """Snapshot the fields older builds rewrite so any foreign/older writer is detected on next read."""
    return {
        "v": 1,
        "ts": str(d.get("ts") or "").strip(),
        "armed_boot_id": str(d.get("armed_boot_id") or "").strip(),
        "cycled_boot_id": str(d.get("cycled_boot_id") or "").strip(),
        "last_verified_at": str(d.get("last_verified_at") or "").strip(),
        "last_verified_rc": d.get("last_verified_rc"),
        "card": str(d.get("card") or "").strip(),
    }


def _max_iso(cands) -> str:
    best = ""
    for c in cands:
        s_val = str(c or "").strip()
        if s_val and (not best or _ts_after(s_val, best)):
            best = s_val
    return best


def _bump_iso_after(ts_now: str, floor_ts: str) -> str:
    """Return an ISO-8601 UTC timestamp guaranteed strictly greater than floor_ts (immune to backward clock skew)."""
    cur = str(ts_now or "").strip()
    flr = str(floor_ts or "").strip()
    if not flr:
        return cur or _utc_now_iso()
    if cur and _ts_after(cur, flr):
        return cur
    dt = _parse_utc_iso(flr)
    if dt is not None:
        try:
            return (dt + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except OverflowError:
            return flr + "1"
    return flr + "1"


_RUNTIME_MERGED_TOKEN = os.urandom(16).hex()


def _extract_card_binding_maps(src: dict) -> tuple[dict[str, dict], dict[str, dict], str]:
    """Extract per-card last_burn and last_verified maps plus legacy unscoped verified watermark from a burnstate dict."""
    lb_map: dict[str, dict] = {}
    lv_map: dict[str, dict] = {}
    unscoped_vat = ""
    if not isinstance(src, dict):
        return lb_map, lv_map, unscoped_vat

    raw_lb = src.get("last_burn_by_card")
    if isinstance(raw_lb, dict):
        for k, v in raw_lb.items():
            ck = str(k or "").strip()
            if ck and isinstance(v, dict):
                bid = str(v.get("boot_id") or "").strip()
                if bid:
                    ent = {
                        "boot_id": bid,
                        "plan_sha256": str(v.get("plan_sha256") or "").strip().lower(),
                        "ts": str(v.get("ts") or "").strip(),
                    }
                    pbid = str(v.get("prev_boot_id") or "").strip()
                    if pbid:
                        ent["prev_boot_id"] = pbid
                        ent["prev_plan_sha256"] = str(v.get("prev_plan_sha256") or "").strip().lower()
                        ent["prev_ts"] = str(v.get("prev_ts") or "").strip()
                    lb_map[ck] = ent

    raw_lv = src.get("last_verified_by_card")
    if isinstance(raw_lv, dict):
        for k, v in raw_lv.items():
            ck = str(k or "").strip()
            if ck and isinstance(v, dict):
                at = str(v.get("at") or "").strip()
                vbb = str(v.get("burn_boot_id") or "").strip()
                vps = str(v.get("plan_sha256") or "").strip().lower()
                vab = str(v.get("after_boot_id") or "").strip()
                if at or vbb or vps or vab:
                    lv_map[ck] = {
                        "at": at,
                        "burn_boot_id": vbb,
                        "plan_sha256": vps,
                        "after_boot_id": vab,
                    }

    unscoped_vat = str(src.get("legacy_unscoped_verified_at") or "").strip()

    # Fold legacy single-slot fields (including older builds that do not write per-card maps)
    d_ts = str(src.get("ts") or "").strip()
    d_reason = str(src.get("reason") or "").strip()
    d_armed = str(src.get("armed_boot_id") or "").strip()
    d_card = str(src.get("card") or "").strip()
    d_psha = str(src.get("plan_sha256") or "").strip().lower()
    if d_armed and d_armed not in _SENTINEL_ARMED and d_reason in ("", "burn"):
        arm_c = d_card or str(src.get("last_burn_card") or "").strip()
        if arm_c:
            cur_e = lb_map.get(arm_c)
            if cur_e is None or (d_ts >= str(cur_e.get("ts") or "")):
                new_e = {"boot_id": d_armed, "plan_sha256": d_psha, "ts": d_ts}
                if cur_e and cur_e.get("boot_id") == d_armed and cur_e.get("prev_boot_id"):
                    new_e["prev_boot_id"] = cur_e["prev_boot_id"]
                    new_e["prev_plan_sha256"] = cur_e.get("prev_plan_sha256", "")
                    new_e["prev_ts"] = cur_e.get("prev_ts", "")
                lb_map[arm_c] = new_e

    top_lbb = str(src.get("last_burn_boot_id") or "").strip()
    top_lbc = str(src.get("last_burn_card") or d_card or "").strip()
    if top_lbb:
        if top_lbc:
            cur_e = lb_map.get(top_lbc)
            if cur_e is None or (d_ts and d_ts > str(cur_e.get("ts") or "")):
                new_e = {
                    "boot_id": top_lbb,
                    "plan_sha256": d_psha if d_reason != "burn-refused" else "",
                    "ts": d_ts,
                }
                p_top = str(src.get("prev_last_burn_boot_id") or "").strip()
                p_top_c = str(src.get("prev_last_burn_card") or "").strip()
                if p_top and (not p_top_c or p_top_c == top_lbc):
                    new_e["prev_boot_id"] = p_top
                    new_e["prev_plan_sha256"] = ""
                    new_e["prev_ts"] = ""
                lb_map[top_lbc] = new_e

    top_lvat = str(src.get("last_verified_at") or "").strip()
    top_lvbb = str(src.get("last_verified_burn_boot_id") or "").strip()
    top_lvps = str(src.get("last_verified_plan_sha256") or "").strip().lower()
    top_lvab = str(src.get("last_verified_after_boot_id") or "").strip()
    top_lvc = str(src.get("last_verified_card") or "").strip()
    sync_at = str(src.get("last_verified_sync_at") or "").strip()
    has_raw_lv = isinstance(raw_lv, dict) and bool(raw_lv)
    has_raw_lb = isinstance(raw_lb, dict) and bool(raw_lb)

    # Evaluate foreign-writer detection on raw on-disk dicts only; an in-memory dict returned by
    # load_burnstate already ran this check across every raw source file and carries its merged maps/watermark.
    already_evaluated = src.get("_maps_merged_from_disk") == _RUNTIME_MERGED_TOKEN
    rebound_at = str(src.get("rebound_at") or "").strip()
    has_rebound = bool(rebound_at or str(src.get("rebound_by_profile") or "").strip())

    # Writer-stamp detection: older builds preserve unknown key "writer_stamp" verbatim while
    # rewriting ts/armed_boot_id/cycled_boot_id/last_verified_at/last_verified_rc/card.
    # Pre-stamp builds that wrote per-card maps, last_verified_sync_at, or an unstamped rebind
    # without writer_stamp are also treated as foreign writes so mixed-version upgrades fail closed.
    ws_stamp = src.get("writer_stamp")
    foreign_write = False
    if not already_evaluated:
        if isinstance(ws_stamp, dict):
            if ws_stamp != _compute_writer_stamp(src):
                foreign_write = True
        elif ws_stamp is not None:
            foreign_write = True
        elif has_raw_lv or has_raw_lb or bool(sync_at) or has_rebound:
            foreign_write = True

    if foreign_write:
        cands = [
            unscoped_vat,
            top_lvat,
            sync_at,
            d_ts,
            rebound_at,
            str(ws_stamp.get("ts") or "").strip() if isinstance(ws_stamp, dict) else "",
            str(ws_stamp.get("last_verified_at") or "").strip() if isinstance(ws_stamp, dict) else "",
        ]
        cands.extend(str(v.get("at") or "").strip() for v in lv_map.values())
        best_wm = _max_iso(cands) or _utc_now_iso()
        if _ts_after(best_wm, unscoped_vat):
            unscoped_vat = best_wm
    elif (not already_evaluated) and (top_lvat or top_lvbb or top_lvps or top_lvab):
        # Fold single-slot last_verified_* into top_lvc ONLY when sync_at matches top_lvat (written
        # together by this build) or on a pre-map legacy file with no raw last_verified_by_card and no sync_at.
        synced_top = bool(top_lvc) and (
            (bool(sync_at) and sync_at == top_lvat)
            or (not has_raw_lv and not sync_at)
        )
        if synced_top:
            cur_v = lv_map.get(top_lvc)
            if cur_v is None or (top_lvat and top_lvat > str(cur_v.get("at") or "")):
                lv_map[top_lvc] = {
                    "at": top_lvat,
                    "burn_boot_id": top_lvbb,
                    "plan_sha256": top_lvps,
                    "after_boot_id": top_lvab,
                }
        elif top_lvat:
            matched_existing = any(str(v.get("at") or "") == top_lvat for v in lv_map.values())
            if not matched_existing:
                # Clock-skew-safe watermark: max(foreign last_verified_at, sync_at, existing map timestamps)
                cands_u = [unscoped_vat, top_lvat, sync_at]
                cands_u.extend(str(v.get("at") or "").strip() for v in lv_map.values())
                best_u = _max_iso(cands_u)
                if best_u and _ts_after(best_u, unscoped_vat):
                    unscoped_vat = best_u

    return lb_map, lv_map, unscoped_vat


def _merge_card_binding_maps(dst: dict, *sources: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    """Merge per-card last_burn and last_verified maps from sources into dst, keeping newest per card."""
    lb_all: dict[str, dict] = {}
    lv_all: dict[str, dict] = {}
    max_uvat = ""
    for src in (sources if sources else (dst,)):
        if not isinstance(src, dict):
            continue
        lb_m, lv_m, uvat = _extract_card_binding_maps(src)
        for ck, ent in lb_m.items():
            prev = lb_all.get(ck)
            if prev is None:
                lb_all[ck] = dict(ent)
            else:
                e_ts = str(ent.get("ts") or "")
                p_ts = str(prev.get("ts") or "")
                if e_ts > p_ts or (e_ts == p_ts and ent.get("boot_id") != prev.get("boot_id") and not prev.get("boot_id")):
                    lb_all[ck] = dict(ent)
                elif e_ts == p_ts and ent.get("boot_id") == prev.get("boot_id"):
                    merged = dict(prev)
                    if ent.get("plan_sha256") and not merged.get("plan_sha256"):
                        merged["plan_sha256"] = ent["plan_sha256"]
                    if ent.get("prev_boot_id") and not merged.get("prev_boot_id"):
                        merged["prev_boot_id"] = ent["prev_boot_id"]
                        merged["prev_plan_sha256"] = ent.get("prev_plan_sha256", "")
                        merged["prev_ts"] = ent.get("prev_ts", "")
                    lb_all[ck] = merged
        for ck, ent in lv_m.items():
            prev = lv_all.get(ck)
            if prev is None:
                lv_all[ck] = dict(ent)
            else:
                e_at = str(ent.get("at") or "")
                p_at = str(prev.get("at") or "")
                if e_at > p_at or (e_at == p_at and not prev.get("burn_boot_id") and ent.get("burn_boot_id")):
                    lv_all[ck] = dict(ent)
        if uvat and _ts_after(uvat, max_uvat):
            max_uvat = uvat

    if lb_all:
        dst["last_burn_by_card"] = lb_all
    else:
        dst.pop("last_burn_by_card", None)
    if lv_all:
        dst["last_verified_by_card"] = lv_all
    else:
        dst.pop("last_verified_by_card", None)
    if max_uvat:
        dst["legacy_unscoped_verified_at"] = max_uvat
    dst.pop("legacy_unscoped_burn_ts", None)
    return lb_all, lv_all


def _card_has_abandoned_or_retired_history(bs: dict, card_lbl: str, *, die_id: str = "") -> bool:
    """Return True if bs carries retired/suspect/replan/acked burn history for card_lbl."""
    if not isinstance(bs, dict):
        return False
    want_c = (card_lbl or "").strip()
    want_d = (die_id or "").strip().lower()
    for ent in _extract_retired_entries(bs):
        ec = str(ent.get("card") or "").strip()
        ed = str(ent.get("die_id_sha256") or "").strip().lower()
        if (want_c and ec == want_c) or (want_d and ed and ed == want_d) or (not ec and not ed):
            return True
    for rp in _extract_replan_list(bs):
        rc = str(rp.get("card") or "").strip()
        rd = str(rp.get("die_id_sha256") or "").strip().lower()
        if (want_c and rc == want_c) or (want_d and rd and rd == want_d) or (not rc and not rd):
            return True
    for sp_e in _extract_susp_list(bs):
        sc_e = str(sp_e.get("card") or "").strip()
        if (want_c and sc_e == want_c) or not sc_e:
            return True
    return False

def _format_extended_state_refusal(detail: str = "") -> str:
    extra = (" (%s)" % detail.strip()) if (detail or "").strip() else ""
    return (
        "REFUSED: extended burnstate state (media_functional_owed / partial_pending) present%s; "
        "use the extended CiMP build to resolve it" % extra
    )


def _format_unidentified_owed_refusal(records: list[dict], profile: str = "") -> str:
    prof = (profile or "").strip() or "<profile>"
    parts: list[str] = []
    src_profs: list[str] = []
    for rec in records or []:
        src = str(rec.get("source") or rec.get("path") or "unknown")
        sp = str(rec.get("profile") or "").strip()
        if sp and sp not in src_profs:
            src_profs.append(sp)
        summ = rec.get("summary") or {}
        tags: list[str] = []
        if summ.get("corrupt"):
            tags.append("corrupt")
        if summ.get("armed_boot_id"):
            tags.append("armed=%s" % str(summ["armed_boot_id"])[:12])
        if summ.get("verify_required"):
            tags.append("verify_required=%d" % int(summ["verify_required"]))
        if summ.get("suspect"):
            tags.append("suspect=%d" % int(summ["suspect"]))
        if summ.get("replan_required"):
            tags.append("replan_required=%d" % int(summ["replan_required"]))
        if summ.get("extended"):
            tags.append("extended=%s" % ",".join(summ["extended"]))
        detail = ", ".join(tags) or "owed"
        parts.append("%s (%s: %s)" % (src, rec.get("path") or "", detail))
    set_hint_prof = src_profs[0] if src_profs else "<src-profile>"
    return (
        "REFUSED: unidentified owed burnstate record(s) with no NIC MAC stamp: %s; "
        "if they belong to profile %s's own bench, set its NIC with `./cimp --profile %s config --set bench_mac=<mac>` "
        "and pass one live gate there (`./cimp --profile %s burn status --card <label>` stamps them with that bench's "
        "live NICs); if they belong to this bench, absorb them with owner-only `./cimp burnstate rebind --profile %s` "
        "(stamps this bench's NICs under the bench lock)"
        % ("; ".join(parts), set_hint_prof, set_hint_prof, set_hint_prof, prof)
    )


def _format_unsupported_format_refusal(detail: str = "", paths: list[str] | tuple[str, ...] | None = None) -> str:
    msg = (detail or "").strip()
    if not msg:
        ps = ", ".join(str(p) for p in (paths or ()) if p)
        msg = "unsupported burnstate_format%s (this build supports format <= %d)" % (
            (" in %s" % ps) if ps else "", BURNSTATE_FORMAT_VERSION,
        )
    ps_l = [str(p) for p in (paths or ()) if p]
    if ps_l and all(_is_sidecar_name(p) for p in ps_l):
        return (
            "REFUSED: %s; upgrade cimp, or cold-cycle via Stage 7 [C] or ./cimp cycle, which quarantines the "
            "sidecar (renamed <name>.corrupt-<utc>, kept) and records conservative owed state "
            "(never delete burnstate files by hand)" % msg
        )
    return "REFUSED: %s; upgrade cimp before touching this bench (never delete burnstate files by hand)" % msg


def _check_burnstate_format(d: dict, path: str) -> str:
    """Return empty string if burnstate_format is absent or valid (1..BURNSTATE_FORMAT_VERSION); else error detail."""
    if "burnstate_format" not in d or d["burnstate_format"] is None:
        return ""
    fmt = d["burnstate_format"]
    if isinstance(fmt, bool) or not isinstance(fmt, int) or fmt < 1 or fmt > BURNSTATE_FORMAT_VERSION:
        return "unsupported burnstate_format %r in %s (this build supports format <= %d)" % (
            fmt, path, BURNSTATE_FORMAT_VERSION,
        )
    return ""


ONE_PROFILE_PHRASE = "one profile per physical bench"


def split_nic_exit(cur_prof: str, other_prof: str, cur_macs) -> str:
    """Working owner exit for two profiles that name different NICs of one physical bench (rebind cannot merge them).

    Only the clear-identity exit is offered: pointing the other profile at a NIC this profile names still leaves two
    profiles on one physical bench, which the one-profile rule refuses as well. cur_macs is kept for callers."""
    del cur_macs
    return (
        "%s: run this bench as profile %s only, and clear the stray profile with "
        "`./cimp --profile %s config --unset bench_mac --unset wol_mac --unset bench_id` "
        "(point it at its own bench only once nothing is owed here)"
        % (ONE_PROFILE_PHRASE, cur_prof, other_prof)
    )


class BenchIdentityConflictError(RuntimeError):
    """Raised when bench profiles or owing burnstate files have conflicting physical bench identities."""

    def __init__(self, detail: str, *, profiles: list[str] | None = None,
                 files: list[str] | None = None, profile: str = ""):
        self.profiles = list(profiles or [])
        self.files = list(files or [])
        self.detail = str(detail or "conflicting bench profiles")
        self.profile = str(profile or "").strip()
        self.rebind_cmd = (
            "./cimp burnstate rebind --profile %s" % self.profile
            if self.profile else "./cimp burnstate rebind --profile <profile>"
        )
        if ONE_PROFILE_PHRASE in self.detail:
            recovery = "rebind does not merge two profiles of one bench; for any other conflict listed: %s" % self.rebind_cmd
        else:
            recovery = self.rebind_cmd
        super().__init__(
            "REFUSED: bench identity conflict: %s (owner-only recovery: %s)"
            % (self.detail, recovery)
        )


def _format_conflict_refusal(detail: str, profile: str = "") -> str:
    rebind = (
        "./cimp burnstate rebind --profile %s" % profile
        if (profile or "").strip() else "./cimp burnstate rebind --profile <profile>"
    )
    return "REFUSED: bench identity conflict: %s (owner-only recovery: %s)" % (
        detail or "conflicting bench profiles", rebind,
    )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_utc_iso(ts: str) -> datetime | None:
    s = str(ts or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _ts_after(ts_a: str, ts_b: str) -> bool:
    """Return True if ISO-8601 UTC timestamp ts_a is strictly later than ts_b."""
    a_s, b_s = str(ts_a or "").strip(), str(ts_b or "").strip()
    if not a_s:
        return False
    if not b_s:
        return True
    da, db = _parse_utc_iso(a_s), _parse_utc_iso(b_s)
    if da is not None and db is not None:
        return da > db
    return a_s > b_s


def canonical_snapshot_sha256(snap_obj_or_path) -> str:
    """Hash canonical JSON of (rows[0..511], regs, sku) so formatting/key-order/timestamp edits match identically."""
    if not snap_obj_or_path:
        return ""
    if isinstance(snap_obj_or_path, (str, os.PathLike)):
        p = str(snap_obj_or_path).strip()
        if not p or not os.path.isfile(p):
            return ""
        try:
            with open(p, encoding="utf-8") as fh:
                obj = json.load(fh)
        except (OSError, ValueError):
            return ""
    elif isinstance(snap_obj_or_path, dict):
        obj = snap_obj_or_path
    else:
        return ""
    if not isinstance(obj, dict):
        return ""

    raw_rows = obj.get("rows")
    rows_norm: list[int] = []
    if isinstance(raw_rows, list) and len(raw_rows) == fc.N_ROWS:
        try:
            rows_norm = [fc.u32(v, "rows[%d]" % i) for i, v in enumerate(raw_rows)]
        except ValueError:
            return ""
    elif isinstance(raw_rows, dict) and len(raw_rows) == fc.N_ROWS:
        try:
            rows_norm = [fc.u32(raw_rows[i], "rows[%d]" % i) for i in range(fc.N_ROWS)]
        except (KeyError, ValueError):
            return ""
    else:
        return ""

    raw_regs = obj.get("regs")
    if not isinstance(raw_regs, dict):
        return ""
    regs_norm: dict[str, int] = {}
    try:
        for k in sorted(raw_regs.keys()):
            regs_norm[str(k)] = fc.u32(raw_regs[k], "regs." + str(k))
    except ValueError:
        return ""

    sku_val = str(obj.get("sku") or "").strip().lower()
    if not sku_val:
        ident = obj.get("identity") or {}
        if isinstance(ident, dict):
            try:
                vnd = fc.u32(ident.get("vendor", "0x0"), "identity.vendor")
                dev = fc.u32(ident.get("device", "0x0"), "identity.device")
                if vnd or dev:
                    sku_val = "%#06x:%#06x" % (vnd, dev)
            except ValueError:
                sku_val = ""

    canon = json.dumps(
        {"rows": rows_norm, "regs": regs_norm, "sku": sku_val},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def snapshot_die_id_sha256(snap_obj_or_path) -> str:
    """Hash canonical die-ID fuse rows 8..15 (8 x 32-bit words) -> 16-hex digest identifying the physical GPU die."""
    if not snap_obj_or_path:
        return ""
    if isinstance(snap_obj_or_path, (str, os.PathLike)):
        p = str(snap_obj_or_path).strip()
        if not p or not os.path.isfile(p):
            return ""
        try:
            with open(p, encoding="utf-8") as fh:
                obj = json.load(fh)
        except (OSError, ValueError):
            return ""
    elif isinstance(snap_obj_or_path, dict):
        obj = snap_obj_or_path
    else:
        return ""
    if not isinstance(obj, dict):
        return ""
    raw_rows = obj.get("rows")
    die_words: list[int] = []
    if isinstance(raw_rows, list) and len(raw_rows) >= 16:
        try:
            die_words = [fc.u32(raw_rows[i], "rows[%d]" % i) for i in range(8, 16)]
        except ValueError:
            return ""
    elif isinstance(raw_rows, dict):
        try:
            die_words = [fc.u32(raw_rows[i], "rows[%d]" % i) for i in range(8, 16)]
        except (KeyError, ValueError):
            return ""
    else:
        return ""
    material = ",".join("%08x" % v for v in die_words).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def verified_die_id_sha256(dump_path) -> str:
    """Die digest of exactly the rows the bench preflight authenticates. Mirrors the pinned reader
    vfi_snap.load_die_id (ff_rows first, else rows only when rows_match is true; values int or "0x..." strings)
    over rows 8..15, same material as snapshot_die_id_sha256. Returns '' when the dump is unreadable, when the
    preflight would refuse it, or when ff_rows and rows disagree on rows 8..15 (conflicting representations)."""
    p = str(dump_path or "").strip()
    if not p or not os.path.isfile(p):
        return ""
    try:
        with open(p, encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, ValueError):
        return ""
    if not isinstance(obj, dict):
        return ""

    def _word(v):
        return (int(v, 0) if isinstance(v, str) else int(v)) & 0xFFFFFFFF

    ff = obj.get("ff_rows")
    rows = obj.get("rows")
    ff_words = rows_words = None
    try:
        if ff is not None:
            if not isinstance(ff, dict):
                return ""
            ff_words = [_word(ff[str(r)]) for r in range(8, 16)]
        if isinstance(rows, list) and len(rows) >= 16:
            rows_words = [_word(rows[r]) for r in range(8, 16)]
    except (KeyError, TypeError, ValueError):
        return ""
    if ff_words is None:
        if rows_words is None or obj.get("rows_match") is not True:
            return ""
        words = rows_words
    else:
        if rows_words is not None and rows_words != ff_words:
            return ""
        words = ff_words
    material = ",".join("%08x" % v for v in words).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def _canon_bench_id(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or not _BENCH_ID_RE.fullmatch(s):
        return ""
    return s


def _is_ip_literal(host: str) -> bool:
    h = (host or "").strip()
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _canon_host_port(raw: str, default_port: int = 22) -> tuple[str, int] | None:
    """Normalize [ssh://][user@]([IPv6]:port|[IPv6]|host:port|host), compress IPs, and unwrap IPv4-mapped IPv6."""
    s = str(raw or "").strip()
    if not s:
        return None
    if s.lower().startswith("ssh://"):
        s = s[6:].strip()
        if s.endswith("/"):
            s = s[:-1].strip()
    if not s:
        return None
    if "@" in s:
        s = s.rsplit("@", 1)[1].strip()
    if not s:
        return None
    port = int(default_port)
    if s.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", s)
        if not m:
            return None
        host = m.group(1).strip()
        if m.group(2):
            port = int(m.group(2))
    elif s.count(":") >= 2:
        host = s
    elif ":" in s:
        left, right = s.rsplit(":", 1)
        if right.isdigit():
            host = left.strip()
            port = int(right)
        else:
            host = s
    else:
        host = s
    if not (1 <= port <= 65535):
        return None
    host = host.rstrip(".").strip().lower()
    if not host:
        return None
    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            host = ip_obj.ipv4_mapped.compressed
        else:
            host = ip_obj.compressed
    except ValueError:
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            parts = host.split(".")
            if all(0 <= int(o, 10) <= 255 for o in parts):
                host = ipaddress.IPv4Address(".".join(str(int(o, 10)) for o in parts)).compressed
    return host, port


def _norm_bench_token(val: str) -> str:
    hp = _canon_host_port(val, default_port=22)
    return hp[0] if hp else ""


def _canon_jump_host(raw: str) -> str:
    """Canonicalize ProxyJump hop(s) as comma-separated host:port (default port 22)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    hops = []
    for part in s.split(","):
        hp = _canon_host_port(part.strip(), default_port=22)
        if hp is None:
            return ""
        h, p = hp
        hops.append(("[%s]:%d" % (h, p)) if ":" in h else ("%s:%d" % (h, p)))
    return ",".join(hops)


def _canon_mac(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    hex_digits = re.sub(r"[:\-.]", "", s.lower())
    if not re.fullmatch(r"[0-9a-f]{12}", hex_digits):
        return ""
    if hex_digits in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(hex_digits[i:i + 2] for i in range(0, 12, 2))


def identity_mac_problem(mac: str) -> str:
    """'' when mac is a globally administered unicast MAC (usable as bench identity), else why it is not.

    Locally administered MACs (first octet bit 0x02: BMC USB host interfaces, virtual and randomized NICs) are often
    identical on every board of one model, and multicast MACs (bit 0x01) never name one NIC, so neither may identify,
    couple or unlock a bench.
    """
    m = _canon_mac(mac)
    if not m:
        return "not a valid MAC address"
    first = int(m[:2], 16)
    if first & 0x01:
        return "multicast MAC (first octet bit 0x01), never a single physical NIC"
    if first & 0x02:
        return ("locally administered MAC (first octet bit 0x02, for example a BMC USB host interface, virtual or "
                "randomized NIC), not unique to one bench")
    return ""


def _canon_id_mac(raw: str) -> str:
    """Canonical MAC when it may serve as bench identity (globally administered unicast), else ''."""
    m = _canon_mac(raw)
    if not m or identity_mac_problem(m):
        return ""
    return m


def _canon_mac_list(vals) -> list[str]:
    """Canonical identity MACs only: locally administered and multicast MACs are dropped everywhere."""
    if not vals:
        return []
    if isinstance(vals, str):
        vals = [x.strip() for x in vals.split(",") if x.strip()]
    out: set[str] = set()
    if isinstance(vals, (list, tuple, set)):
        for item in vals:
            if isinstance(item, str):
                m = _canon_id_mac(item)
                if m:
                    out.add(m)
    return sorted(out)


def _extract_live_macs(d: dict | None) -> list[str]:
    """Return sorted physical live NIC MACs recorded on a burnstate or config dict."""
    if not isinstance(d, dict):
        return []
    macs: set[str] = set()
    for k in ("armed_live_macs", "live_macs"):
        macs.update(_canon_mac_list(d.get(k)))
    return sorted(macs)


def _resolve_bench_cfg(cimp_mod, profile: str, cfg: dict | None = None) -> dict:
    if isinstance(cfg, dict) and cfg:
        return cfg
    try:
        eff, _src, _cards = cimp_mod.resolve(profile)
        return eff if isinstance(eff, dict) else {}
    except (SystemExit, Exception):
        return {}


def _identity_from_dict(d: dict) -> dict:
    """Extract canonical explicit bench identity: (bench_id, mac_set) ONLY (zero endpoint inference)."""
    explicit_id = _canon_bench_id(d.get("bench_id") or "")
    macs: set[str] = set()
    for field in ("bench_mac", "wol_mac"):
        m = _canon_id_mac(d.get(field) or "")
        if m:
            macs.add(m)
    for list_field in ("mac_set", "bench_macs", "nic_macs"):
        vals = d.get(list_field)
        if isinstance(vals, (list, tuple, set)):
            for item in vals:
                if isinstance(item, str):
                    m = _canon_id_mac(item)
                    if m:
                        macs.add(m)
    mac_set = sorted(macs)

    if explicit_id:
        resolved_bench_id = explicit_id
        key_material = "id:%s" % explicit_id
    elif mac_set:
        resolved_bench_id = "mac:%s" % mac_set[0]
        key_material = "mac:%s" % mac_set[0]
    else:
        resolved_bench_id = ""
        key_material = ""

    bench_key = hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:24] if key_material else ""
    return {
        "bench_id": explicit_id,
        "resolved_bench_id": resolved_bench_id,
        "bench_mac": mac_set[0] if mac_set else "",
        "mac_set": mac_set,
        "bench_macs": set(mac_set),
        "bench_key": bench_key,
    }


def _identity_nonempty(ident: dict) -> bool:
    return bool(ident.get("bench_id") or ident.get("mac_set"))


def require_bench_identity(cimp_mod, profile: str, cfg: dict | None = None) -> tuple[bool, str]:
    """Refuse bench commands unless profile configures explicit bench_id or bench_mac/wol_mac."""
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    if _identity_nonempty(ident):
        return True, ""
    prof = str(profile or "default")
    return (
        False,
        "REFUSED: profile %r has no bench_id or bench_mac/wol_mac configured; "
        "run `./cimp --profile %s config --set bench_mac=<mac>` before running bench commands"
        % (prof, prof),
    )


def _compare_identities(a: dict, b: dict) -> str:
    """Return 'match', 'distinct', or 'conflict:<reason>' strictly on (bench_id, mac_set).

    - Differing non-empty mac_sets with different or absent bench_ids are ALWAYS DISTINCT (DHCP-safe).
    - Same bench_id with disjoint non-empty mac_sets is ALWAYS CONFLICT (cloned-image protection).
    - Different bench_ids sharing a NIC MAC is ALWAYS CONFLICT.
    """
    id_a, id_b = a.get("bench_id") or "", b.get("bench_id") or ""
    ids_a = set(a.get("bench_ids") or ([id_a] if id_a else []))
    ids_b = set(b.get("bench_ids") or ([id_b] if id_b else []))
    macs_a = set(a.get("mac_set") or a.get("bench_macs") or ([a["bench_mac"]] if a.get("bench_mac") else []))
    macs_b = set(b.get("mac_set") or b.get("bench_macs") or ([b["bench_mac"]] if b.get("bench_mac") else []))

    id_overlap = bool(ids_a and ids_b and (ids_a & ids_b))
    id_conflict = bool(ids_a and ids_b and not (ids_a & ids_b))
    mac_overlap = bool(macs_a and macs_b and (macs_a & macs_b))
    mac_disjoint = bool(macs_a and macs_b and not (macs_a & macs_b))

    if id_overlap:
        if mac_disjoint:
            return "conflict:same bench_id (%s) with disjoint MAC sets (%s vs %s)" % (
                sorted(ids_a & ids_b)[0], ",".join(sorted(macs_a)), ",".join(sorted(macs_b)),
            )
        return "match"
    if id_conflict:
        if mac_overlap:
            return "conflict:different bench_id (%s vs %s) sharing NIC MAC (%s)" % (
                sorted(ids_a)[0], sorted(ids_b)[0], sorted(macs_a & macs_b)[0],
            )
        return "distinct"
    if mac_overlap:
        return "match"
    return "distinct"


def _identities_match(a: dict, b: dict) -> bool:
    return _compare_identities(a, b) == "match"


def _bench_identity(cimp_mod, profile: str, cfg: dict | None = None) -> dict:
    eff = _resolve_bench_cfg(cimp_mod, profile, cfg=cfg)
    return _identity_from_dict(eff)


def _bench_state_dir(cimp_mod, profile: str) -> str | None:
    env_dir = (os.environ.get("CIMP_BENCH_STATE_DIR") or "").strip()
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    parent = os.path.dirname(pd)
    if os.path.basename(parent) == "profiles":
        return os.path.join(os.path.dirname(parent), "bench-state")
    return None


def _load_config_profiles(cimp_mod) -> dict:
    try:
        cfg_data = cimp_mod.load_file() or {}
        profs = cfg_data.get("profiles") if isinstance(cfg_data, dict) else {}
        return profs if isinstance(profs, dict) else {}
    except (SystemExit, Exception):
        return {}


def _vr_key(vr: dict) -> tuple[str, str, str]:
    return (
        str(vr.get("burn_boot_id") or "").strip(),
        str(vr.get("plan_sha256") or "").strip().lower(),
        str(vr.get("card") or "").strip(),
    )


def _vr_severity(vr: dict) -> int:
    rc = vr.get("rc")
    if vr.get("corrupt") or rc == "unknown":
        return 5
    if rc == "pending":
        return 4
    if not (isinstance(rc, int) and not isinstance(rc, bool) and rc in (0, 2, 6)):
        return 3
    return 1


def _merge_vr_entries(existing: dict, incoming: dict) -> dict:
    """Keep stricter verify_required entry for same key, filling missing metadata and newer per-entry verify attempt."""
    if _vr_severity(incoming) > _vr_severity(existing):
        base, other = dict(incoming), existing
    else:
        base, other = dict(existing), incoming
    for k in (
        "plan_path", "snapshot_path", "plan_sha256", "snapshot_sha256", "snapshot_canonical_sha256",
        "die_id_sha256", "card", "ts", "burn_boot_id", "wrapper_pid", "session_id", "tty", "tmux_pane", "write_token",
    ):
        if not base.get(k) and other.get(k):
            base[k] = other[k]
    if other.get("corrupt"):
        base["corrupt"] = True
    b_vts = str(base.get("last_verify_ts") or "")
    o_vts = str(other.get("last_verify_ts") or "")
    if ("last_verify_rc" in other) and (
        ("last_verify_rc" not in base) or (o_vts and _ts_after(o_vts, b_vts))
    ):
        for k in ("last_verify_rc", "last_verify_boot_id", "last_verify_dsov", "last_verify_ts", "last_verify_detail"):
            if k in other:
                base[k] = other[k]
    return base


def _extract_vr_list(d: dict) -> list[dict]:
    items: list[dict] = []
    raw_list = d.get("verify_required_list")
    if isinstance(raw_list, list):
        for entry in raw_list:
            if isinstance(entry, dict) and entry:
                items.append(dict(entry))
    raw_one = d.get("verify_required")
    if isinstance(raw_one, dict) and raw_one:
        items.append(dict(raw_one))
    return _union_vr_lists(items)


def _union_vr_lists(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, str], dict] = {}
    order: list[tuple[str, str, str]] = []
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict) or not entry:
                continue
            k = _vr_key(entry)
            if k not in by_key:
                by_key[k] = dict(entry)
                order.append(k)
            else:
                by_key[k] = _merge_vr_entries(by_key[k], entry)
    return [by_key[k] for k in order]


def _susp_key(sp: dict) -> tuple[str, str, str]:
    return (
        str(sp.get("burn_boot_id") or "").strip(),
        str(sp.get("card") or "").strip(),
        str(sp.get("reason") or "").strip(),
    )


def _extract_susp_list(d: dict) -> list[dict]:
    items: list[dict] = []
    raw_list = d.get("suspect_list")
    if isinstance(raw_list, list):
        for entry in raw_list:
            if isinstance(entry, dict) and entry:
                items.append(dict(entry))
    raw_one = d.get("suspect")
    if isinstance(raw_one, dict) and raw_one:
        items.append(dict(raw_one))
    return _union_susp_lists(items)


def _union_susp_lists(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, str], dict] = {}
    order: list[tuple[str, str, str]] = []
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict) or not entry:
                continue
            k = _susp_key(entry)
            if k not in by_key:
                by_key[k] = dict(entry)
                order.append(k)
            else:
                merged = dict(by_key[k])
                for fk, fv in entry.items():
                    if not merged.get(fk) and fv:
                        merged[fk] = fv
                by_key[k] = merged
    return [by_key[k] for k in order]


def _set_vr_list(data: dict, vr_list: list[dict]) -> None:
    clean = _union_vr_lists(vr_list)
    if clean:
        data["verify_required_list"] = clean
        data["verify_required"] = dict(clean[0])
    else:
        data.pop("verify_required_list", None)
        data.pop("verify_required", None)


def _set_susp_list(data: dict, susp_list: list[dict]) -> None:
    clean = _union_susp_lists(susp_list)
    if clean:
        data["suspect_list"] = clean
        data["suspect"] = dict(clean[0])
    else:
        data.pop("suspect_list", None)
        data.pop("suspect", None)


def _replan_key(rp: dict) -> tuple[str, str, str, str, str]:
    return (
        str(rp.get("abandoned_plan_sha256") or "").strip().lower(),
        str(rp.get("abandoned_snapshot_sha256") or "").strip().lower(),
        str(rp.get("die_id_sha256") or "").strip().lower(),
        str(rp.get("card") or "").strip(),
        str(rp.get("burn_boot_id") or "").strip(),
    )


def _replan_entry_die(rp: dict) -> str:
    """Die of a replan/retired entry: recorded die_id, else the die an owner bound with typed REPLAN <card>."""
    if not isinstance(rp, dict):
        return ""
    return (
        str(rp.get("die_id_sha256") or "").strip().lower()
        or str(rp.get("bound_die_id_sha256") or "").strip().lower()
    )


def _replan_entry_card(rp: dict) -> str:
    """Card label of a replan/retired entry: recorded card, else the label an owner bound it under with REPLAN <card>."""
    if not isinstance(rp, dict):
        return ""
    return str(rp.get("card") or "").strip() or str(rp.get("bound_card") or "").strip()


def _suspect_matches_replan(sp: dict, rp: dict) -> bool:
    """True when an abandoned_verify suspect record belongs to the same abandon as a replan entry."""
    if str(sp.get("reason") or "").strip() != "abandoned_verify":
        return False
    sp_bid = str(sp.get("burn_boot_id") or "").strip()
    sp_card = str(sp.get("card") or "").strip()
    rp_bid = str(rp.get("burn_boot_id") or "").strip()
    rp_card = str(rp.get("card") or "").strip()
    if sp_bid and rp_bid and sp_bid == rp_bid:
        return not sp_card or not rp_card or sp_card == rp_card
    return bool((not sp_bid) and sp_card and rp_card == sp_card)


def _extract_replan_list(d: dict) -> list[dict]:
    items: list[dict] = []
    raw_list = d.get("replan_required")
    if isinstance(raw_list, list):
        for entry in raw_list:
            if isinstance(entry, dict) and entry:
                items.append(dict(entry))
    return _union_replan_lists(items)


def _union_replan_lists(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, str, str, str], dict] = {}
    order: list[tuple[str, str, str, str, str]] = []
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict) or not entry:
                continue
            k = _replan_key(entry)
            ab_c = str(entry.get("abandoned_snapshot_canonical_sha256") or "").strip().lower()
            if not (k[0] or k[1] or k[2] or k[4] or ab_c or entry.get("synthesized_from_suspect")):
                continue
            if k not in by_key:
                by_key[k] = dict(entry)
                order.append(k)
            else:
                merged = dict(by_key[k])
                seen_a = [str(x).strip() for x in (merged.get("seen_boot_ids") or []) if isinstance(x, str) and str(x).strip()]
                seen_b = [str(x).strip() for x in (entry.get("seen_boot_ids") or []) if isinstance(x, str) and str(x).strip()]
                for fk, fv in entry.items():
                    if fk == "seen_boot_ids":
                        continue
                    if not merged.get(fk) and fv:
                        merged[fk] = fv
                if seen_a or seen_b:
                    merged["seen_boot_ids"] = sorted(set(seen_a) | set(seen_b))
                by_key[k] = merged
    return [by_key[k] for k in order]


def _set_replan_list(data: dict, rp_list: list[dict]) -> None:
    clean = _union_replan_lists(rp_list)
    if clean:
        data["replan_required"] = clean
    else:
        data.pop("replan_required", None)


def _union_str_list(*lists: list[str], lower: bool = False) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for lst in lists:
        for item in lst:
            if not isinstance(item, str):
                continue
            s = item.strip().lower() if lower else item.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def _extract_acked_ids(d: dict) -> list[str]:
    raw = d.get("acked_burn_boot_ids")
    return _union_str_list(raw) if isinstance(raw, list) else []


def _union_acked_ids(*lists: list[str]) -> list[str]:
    return _union_str_list(*lists, lower=False)


def _set_acked_ids(data: dict, ids: list[str]) -> None:
    clean = _union_acked_ids(ids)
    if clean:
        data["acked_burn_boot_ids"] = clean
    else:
        data.pop("acked_burn_boot_ids", None)


def _extract_retired_plan_shas(d: dict) -> list[str]:
    raw = d.get("retired_plan_shas")
    return _union_str_list(raw, lower=True) if isinstance(raw, list) else []


def _set_retired_plan_shas(data: dict, shas: list[str]) -> None:
    clean = _union_str_list(shas, lower=True)
    if clean:
        data["retired_plan_shas"] = clean
    else:
        data.pop("retired_plan_shas", None)


def _extract_retired_snap_raw_shas(d: dict) -> list[str]:
    raw = d.get("retired_snapshot_raw_shas")
    return _union_str_list(raw, lower=True) if isinstance(raw, list) else []


def _set_retired_snap_raw_shas(data: dict, shas: list[str]) -> None:
    clean = _union_str_list(shas, lower=True)
    if clean:
        data["retired_snapshot_raw_shas"] = clean
    else:
        data.pop("retired_snapshot_raw_shas", None)


def _extract_retired_snap_canon_shas(d: dict) -> list[str]:
    raw = d.get("retired_snapshot_canonical_shas")
    return _union_str_list(raw, lower=True) if isinstance(raw, list) else []


def _set_retired_snap_canon_shas(data: dict, shas: list[str]) -> None:
    clean = _union_str_list(shas, lower=True)
    if clean:
        data["retired_snapshot_canonical_shas"] = clean
    else:
        data.pop("retired_snapshot_canonical_shas", None)


def _extract_retired_entries(d: dict) -> list[dict]:
    raw = d.get("retired_entries")
    if not isinstance(raw, list):
        return []
    return _union_replan_lists([dict(x) for x in raw if isinstance(x, dict) and x])


def _set_retired_entries(data: dict, entries: list[dict]) -> None:
    clean = _union_replan_lists(entries)
    if clean:
        data["retired_entries"] = clean
    else:
        data.pop("retired_entries", None)


def _fold_replans_to_retired(replans: list[dict], ret_plans: list[str], ret_raws: list[str],
                             ret_canons: list[str], ret_entries: list[dict]
                             ) -> tuple[list[str], list[str], list[str], list[dict]]:
    """Fold every replan_required entry into permanent retired SHA lists and retired_entries."""
    p_add: list[str] = []
    r_add: list[str] = []
    c_add: list[str] = []
    e_add: list[dict] = []
    for rp in replans or []:
        if not isinstance(rp, dict) or not rp:
            continue
        ab_p = str(rp.get("abandoned_plan_sha256") or "").strip().lower()
        ab_r = str(rp.get("abandoned_snapshot_sha256") or "").strip().lower()
        ab_c = str(rp.get("abandoned_snapshot_canonical_sha256") or "").strip().lower()
        ab_die = str(rp.get("die_id_sha256") or "").strip().lower()
        ab_sp = str(rp.get("abandoned_snapshot_path") or "").strip()
        if ab_sp and os.path.isfile(ab_sp):
            if not ab_c:
                ab_c = canonical_snapshot_sha256(ab_sp)
            if not ab_die:
                ab_die = snapshot_die_id_sha256(ab_sp)
        if not ab_die:
            # Legacy die-less entry bound by owner-typed REPLAN <card>: the retired copy is die-scoped from now on.
            ab_die = _replan_entry_die(rp)
        if ab_p:
            p_add.append(ab_p)
        if ab_r:
            r_add.append(ab_r)
        if ab_c:
            c_add.append(ab_c)
        rec = dict(rp)
        if ab_c and not rec.get("abandoned_snapshot_canonical_sha256"):
            rec["abandoned_snapshot_canonical_sha256"] = ab_c
        if ab_die and not rec.get("die_id_sha256"):
            rec["die_id_sha256"] = ab_die
        e_add.append(rec)
    return (
        _union_str_list(ret_plans, p_add, lower=True),
        _union_str_list(ret_raws, r_add, lower=True),
        _union_str_list(ret_canons, c_add, lower=True),
        _union_replan_lists(ret_entries, e_add),
    )


def _extract_fresh_captures(d: dict) -> list[dict]:
    raw = d.get("fresh_cold_captures")
    if not isinstance(raw, list):
        return []
    return _union_fresh_captures([dict(x) for x in raw if isinstance(x, dict) and x])


def _union_fresh_captures(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, str], dict] = {}
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict):
                continue
            ssha = str(entry.get("snapshot_sha256") or "").strip().lower()
            csha = str(entry.get("canonical_sha256") or "").strip().lower()
            bid = str(entry.get("boot_id") or "").strip()
            if not (ssha or csha) or not bid:
                continue
            k = (ssha, csha, bid)
            prev = by_key.get(k)
            die_sha = str(entry.get("die_id_sha256") or (prev or {}).get("die_id_sha256") or "").strip().lower()
            if prev is None or _ts_after(str(entry.get("ts") or ""), str(prev.get("ts") or "")):
                rec = {
                    "snapshot_sha256": ssha,
                    "canonical_sha256": csha,
                    "boot_id": bid,
                    "dsov": int(entry.get("dsov", 0)),
                    "card": str(entry.get("card") or "").strip(),
                    "ts": str(entry.get("ts") or "").strip(),
                }
                if die_sha:
                    rec["die_id_sha256"] = die_sha
                by_key[k] = rec
            elif die_sha and not prev.get("die_id_sha256"):
                prev["die_id_sha256"] = die_sha

    def _cap_sort_key(item: dict):
        dt = _parse_utc_iso(str(item.get("ts") or ""))
        return (dt.timestamp() if dt is not None else -1.0, str(item.get("ts") or ""))

    ordered = sorted(by_key.values(), key=_cap_sort_key)
    return ordered[-32:]


def _set_fresh_captures(data: dict, caps: list[dict]) -> None:
    clean = _union_fresh_captures(caps)
    if clean:
        data["fresh_cold_captures"] = clean
    else:
        data.pop("fresh_cold_captures", None)


def _media_owed_key(mf: dict) -> tuple[str, str, int, str]:
    vrc = mf.get("verify_rc")
    vrc_i = int(vrc) if isinstance(vrc, int) and not isinstance(vrc, bool) else 0
    return (
        str(mf.get("card") or "").strip(),
        str(mf.get("plan_sha256") or "").strip().lower(),
        vrc_i,
        str(mf.get("after_boot_id") or "").strip(),
    )


def _extract_media_owed_list(d: dict) -> list[dict]:
    if not isinstance(d, dict):
        return []
    raw_list = d.get("media_functional_owed")
    if isinstance(raw_list, dict) and raw_list:
        raw_list = [raw_list]
    if not isinstance(raw_list, list):
        return []
    return _union_media_owed_lists([dict(x) for x in raw_list if isinstance(x, dict) and x])


def _union_media_owed_lists(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, int, str], dict] = {}
    order: list[tuple[str, str, int, str]] = []
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict) or not entry:
                continue
            k = _media_owed_key(entry)
            die_sha = str(entry.get("die_id_sha256") or "").strip().lower()
            ssha = str(entry.get("snapshot_sha256") or "").strip().lower()
            spath = str(entry.get("snapshot_path") or "").strip()
            if not (k[0] or k[1] or k[2] or die_sha):
                continue
            if k not in by_key:
                rec = {
                    "card": k[0],
                    "plan_sha256": k[1],
                    "verify_rc": k[2],
                    "after_boot_id": k[3],
                    "ts": str(entry.get("ts") or "").strip(),
                }
                if die_sha:
                    rec["die_id_sha256"] = die_sha
                if ssha:
                    rec["snapshot_sha256"] = ssha
                if spath:
                    rec["snapshot_path"] = spath
                by_key[k] = rec
                order.append(k)
            else:
                merged = dict(by_key[k])
                if not merged.get("ts") and entry.get("ts"):
                    merged["ts"] = str(entry.get("ts") or "").strip()
                if not merged.get("die_id_sha256") and die_sha:
                    merged["die_id_sha256"] = die_sha
                if not merged.get("snapshot_sha256") and ssha:
                    merged["snapshot_sha256"] = ssha
                if not merged.get("snapshot_path") and spath:
                    merged["snapshot_path"] = spath
                by_key[k] = merged
    return [by_key[k] for k in order]


def _set_media_owed_list(data: dict, mf_list: list[dict]) -> None:
    clean = _union_media_owed_lists(mf_list)
    if clean:
        data["media_functional_owed"] = clean
    else:
        data.pop("media_functional_owed", None)


def _partial_pending_key(pp: dict) -> tuple[str, str, str, str]:
    row = pp.get("row")
    row_s = str(int(row)) if isinstance(row, int) and not isinstance(row, bool) else ""
    return (
        row_s,
        str(pp.get("plan_sha256") or "").strip().lower(),
        str(pp.get("card") or "").strip(),
        str(pp.get("burn_boot_id") or "").strip(),
    )


def _extract_partial_pending_list(d: dict) -> list[dict]:
    if not isinstance(d, dict):
        return []
    raw = d.get("partial_pending")
    if isinstance(raw, dict) and raw:
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return _union_partial_pending_lists([dict(x) for x in raw if isinstance(x, dict) and x])


def _union_partial_pending_lists(*lists: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str, str, str], dict] = {}
    order: list[tuple[str, str, str, str]] = []
    for lst in lists:
        for entry in lst:
            if not isinstance(entry, dict) or not entry:
                continue
            k = _partial_pending_key(entry)
            j_s = str(entry.get("journal") or "").strip()
            die_s = str(entry.get("die_id_sha256") or "").strip().lower()
            if not (k[0] or k[1] or k[2] or k[3] or j_s or die_s):
                continue
            row_val = entry.get("row")
            row_clean = int(row_val) if isinstance(row_val, int) and not isinstance(row_val, bool) else None
            if k not in by_key:
                rec = {
                    "row": row_clean,
                    "plan_sha256": k[1],
                    "journal": j_s,
                    "card": k[2],
                    "burn_boot_id": k[3],
                    "ts": str(entry.get("ts") or "").strip(),
                }
                if die_s:
                    rec["die_id_sha256"] = die_s
                if entry.get("rc") is not None:
                    rec["rc"] = entry.get("rc")
                by_key[k] = rec
                order.append(k)
            else:
                merged = dict(by_key[k])
                if merged.get("row") is None and row_clean is not None:
                    merged["row"] = row_clean
                if not merged.get("journal") and j_s:
                    merged["journal"] = j_s
                if not merged.get("die_id_sha256") and die_s:
                    merged["die_id_sha256"] = die_s
                if not merged.get("ts") and entry.get("ts"):
                    merged["ts"] = str(entry.get("ts") or "").strip()
                if merged.get("rc") is None and entry.get("rc") is not None:
                    merged["rc"] = entry.get("rc")
                by_key[k] = merged
    return [by_key[k] for k in order]


def _set_partial_pending_list(data: dict, pp_list: list[dict]) -> None:
    clean = _union_partial_pending_lists(pp_list)
    if clean:
        data["partial_pending"] = clean
    else:
        data.pop("partial_pending", None)


def _record_has_owed_state(d: dict) -> bool:
    """Return True if a parsed burnstate record has any active owed state (armed, verify_required, suspect, replan_required, media_functional_owed, partial_pending)."""
    if not isinstance(d, dict):
        return False
    if (d.get("armed_boot_id") or "").strip():
        return True
    if _extract_vr_list(d):
        return True
    if _extract_susp_list(d):
        return True
    if _extract_replan_list(d):
        return True
    if _extract_media_owed_list(d) or _extract_partial_pending_list(d) or _record_has_extended_state(d):
        return True
    return False


def _is_non_burnstate_shared_file(path: str) -> bool:
    bn = os.path.basename(path)
    return bn == "anchor-cache.json" or bn.startswith("retired-") or bn.startswith("media-owed-")


def _is_profile_sidecar_file(path: str) -> bool:
    bn = os.path.basename(path)
    return bn in ("burnstate.retired.json", "retired-burnstate.json", "burnstate.media-owed.json")


def _retired_sidecar_paths(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                           live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return permanent retired-sidecar write paths outside legacy *-burnstate.json globs."""
    bdir = _bench_state_dir(cimp_mod, profile)
    out: list[str] = []

    def _add(p: str):
        ap = os.path.abspath(p)
        if ap not in out:
            out.append(ap)

    lmacs = set(_canon_mac_list(live_macs))
    if bdir and (_identity_nonempty(ident) or lmacs):
        ids = set(eq.get("bench_ids") or ()) if eq else set()
        if ident.get("bench_id"):
            ids.add(ident["bench_id"])
        macs = set(eq.get("bench_macs") or ()) if eq else set()
        macs.update(ident.get("mac_set") or ())
        macs.update(lmacs)
        for bid in sorted(ids):
            _add(os.path.join(bdir, "retired-id-%s.json" % hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16]))
        for mac in sorted(macs):
            _add(os.path.join(bdir, "retired-mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24]))
    else:
        _add(os.path.join(cimp_mod.profile_dir(profile), "burnstate.retired.json"))
    return out


def _retired_sidecar_read_paths(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                                live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[list[str], list[str]]:
    """Return (read_paths, target_write_paths) including read-only migration fallbacks for profile-local sidecars."""
    target_paths = _retired_sidecar_paths(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    read_paths = list(target_paths)

    def _add_read(p: str):
        ap = os.path.abspath(p)
        if ap not in read_paths:
            read_paths.append(ap)

    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    for fn in ("burnstate.retired.json", "retired-burnstate.json"):
        cand = os.path.join(pd, fn)
        if os.path.lexists(cand):
            _add_read(cand)
    profiles_root = os.path.dirname(pd)
    if eq and os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        for sname in sorted(eq.get("matched_profiles") or ()):
            if sname == str(profile or "default"):
                continue
            sdir = os.path.join(profiles_root, sname)
            for fn in ("burnstate.retired.json", "retired-burnstate.json"):
                cand = os.path.join(sdir, fn)
                if os.path.lexists(cand):
                    _add_read(cand)
    return read_paths, target_paths


def _load_retired_sidecar(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Load and union all permanent retired sidecar files matching this bench (including legacy read-only fallbacks)."""
    read_paths, target_paths = _retired_sidecar_read_paths(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    ret_plans: list[str] = []
    ret_raws: list[str] = []
    ret_canons: list[str] = []
    ret_entries: list[dict] = []
    found_paths: list[str] = []
    corrupt_paths: list[str] = []
    unsupported_msgs: list[str] = []
    unsupported_paths: list[str] = []
    for p in read_paths:
        if not os.path.lexists(p):
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            corrupt_paths.append(p)
            continue
        if not isinstance(d, dict):
            corrupt_paths.append(p)
            continue
        fmt_err = _check_burnstate_format(d, p)
        if fmt_err:
            unsupported_msgs.append(fmt_err)
            unsupported_paths.append(p)
            continue
        bad_type = False
        for k_str_list in ("retired_plan_shas", "retired_snapshot_raw_shas", "retired_snapshot_canonical_shas"):
            v = d.get(k_str_list)
            if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
                bad_type = True
                break
        v_ent = d.get("retired_entries")
        if v_ent is not None and (not isinstance(v_ent, list) or not all(isinstance(x, dict) for x in v_ent)):
            bad_type = True
        if bad_type:
            corrupt_paths.append(p)
            continue
        found_paths.append(p)
        ret_plans = _union_str_list(ret_plans, _extract_retired_plan_shas(d), lower=True)
        ret_raws = _union_str_list(ret_raws, _extract_retired_snap_raw_shas(d), lower=True)
        ret_canons = _union_str_list(ret_canons, _extract_retired_snap_canon_shas(d), lower=True)
        ret_entries = _union_replan_lists(ret_entries, _extract_retired_entries(d))
    return {
        "plans": ret_plans,
        "raws": ret_raws,
        "canons": ret_canons,
        "entries": ret_entries,
        "paths": found_paths,
        "target_paths": target_paths,
        "corrupt_paths": corrupt_paths,
        "unsupported_msgs": unsupported_msgs,
        "unsupported_paths": unsupported_paths,
    }


def _write_retired_sidecar(cimp_mod, profile: str, ident: dict, eq: dict | None,
                           ret_plans: list[str], ret_raws: list[str],
                           ret_canons: list[str], ret_entries: list[dict],
                           live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Append-only atomic write (mode 0600, fsynced) of permanent retired SHAs/entries outside *-burnstate.json."""
    try:
        if cimp_mod.config_path() == os.devnull:
            return []
    except Exception:
        pass
    cur = _load_retired_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    if cur["corrupt_paths"] or cur["unsupported_paths"]:
        return []
    u_plans = _union_str_list(cur["plans"], ret_plans, lower=True)
    u_raws = _union_str_list(cur["raws"], ret_raws, lower=True)
    u_canons = _union_str_list(cur["canons"], ret_canons, lower=True)
    u_entries = _union_replan_lists(cur["entries"], ret_entries)
    if not (u_plans or u_raws or u_canons or u_entries):
        return []
    out: dict = {
        "burnstate_format": BURNSTATE_FORMAT_VERSION,
        "sidecar_kind": "retired",
    }
    _set_retired_plan_shas(out, u_plans)
    _set_retired_snap_raw_shas(out, u_raws)
    _set_retired_snap_canon_shas(out, u_canons)
    _set_retired_entries(out, u_entries)
    payload = (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8")
    written: list[str] = []
    for p in cur["target_paths"]:
        _write_private_bytes(p, payload, mode=0o600)
        written.append(p)
    return written


def _extended_sidecar_has_data(path: str) -> tuple[bool, dict | None]:
    """Return (is_non_empty_or_unreadable, parsed_dict_or_None) for an extended media-owed sidecar."""
    if not os.path.lexists(path):
        return False, None
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return True, None
    if not isinstance(d, dict):
        return bool(d), None
    if _record_has_extended_state(d):
        return True, d
    non_meta = {
        k: v for k, v in d.items()
        if k not in ("burnstate_format", "sidecar_kind", "bench_id", "bench_mac", "mac_set", "bench_key", "source_profile", "ts")
        and v
    }
    return bool(non_meta), d


def _scan_extended_sidecars(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return non-empty extended sidecar paths (media-owed-*.json / burnstate.media-owed.json) matching or potentially applying to this bench."""
    hits: list[str] = []

    def _add(p: str):
        ap = os.path.abspath(p)
        if ap not in hits:
            hits.append(ap)

    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    local_sc = os.path.join(pd, "burnstate.media-owed.json")
    if os.path.lexists(local_sc):
        non_empty, _d = _extended_sidecar_has_data(local_sc)
        if non_empty:
            _add(local_sc)

    profiles_root = os.path.dirname(pd)
    if eq and os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        for sname in sorted(eq.get("matched_profiles") or ()):
            if sname == str(profile or "default"):
                continue
            cand = os.path.join(profiles_root, sname, "burnstate.media-owed.json")
            if os.path.lexists(cand):
                non_empty, _d = _extended_sidecar_has_data(cand)
                if non_empty:
                    _add(cand)

    bdir = _bench_state_dir(cimp_mod, profile)
    if bdir and os.path.isdir(bdir):
        cmp_ident = dict(eq["closure_ident"]) if (eq and eq.get("closure_ident")) else dict(ident)
        lmacs = set(_canon_mac_list(live_macs))
        if lmacs:
            all_m = set(cmp_ident.get("mac_set") or ()) | lmacs
            cmp_ident["mac_set"] = sorted(all_m)
            cmp_ident["bench_macs"] = set(all_m)
        my_hashes: set[str] = set()
        if cmp_ident.get("bench_key"):
            my_hashes.add("media-owed-%s.json" % cmp_ident["bench_key"])
        ids = set(eq.get("bench_ids") or ()) if eq else set()
        if ident.get("bench_id"):
            ids.add(ident["bench_id"])
        for bid in ids:
            h16 = hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16]
            h24 = hashlib.sha256(("id:%s" % bid).encode("utf-8")).hexdigest()[:24]
            my_hashes.add("media-owed-id-%s.json" % h16)
            my_hashes.add("media-owed-%s.json" % h24)
        macs = set(eq.get("bench_macs") or ()) if eq else set()
        macs.update(ident.get("mac_set") or ())
        macs.update(lmacs)
        for mac in macs:
            h24 = hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24]
            hm24 = hashlib.sha256(("mac:%s" % mac).encode("utf-8")).hexdigest()[:24]
            my_hashes.add("media-owed-mac-%s.json" % h24)
            my_hashes.add("media-owed-%s.json" % hm24)

        for p in sorted(glob.glob(os.path.join(bdir, "media-owed-*.json"))):
            non_empty, d = _extended_sidecar_has_data(p)
            if not non_empty:
                continue
            bn = os.path.basename(p)
            if bn in my_hashes or d is None:
                _add(p)
                continue
            ri = _identity_from_dict(d)
            if not _identity_nonempty(ri) or not _identity_nonempty(cmp_ident):
                _add(p)
                continue
            if _compare_identities(cmp_ident, ri) != "distinct":
                _add(p)
    return hits


def _media_owed_own_names(ident: dict, eq: dict | None = None,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> set[str]:
    """Basenames of bench-state media-owed sidecars keyed to this bench (same keys as _scan_extended_sidecars)."""
    cmp_ident = dict(eq["closure_ident"]) if (eq and eq.get("closure_ident")) else dict(ident)
    lmacs = set(_canon_mac_list(live_macs))
    names: set[str] = set()
    if cmp_ident.get("bench_key"):
        names.add("media-owed-%s.json" % cmp_ident["bench_key"])
    ids = set(eq.get("bench_ids") or ()) if eq else set()
    if ident.get("bench_id"):
        ids.add(ident["bench_id"])
    for bid in ids:
        names.add("media-owed-id-%s.json" % hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16])
        names.add("media-owed-%s.json" % hashlib.sha256(("id:%s" % bid).encode("utf-8")).hexdigest()[:24])
    macs = set(eq.get("bench_macs") or ()) if eq else set()
    macs.update(cmp_ident.get("mac_set") or ())
    macs.update(ident.get("mac_set") or ())
    macs.update(lmacs)
    for mac in macs:
        names.add("media-owed-mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24])
        names.add("media-owed-%s.json" % hashlib.sha256(("mac:%s" % mac).encode("utf-8")).hexdigest()[:24])
    return names


def _split_quarantinable_sidecars(cimp_mod, profile: str, ident: dict, eq: dict | None,
                                  live_macs: list[str] | set[str] | tuple[str, ...] | None,
                                  paths: list[str], target_paths: list[str]) -> tuple[list[str], list[str]]:
    """Split bad sidecar paths into (own: this bench's, quarantinable by [C]; foreign: unkeyed shared files or non-sidecars)."""
    bdir = _bench_state_dir(cimp_mod, profile)
    bdir_abs = os.path.abspath(bdir) if bdir else ""
    targets = {os.path.abspath(t) for t in (target_paths or ())}
    own_names = _media_owed_own_names(ident, eq=eq, live_macs=live_macs)
    own: list[str] = []
    foreign: list[str] = []
    for p in paths or ():
        ap = os.path.abspath(p)
        if ap in own or ap in foreign:
            continue
        if not _is_sidecar_name(ap):
            foreign.append(ap)
        elif ap in targets or not bdir_abs or os.path.dirname(ap) != bdir_abs or os.path.basename(ap) in own_names:
            own.append(ap)
        else:
            foreign.append(ap)
    return own, foreign


def _quarantine_sidecar(cimp_mod, profile: str, path: str, *, kind: str, why: str,
                        card_label: str, cycled_boot_id: str, stamp: str) -> str:
    """Rename a bad sidecar to <name>.corrupt-<utc> (kept, mode 0600, dir-fsynced) and journal it; returns the new path."""
    base = "%s.corrupt-%s" % (path, datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    dst = base
    n = 1
    while os.path.lexists(dst):
        dst = "%s.%d" % (base, n)
        n += 1
    os.rename(path, dst)
    if not os.path.islink(dst):
        os.chmod(dst, 0o600)
    _fsync_dir(os.path.abspath(os.path.dirname(dst)))
    append_burnstate_journal(cimp_mod, profile, {
        "event": "quarantine_sidecar",
        "kind": kind,
        "why": why,
        "path": path,
        "quarantined_to": dst,
        "card": str(card_label or ""),
        "cycled_boot_id": cycled_boot_id,
        "ts": stamp,
    })
    return dst


def _media_owed_sidecar_paths(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                              live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return extended media-owed/partial-pending sidecar write paths outside *-burnstate.json globs."""
    bdir = _bench_state_dir(cimp_mod, profile)
    out: list[str] = []

    def _add(p: str):
        ap = os.path.abspath(p)
        if ap not in out:
            out.append(ap)

    lmacs = set(_canon_mac_list(live_macs))
    if bdir and (_identity_nonempty(ident) or lmacs):
        ids = set(eq.get("bench_ids") or ()) if eq else set()
        if ident.get("bench_id"):
            ids.add(ident["bench_id"])
        macs = set(eq.get("bench_macs") or ()) if eq else set()
        macs.update(ident.get("mac_set") or ())
        macs.update(lmacs)
        for bid in sorted(ids):
            _add(os.path.join(bdir, "media-owed-id-%s.json" % hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16]))
        for mac in sorted(macs):
            _add(os.path.join(bdir, "media-owed-mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24]))
    _add(os.path.join(cimp_mod.profile_dir(profile), "burnstate.media-owed.json"))
    return out


def _media_owed_sidecar_read_paths(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                                   live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[list[str], list[str]]:
    """Return (read_paths, target_write_paths) covering shared media-owed-*.json and profile-local sidecars."""
    target_paths = _media_owed_sidecar_paths(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    read_paths = list(target_paths)

    def _add_read(p: str):
        ap = os.path.abspath(p)
        if ap not in read_paths:
            read_paths.append(ap)

    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    local_sc = os.path.join(pd, "burnstate.media-owed.json")
    if os.path.lexists(local_sc):
        _add_read(local_sc)
    profiles_root = os.path.dirname(pd)
    if eq and os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        for sname in sorted(eq.get("matched_profiles") or ()):
            if sname == str(profile or "default"):
                continue
            cand = os.path.join(profiles_root, sname, "burnstate.media-owed.json")
            if os.path.lexists(cand):
                _add_read(cand)
    for sc_p in _scan_extended_sidecars(cimp_mod, profile, ident, eq=eq, live_macs=live_macs):
        _add_read(sc_p)
    return read_paths, target_paths


def _load_media_owed_sidecar(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                             live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Load and union all extended media-owed/partial-pending sidecars matching this bench."""
    read_paths, target_paths = _media_owed_sidecar_read_paths(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    mf_list: list[dict] = []
    pp_list: list[dict] = []
    found_paths: list[str] = []
    corrupt_paths: list[str] = []
    unsupported_msgs: list[str] = []
    unsupported_paths: list[str] = []
    unknown_ext_keys: list[str] = []
    known_sc_keys = set(_KNOWN_BURNSTATE_KEYS) | {
        "sidecar_kind", "updated_at", "media_functional_owed", "partial_pending",
    }
    for p in read_paths:
        if not os.path.lexists(p):
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            corrupt_paths.append(p)
            continue
        if not isinstance(d, dict):
            corrupt_paths.append(p)
            continue
        fmt_err = _check_burnstate_format(d, p)
        if fmt_err:
            unsupported_msgs.append(fmt_err)
            unsupported_paths.append(p)
            continue
        bad_type = False
        v_mf = d.get("media_functional_owed")
        if v_mf is not None and not isinstance(v_mf, (list, dict)):
            bad_type = True
        elif isinstance(v_mf, list) and not all(isinstance(x, dict) for x in v_mf):
            bad_type = True
        v_pp = d.get("partial_pending")
        if v_pp is not None and not isinstance(v_pp, (list, dict)):
            bad_type = True
        elif isinstance(v_pp, list) and not all(isinstance(x, dict) for x in v_pp):
            bad_type = True
        if bad_type:
            corrupt_paths.append(p)
            continue
        for uk in sorted(set(d.keys()) - known_sc_keys):
            if d.get(uk) and uk not in unknown_ext_keys:
                unknown_ext_keys.append(uk)
        found_paths.append(p)
        mf_list = _union_media_owed_lists(mf_list, _extract_media_owed_list(d))
        pp_list = _union_partial_pending_lists(pp_list, _extract_partial_pending_list(d))
    return {
        "media_functional_owed": mf_list,
        "partial_pending": pp_list,
        "paths": found_paths,
        "read_paths": read_paths,
        "target_paths": target_paths,
        "corrupt_paths": corrupt_paths,
        "unsupported_msgs": unsupported_msgs,
        "unsupported_paths": unsupported_paths,
        "unknown_ext_keys": unknown_ext_keys,
    }


def _write_media_owed_sidecar(cimp_mod, profile: str, ident: dict, eq: dict | None,
                              mf_list: list[dict], pp_list: list[dict],
                              live_macs: list[str] | set[str] | tuple[str, ...] | None = None, *,
                              replace_mf: bool = False, replace_partial: bool = False) -> list[str]:
    """Atomically persist media_functional_owed and partial_pending in mode-0600 sidecars outside *-burnstate.json."""
    try:
        if cimp_mod.config_path() == os.devnull:
            return []
    except Exception:
        pass
    cur = _load_media_owed_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=live_macs)
    if cur["corrupt_paths"] or cur["unsupported_paths"]:
        return []
    next_mf = _union_media_owed_lists(mf_list) if replace_mf else _union_media_owed_lists(cur["media_functional_owed"], mf_list)
    next_pp = _union_partial_pending_lists(pp_list) if replace_partial else _union_partial_pending_lists(cur["partial_pending"], pp_list)
    if not next_mf and not next_pp:
        if replace_mf or replace_partial:
            touched_dirs: set[str] = set()
            for rp in cur["read_paths"]:
                if os.path.lexists(rp):
                    try:
                        os.unlink(rp)
                        touched_dirs.add(os.path.abspath(os.path.dirname(rp)))
                    except OSError:
                        pass
            for dpath in sorted(touched_dirs):
                try:
                    _fsync_dir(dpath)
                except OSError:
                    pass
        return []
    out: dict = {
        "burnstate_format": BURNSTATE_FORMAT_VERSION,
        "sidecar_kind": "media_owed",
        "updated_at": _utc_now_iso(),
    }
    _apply_current_identity(out, profile, ident, live_macs=live_macs)
    _set_media_owed_list(out, next_mf)
    _set_partial_pending_list(out, next_pp)
    payload = (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8")
    written: list[str] = []
    targets = list(cur["target_paths"])
    if replace_mf or replace_partial:
        for rp in cur["paths"]:
            if rp not in targets:
                targets.append(rp)
    for p in targets:
        _write_private_bytes(p, payload, mode=0o600)
        written.append(p)
    return written


def check_no_extended_state(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None,
                            bs: dict | None = None, for_cycle: bool = False) -> tuple[bool, str]:
    """In repo-ext, media_functional_owed and partial_pending are natively enforced; fail closed only on corrupt or unknown future extended sidecars.

    for_cycle: a cold cycle ([C] / ./cimp cycle) quarantines this bench's own bad sidecars, so those do not refuse it.
    """
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    msc = _load_media_owed_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)
    bad = list(msc["corrupt_paths"]) + list(msc["unsupported_paths"])
    if for_cycle and bad:
        _own, foreign = _split_quarantinable_sidecars(
            cimp_mod, profile, ident, eq, eff_live, bad, msc["target_paths"],
        )
        if not foreign:
            if msc["unknown_ext_keys"]:
                return False, _format_extended_state_refusal("unknown_keys=%s" % ",".join(msc["unknown_ext_keys"]))
            return True, ""
    if msc["corrupt_paths"]:
        return False, _format_corrupt_refusal(msc["corrupt_paths"])
    if msc["unsupported_paths"]:
        return False, _format_unsupported_format_refusal("; ".join(msc["unsupported_msgs"]), msc["unsupported_paths"])
    if msc["unknown_ext_keys"]:
        return False, _format_extended_state_refusal("unknown_keys=%s" % ",".join(msc["unknown_ext_keys"]))
    return True, ""


def anchor_cache_path(cimp_mod, profile: str) -> str:
    bdir = _bench_state_dir(cimp_mod, profile)
    if bdir:
        return os.path.join(bdir, "anchor-cache.json")
    return os.path.join(cimp_mod.profile_dir(profile), "anchor-cache.json")


def load_anchor_cache(cimp_mod, profile: str) -> dict:
    """Load persisted anchor-cache.json (mode 0600); returns {'_corrupt': path} if corrupt."""
    p = anchor_cache_path(cimp_mod, profile)
    empty = {"profiles": {}, "macs": {}, "by_bench_id": {}, "by_mac": {}}
    if not os.path.lexists(p):
        return empty
    try:
        with open(p, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        out = dict(empty)
        out["_corrupt"] = p
        return out
    if not isinstance(d, dict):
        out = dict(empty)
        out["_corrupt"] = p
        return out
    profs = d.get("profiles") if isinstance(d.get("profiles"), dict) else {}
    macs = d.get("macs") if isinstance(d.get("macs"), dict) else {}
    by_bid = d.get("by_bench_id") if isinstance(d.get("by_bench_id"), dict) else {}
    by_mac = d.get("by_mac") if isinstance(d.get("by_mac"), dict) else {}
    bmc = d.get("bmc") if isinstance(d.get("bmc"), dict) else {}
    return {"profiles": profs, "macs": macs, "by_bench_id": by_bid, "by_mac": by_mac, "bmc": bmc, "_path": p}


def _cached_live_macs_for_profile(cimp_mod, profile: str, ident: dict | None = None) -> list[str]:
    """Read-only lookup of cached physical live_macs for profile from anchor-cache.json (only if consistent with config mac_set)."""
    cache = load_anchor_cache(cimp_mod, profile)
    if cache.get("_corrupt"):
        return []
    local_macs = set((ident or {}).get("mac_set") or ())
    prof_rec = (cache.get("profiles") or {}).get(str(profile or "default"))
    if isinstance(prof_rec, dict):
        lm = _canon_mac_list(prof_rec.get("live_macs") or prof_rec.get("nic_macs"))
        if lm and (not local_macs or bool(set(lm) & local_macs)):
            return lm
    for m in sorted(local_macs):
        m_rec = (cache.get("macs") or {}).get(m)
        if isinstance(m_rec, dict) and not m_rec.get("superseded"):
            lm = _canon_mac_list(m_rec.get("live_macs") or m_rec.get("nic_macs"))
            if lm and (m in lm):
                return lm
    return []


def cached_wire_macs_for_profile(cimp_mod, profile: str) -> list[str]:
    """Return cached OS-set/cloned wire MACs last observed on this profile's bench (ARP discovery hint only, never identity)."""
    cache = load_anchor_cache(cimp_mod, profile)
    if cache.get("_corrupt"):
        return []
    ent = (cache.get("profiles") or {}).get(str(profile or "default"))
    if not isinstance(ent, dict):
        return []
    out: list[str] = []
    for raw in (ent.get("wire_macs") or ()):
        if isinstance(raw, str):
            m = _canon_mac(raw)
            if m and m not in out:
                out.append(m)
    return out


def cache_profile_wire_macs(cimp_mod, profile: str, wire_macs: list[str] | tuple[str, ...]) -> None:
    """Update only this profile's cached wire_macs ARP-discovery hints in anchor-cache.json (never alters identity maps)."""
    norm_wire = sorted({_canon_mac(m) for m in (wire_macs or ()) if isinstance(m, str) and _canon_mac(m)})
    if not norm_wire:
        return
    try:
        if cimp_mod.config_path() == os.devnull:
            return
    except Exception:
        pass
    p = anchor_cache_path(cimp_mod, profile)
    cur = load_anchor_cache(cimp_mod, profile)
    if cur.get("_corrupt"):
        return
    profs = dict(cur.get("profiles") or {})
    pkey = str(profile or "default")
    ent = dict(profs.get(pkey) or {}) if isinstance(profs.get(pkey), dict) else {}
    if ent.get("wire_macs") == norm_wire:
        return
    ent["wire_macs"] = norm_wire
    ent["wire_ts"] = _utc_now_iso()
    profs[pkey] = ent
    doc = {k: cur.get(k) or {} for k in ("profiles", "macs", "by_bench_id", "by_mac")}
    doc["profiles"] = profs
    if cur.get("bmc"):
        doc["bmc"] = dict(cur["bmc"])
    try:
        _write_private_bytes(p, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    except OSError:
        pass


def _anchor_cache_prior_ids(cache: dict, profile: str, live_macs: set[str], local_macs: set[str]) -> list[str]:
    """Return sorted unique prior bench_ids recorded in anchor-cache.json for this profile or physical NICs."""
    ids: set[str] = set()
    prof_rec = (cache.get("profiles") or {}).get(str(profile or "default"))
    if isinstance(prof_rec, dict):
        pid = _canon_bench_id(prof_rec.get("bench_id") or "")
        pmacs = set(_canon_mac_list(prof_rec.get("live_macs") or prof_rec.get("nic_macs")))
        if pid and (not live_macs or not pmacs or bool(pmacs & live_macs)):
            ids.add(pid)
    for m in sorted(live_macs | local_macs):
        m_rec = (cache.get("macs") or {}).get(m)
        if isinstance(m_rec, dict):
            mid = _canon_bench_id(m_rec.get("bench_id") or "")
            if mid:
                ids.add(mid)
        bm = (cache.get("by_mac") or {}).get(m)
        if isinstance(bm, list):
            for x in bm:
                bid = _canon_bench_id(x)
                if bid:
                    ids.add(bid)
    return sorted(ids)


def _anchor_cache_seen_sets(cache: dict, bench_id: str) -> list[set[str]]:
    """Every current (not owner-superseded) physical NIC set recorded in anchor-cache.json for bench_id."""
    bid = _canon_bench_id(bench_id)
    seen_sets: list[set[str]] = []
    if not bid:
        return seen_sets
    bid_entry = (cache.get("by_bench_id") or {}).get(bid)
    if isinstance(bid_entry, dict):
        raw_sets = bid_entry.get("mac_sets")
        if isinstance(raw_sets, list):
            for item in raw_sets:
                s = set(_canon_mac_list(item))
                if s:
                    seen_sets.append(s)
    elif isinstance(bid_entry, list):
        for item in bid_entry:
            s = set(_canon_mac_list(item))
            if s:
                seen_sets.append(s)
    for container in (cache.get("profiles") or {}, cache.get("macs") or {}):
        if not isinstance(container, dict):
            continue
        for rec in container.values():
            if not isinstance(rec, dict):
                continue
            if _canon_bench_id(rec.get("bench_id") or "") != bid or rec.get("superseded"):
                continue
            s = set(_canon_mac_list(rec.get("live_macs") or rec.get("nic_macs") or rec.get("anchor_macs")))
            if s:
                seen_sets.append(s)
    return seen_sets


def _check_anchor_cache_clone(cache: dict, bench_id: str, live_macs: set[str],
                              usb_macs=()) -> tuple[bool, str]:
    """Refuse if bench_id was previously recorded in anchor-cache.json on disjoint or diverging physical NICs.

    A recorded USB NIC that is still present (usb_macs) counts as fitted: a USB-only bench that gained a non-USB NIC
    reports only the non-USB one in live_macs, while its recorded USB NIC is still plugged in.
    """
    bid = _canon_bench_id(bench_id)
    if not bid or not live_macs:
        return True, ""
    usb_present = set(_canon_mac_list(usb_macs))
    for prev_s in _anchor_cache_seen_sets(cache, bid):
        fitted = set(live_macs) | (usb_present & prev_s)
        if not (prev_s & fitted):
            return (
                False,
                "REFUSED: bench_id %r was previously recorded in anchor-cache.json on disjoint physical NIC MAC(s) %s, "
                "but live bench reports %s (cloned image or moved drive)"
                % (bid, ",".join(sorted(prev_s)), ",".join(sorted(fitted))),
            )
        if (prev_s - fitted) and (fitted - prev_s):
            return (
                False,
                "REFUSED: bench_id %r was previously recorded in anchor-cache.json on diverging physical NIC MAC(s) %s, "
                "but live bench reports %s (NIC swap or cloned bench)"
                % (bid, ",".join(sorted(prev_s)), ",".join(sorted(fitted))),
            )
    return True, ""


def record_anchor_cache(cimp_mod, profile: str, bench_id: str = "", nic_macs: list[str] | None = None,
                        mac_set: list[str] | None = None, *, live_macs: list[str] | None = None,
                        anchor_macs: list[str] | None = None, usb_macs: list[str] | None = None,
                        wire_macs: list[str] | None = None,
                        supersede: bool = False) -> str:
    """Atomically record physical live_macs, bench_id, anchor_macs and global by_bench_id/by_mac history (mode 0600).

    supersede=True (only from owner-typed REANCHOR / REPLACE NICS, after the written anchor read back) moves every
    other NIC set recorded for bench_id to superseded_mac_sets and marks the per-MAC records of NICs no longer fitted
    superseded: kept for audit, skipped by the clone check.
    """
    bid = _canon_bench_id(bench_id)
    norm_live = _canon_mac_list(live_macs if live_macs is not None else nic_macs)
    norm_anchor = _canon_mac_list(anchor_macs)
    norm_macs = _canon_mac_list(mac_set)
    if not bid and not norm_live:
        return ""
    try:
        if cimp_mod.config_path() == os.devnull:
            return ""
    except Exception:
        pass
    p = anchor_cache_path(cimp_mod, profile)
    cur = load_anchor_cache(cimp_mod, profile)
    if cur.get("_corrupt"):
        return ""
    stamp = _utc_now_iso()
    rec = {
        "bench_id": bid,
        "live_macs": norm_live,
        "nic_macs": norm_live,
        "anchor_macs": norm_anchor,
        "ts": stamp,
    }
    norm_usb = [m for m in _canon_mac_list(usb_macs) if m not in norm_live]
    norm_wire = sorted({
        _canon_mac(m) for m in (wire_macs or ())
        if isinstance(m, str) and _canon_mac(m) and _canon_mac(m) not in norm_live
    })
    profs = dict(cur.get("profiles") or {})
    macs_map = dict(cur.get("macs") or {})
    by_bid = dict(cur.get("by_bench_id") or {})
    by_mac = dict(cur.get("by_mac") or {})
    prof_rec = dict(rec)
    if norm_usb:
        prof_rec["usb_macs"] = norm_usb
    if norm_wire:
        prof_rec["wire_macs"] = norm_wire
    else:
        prev_prof = profs.get(str(profile or "default"))
        if isinstance(prev_prof, dict) and prev_prof.get("wire_macs") and wire_macs is None:
            prof_rec["wire_macs"] = list(prev_prof["wire_macs"])
    profs[str(profile or "default")] = prof_rec
    if supersede and bid:
        for m, m_old in list(macs_map.items()):
            if (isinstance(m_old, dict) and _canon_bench_id(m_old.get("bench_id") or "") == bid
                    and m not in norm_live):
                macs_map[m] = dict(m_old, superseded=stamp)
    for m in sorted(set(norm_live) | set(norm_macs)):
        prev_m = macs_map.get(m) if isinstance(macs_map.get(m), dict) else {}
        m_rec = dict(rec)
        if not bid and prev_m.get("bench_id"):
            m_rec["bench_id"] = prev_m["bench_id"]
        macs_map[m] = m_rec
    if bid:
        prev_b = by_bid.get(bid)
        existing_sets: list[list[str]] = []
        superseded_sets: list[list[str]] = []
        if isinstance(prev_b, dict) and isinstance(prev_b.get("superseded_mac_sets"), list):
            superseded_sets = [c for c in (_canon_mac_list(x) for x in prev_b["superseded_mac_sets"]) if c]
        if isinstance(prev_b, dict) and isinstance(prev_b.get("mac_sets"), list):
            for item in prev_b["mac_sets"]:
                c = _canon_mac_list(item)
                if c and c not in existing_sets:
                    existing_sets.append(c)
        elif isinstance(prev_b, list):
            for item in prev_b:
                c = _canon_mac_list(item)
                if c and c not in existing_sets:
                    existing_sets.append(c)
        if supersede and norm_live:
            superseded_sets += [c for c in existing_sets if c != norm_live and c not in superseded_sets]
            existing_sets = []
        if norm_live and norm_live not in existing_sets:
            existing_sets.append(norm_live)
        by_bid[bid] = {"mac_sets": existing_sets, "last_ts": stamp}
        if superseded_sets:
            by_bid[bid]["superseded_mac_sets"] = superseded_sets
        for m in sorted(set(norm_live) | set(norm_anchor)):
            cur_ids = [x for x in (by_mac.get(m) or []) if isinstance(x, str) and _canon_bench_id(x)]
            if bid not in cur_ids:
                cur_ids.append(bid)
            by_mac[m] = sorted(set(cur_ids))
    doc = {"profiles": profs, "macs": macs_map, "by_bench_id": by_bid, "by_mac": by_mac}
    if cur.get("bmc"):
        doc["bmc"] = dict(cur["bmc"])
    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_private_bytes(p, payload, mode=0o600)
    return p


_BMC_LAN_MAC_RE = re.compile(r"^\s*MAC Address\s*:\s*(\S+)\s*$", re.M)


def read_bmc_lan_mac(eff: dict, env: dict | None = None, timeout: int = 20) -> tuple[str, str]:
    """(mac, '') from `ipmitool ... lan print` at the configured ipmi_host, else ('', why)."""
    host = str(eff.get("ipmi_host") or "").strip()
    user = str(eff.get("ipmi_user") or "").strip()
    pf = os.path.expanduser(str(eff.get("ipmi_passfile") or "").strip())
    if not (host and user and pf):
        return "", "power=ipmi needs ipmi_host, ipmi_user and ipmi_passfile"
    opts = str(eff.get("ipmi_opts") or "").split() or ["-I", "lanplus"]
    cmd = ["ipmitool"] + opts + ["-H", host, "-U", user, "-f", pf, "lan", "print"]
    try:
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "", "ipmitool lan print failed (%s)" % e
    # BMC identity, not bench-NIC identity: a locally administered BMC LAN MAC is recordable; multicast never is.
    # Parse stdout before rejecting rc != 0: ipmitool 1.8.19 on some BMCs (e.g. Supermicro H12SSL-NT)
    # prints a valid MAC Address line and then exits rc=1 on unsupported trailing LAN parameters.
    macs = sorted({m for m in (_canon_mac(x) for x in _BMC_LAN_MAC_RE.findall(p.stdout or ""))
                   if m and not int(m[:2], 16) & 0x01})
    if len(macs) == 1:
        return macs[0], ""
    if p.returncode != 0:
        return "", "ipmitool lan print rc=%d" % p.returncode
    return "", "ipmitool lan print did not report exactly one BMC LAN MAC"


def _bmc_offline_exit(prof: str) -> str:
    return ("power the bench fully off and on by hand (BMC console or the power switch) until SSH answers, then run "
            "`./cimp --profile %s cycle` (Stage 7 [C]) while the bench is reachable; the armed marker clears only after "
            "that verified cold cycle" % prof)


def _bmc_mismatch_exit(prof: str) -> str:
    return ("if ipmi_host now reaches another machine's BMC (for example after a DHCP move), point it at this bench's "
            "BMC with `./cimp --profile %s config --set ipmi_host=<address>` (the address of this bench's BMC); if "
            "this bench's BMC really was replaced, set ipmi_host the same way: any `config --set ipmi_host=...` forgets "
            "the recorded BMC LAN MAC, and the next verified reachable cold cycle records the new one" % prof)


def _recorded_bmc_mac(cimp_mod, prof: str) -> tuple[str, dict]:
    cache = load_anchor_cache(cimp_mod, prof)
    rec = (cache.get("bmc") or {}).get(prof) if not cache.get("_corrupt") else None
    return (_canon_mac(rec.get("mac") or "") if isinstance(rec, dict) else ""), cache


def bmc_recorded_mac_check(cimp_mod, profile: str, eff: dict, env: dict | None = None) -> tuple[bool, str]:
    """Before the typed CYCLE confirmation: refuse when the BMC at ipmi_host reports a LAN MAC other than the one
    recorded for this profile (it may power another machine). An unreadable BMC is left to bmc_cycle_precheck."""
    prof = str(profile or "default")
    if str((eff or {}).get("power") or "") != "ipmi":
        return True, ""
    cached, _cache = _recorded_bmc_mac(cimp_mod, prof)
    if not cached:
        return True, ""
    host = str(eff.get("ipmi_host") or "").strip()
    mac, _why = read_bmc_lan_mac(eff, env=env)
    if not mac:
        return True, ""
    if mac != cached:
        return False, ("REFUSED: the BMC at ipmi_host %s reports LAN MAC %s, but this bench's BMC was recorded as %s "
                       "(it may be another machine, nothing was powered); %s" % (host, mac, cached, _bmc_mismatch_exit(prof)))
    return True, "BMC at ipmi_host %s matches the recorded LAN MAC %s" % (host, mac)


def forget_bmc_identity(cimp_mod, profile: str) -> bool:
    """Drop the recorded BMC LAN MAC of profile (its ipmi_host was set again); True when one was removed."""
    prof = str(profile or "default")
    try:
        if cimp_mod.config_path() == os.devnull:
            return False
    except Exception:
        pass
    cur = load_anchor_cache(cimp_mod, prof)
    if cur.get("_corrupt") or prof not in (cur.get("bmc") or {}):
        return False
    bmc = dict(cur.get("bmc") or {})
    bmc.pop(prof, None)
    doc = {k: cur.get(k) or {} for k in ("profiles", "macs", "by_bench_id", "by_mac")}
    if bmc:
        doc["bmc"] = bmc
    _write_private_bytes(anchor_cache_path(cimp_mod, prof),
                         (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    return True


def bmc_cycle_precheck(cimp_mod, profile: str, eff: dict, *, offline: bool,
                       env: dict | None = None) -> tuple[bool, str, str]:
    """Before an IPMI cold cycle: (ok, message, bmc_mac read now).

    Offline (bench SSH unreachable) the BMC answering at ipmi_host must report the LAN MAC recorded for this profile
    after an earlier verified IPMI cold cycle, else refuse: nothing else proves that BMC powers this bench. Online a
    recorded MAC that differs refuses too (bmc_recorded_mac_check already ran before the typed confirmation); with no
    recorded MAC the read is informational and record_bmc_identity stores it once the cycle verifies on the NIC gate.
    """
    prof = str(profile or "default")
    if str((eff or {}).get("power") or "") != "ipmi":
        return True, "", ""
    cached, cache = _recorded_bmc_mac(cimp_mod, prof)
    host = str(eff.get("ipmi_host") or "").strip()
    if offline and not cached:
        if cache.get("_corrupt"):
            return False, ("REFUSED: anchor-cache.json is corrupt (%s), so the BMC of this bench cannot be checked; %s"
                           % (cache["_corrupt"], _bmc_offline_exit(prof))), ""
        return False, ("REFUSED: offline IPMI cold cycle needs the BMC LAN MAC recorded at an earlier verified cold cycle "
                       "of profile %r, and none is recorded; %s" % (prof, _bmc_offline_exit(prof))), ""
    mac, why = read_bmc_lan_mac(eff, env=env)
    if not offline:
        if mac and cached and mac != cached:
            return False, ("REFUSED: the BMC at ipmi_host %s reports LAN MAC %s, but this bench's BMC was recorded as %s "
                           "(it may be another machine, nothing was powered); %s"
                           % (host, mac, cached, _bmc_mismatch_exit(prof))), mac
        return True, "", mac
    if not mac:
        return False, ("REFUSED: could not read the BMC LAN MAC at ipmi_host %s (%s); %s"
                       % (host, why, _bmc_offline_exit(prof))), mac
    if mac != cached:
        return False, ("REFUSED: the BMC at ipmi_host %s reports LAN MAC %s, but this bench's BMC was recorded as %s "
                       "(it may be another machine); %s; %s"
                       % (host, mac, cached, _bmc_mismatch_exit(prof), _bmc_offline_exit(prof))), mac
    return True, "BMC at ipmi_host %s matches the recorded LAN MAC %s" % (host, mac), mac


def record_bmc_identity(cimp_mod, profile: str, eff: dict, bmc_mac: str) -> str:
    """Record the BMC LAN MAC read before a cold cycle that then verified on the live NIC gate (anchor-cache.json)."""
    prof = str(profile or "default")
    mac = _canon_mac(bmc_mac)
    if not mac or str((eff or {}).get("power") or "") != "ipmi":
        return ""
    try:
        if cimp_mod.config_path() == os.devnull:
            return ""
    except Exception:
        pass
    p = anchor_cache_path(cimp_mod, prof)
    cur = load_anchor_cache(cimp_mod, prof)
    if cur.get("_corrupt"):
        return ""
    bmc = dict(cur.get("bmc") or {})
    bmc[prof] = {"mac": mac, "ipmi_host": str(eff.get("ipmi_host") or "").strip(), "ts": _utc_now_iso()}
    doc = {k: cur.get(k) or {} for k in ("profiles", "macs", "by_bench_id", "by_mac")}
    doc["bmc"] = bmc
    _write_private_bytes(p, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    return p


def _summarize_burnstate_dict(raw: dict | None, path: str, *, corrupt: bool = False) -> dict:
    """Build a concise summary dict of owed state in a burnstate or sidecar file."""
    rec_sum = {
        "path": os.path.abspath(path) if path else "",
        "armed_boot_id": "",
        "verify_required": 0,
        "suspect": 0,
        "replan_required": 0,
        "extended": [],
        "source_profile": "",
        "bench_id": "",
        "bench_mac": "",
        "mac_set": [],
        "live_macs": [],
    }
    if corrupt or not isinstance(raw, dict):
        rec_sum["corrupt"] = True
        return rec_sum
    ri = _identity_from_dict(raw)
    rec_sum["armed_boot_id"] = (raw.get("armed_boot_id") or "").strip()
    rec_sum["verify_required"] = len(_extract_vr_list(raw))
    rec_sum["suspect"] = len(_extract_susp_list(raw))
    rec_sum["replan_required"] = len(_extract_replan_list(raw))
    rec_sum["media_functional_owed"] = len(_extract_media_owed_list(raw))
    rec_sum["partial_pending"] = len(_extract_partial_pending_list(raw))
    rec_sum["extended"] = _record_has_extended_state(raw)
    rec_sum["source_profile"] = str(raw.get("source_profile") or "")
    rec_sum["bench_id"] = str(ri.get("bench_id") or "")
    rec_sum["bench_mac"] = str(ri.get("bench_mac") or "")
    rec_sum["mac_set"] = list(ri.get("mac_set") or [])
    rec_sum["live_macs"] = _extract_live_macs(raw)
    return rec_sum


def _record_has_mac_stamp(raw) -> bool:
    """True when a burnstate record names at least one NIC MAC (mac_set / bench_mac / wol_mac or recorded live_macs)."""
    if not isinstance(raw, dict):
        return False
    return bool(_identity_from_dict(raw).get("mac_set") or _extract_live_macs(raw))


def find_unidentified_owed_records(cimp_mod, *, profile: str = "") -> list[dict]:
    """Scan all profile burnstate files and bench-state legacy files for owed/corrupt state not attributable by NIC MAC.

    With a profile given, an owing record that carries no NIC MAC stamp (identity-less, or bench_id-only from earlier
    builds) is reported whenever ANOTHER profile owns it, even if that profile now configures an identity: a config
    identity is an expectation, not proof of which physical bench the record came from. Such records block every
    profile until the owning profile passes a live gate on its own bench (which stamps them with the live NICs) or the
    owner absorbs them with REBIND. The given profile's own unstamped records are self-attributed (stamped with the
    live NICs at its next successful live gate) unless the profile has no identity at all.
    """
    cfg_profiles = _load_config_profiles(cimp_mod)
    self_prof = str(profile or "").strip()
    ref_prof = str(profile or "default")
    pd_ref = os.path.abspath(cimp_mod.profile_dir(ref_prof))
    profiles_root = os.path.dirname(pd_ref)
    bdir = _bench_state_dir(cimp_mod, ref_prof)

    found: list[dict] = []
    seen_paths: set[str] = set()

    def _add(source: str, owner_prof: str, fpath: str, summ: dict):
        ap = os.path.abspath(fpath)
        if ap in seen_paths:
            return
        seen_paths.add(ap)
        found.append({
            "source": source,
            "profile": owner_prof,
            "path": ap,
            "summary": summ,
        })

    prof_names: set[str] = set()
    for name in cfg_profiles.keys():
        if isinstance(name, str) and name.strip():
            prof_names.add(name.strip())
    if os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        try:
            for name in os.listdir(profiles_root):
                if os.path.isdir(os.path.join(profiles_root, name)):
                    prof_names.add(name)
        except OSError:
            pass

    def _foreign_unstamped(owner: str, raw) -> bool:
        return bool(self_prof) and owner != self_prof and not _record_has_mac_stamp(raw)

    for pname in sorted(prof_names):
        pcfg = cfg_profiles.get(pname) if isinstance(cfg_profiles.get(pname), dict) else {}
        p_ident = _identity_from_dict(pcfg)
        p_has_id = _identity_nonempty(p_ident)
        if os.path.basename(profiles_root) == "profiles":
            pdir = os.path.join(profiles_root, pname)
        else:
            try:
                pdir = cimp_mod.profile_dir(pname)
            except Exception:
                continue
        if not os.path.isdir(pdir):
            continue
        cand_files: list[str] = []
        for fn in ("bench-burnstate.json", "burnstate.json", "burnstate.media-owed.json"):
            fp = os.path.join(pdir, fn)
            if os.path.lexists(fp) and fp not in cand_files:
                cand_files.append(fp)
        for fp in sorted(glob.glob(os.path.join(pdir, "*-burnstate.json"))):
            if _is_profile_sidecar_file(fp):
                continue
            if fp not in cand_files:
                cand_files.append(fp)
        for fp in cand_files:
            bn = os.path.basename(fp)
            if bn == "burnstate.media-owed.json":
                non_empty, raw = _extended_sidecar_has_data(fp)
                if not non_empty:
                    continue
                r_ident = _identity_from_dict(raw) if isinstance(raw, dict) else {}
                if (not p_has_id and not _identity_nonempty(r_ident)) or _foreign_unstamped(pname, raw):
                    summ = _summarize_burnstate_dict(raw, fp, corrupt=(raw is None))
                    if not summ.get("extended"):
                        summ["extended"] = ["media_functional_owed"]
                    _add("profile:%s" % pname, pname, fp, summ)
                continue
            try:
                with open(fp, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                # An unreadable record may hold armed/verify state of any bench: a config identity on its owner never
                # releases it for a sibling (REBIND salvages it as unknown verify state).
                if not p_has_id or _foreign_unstamped(pname, None):
                    _add("profile:%s" % pname, pname, fp, _summarize_burnstate_dict(None, fp, corrupt=True))
                continue
            if not isinstance(raw, dict):
                if not p_has_id or _foreign_unstamped(pname, None):
                    _add("profile:%s" % pname, pname, fp, _summarize_burnstate_dict(None, fp, corrupt=True))
                continue
            owes = _record_has_owed_state(raw) or bool(_check_burnstate_format(raw, fp))
            if not owes:
                continue
            r_ident = _identity_from_dict(raw)
            if (not p_has_id and not _identity_nonempty(r_ident)) or _foreign_unstamped(pname, raw):
                _add("profile:%s" % pname, pname, fp, _summarize_burnstate_dict(raw, fp))

    if bdir and os.path.isdir(bdir):
        for fp in sorted(glob.glob(os.path.join(bdir, "*.json"))):
            if _is_non_burnstate_shared_file(fp):
                continue
            bn = os.path.basename(fp)
            try:
                with open(fp, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                if bn.startswith(("ep-", "host-", "ipmi-")):
                    _add("bench-state:%s" % bn, "", fp, _summarize_burnstate_dict(None, fp, corrupt=True))
                continue
            if not isinstance(raw, dict):
                if bn.startswith(("ep-", "host-", "ipmi-")):
                    _add("bench-state:%s" % bn, "", fp, _summarize_burnstate_dict(None, fp, corrupt=True))
                continue
            owes = _record_has_owed_state(raw) or bool(_check_burnstate_format(raw, fp))
            if not owes:
                continue
            r_ident = _identity_from_dict(raw)
            src_p = str(raw.get("source_profile") or "").strip()
            if self_prof:
                if _record_has_mac_stamp(raw):
                    continue
                if src_p == self_prof:
                    own_cfg = cfg_profiles.get(src_p) if isinstance(cfg_profiles.get(src_p), dict) else {}
                    if _identity_nonempty(r_ident) or _identity_nonempty(_identity_from_dict(own_cfg)):
                        continue
            else:
                if _identity_nonempty(r_ident):
                    continue
                owner_cfg = cfg_profiles.get(src_p) if (src_p and isinstance(cfg_profiles.get(src_p), dict)) else {}
                owner_ident = _identity_from_dict(owner_cfg) if owner_cfg else {}
                if _identity_nonempty(owner_ident):
                    continue
            src_label = ("profile:%s (%s)" % (src_p, bn)) if src_p else ("bench-state:%s" % bn)
            _add(src_label, src_p, fp, _summarize_burnstate_dict(raw, fp))

    return found


def check_unidentified_owed_records(cimp_mod, profile: str = "") -> tuple[bool, str]:
    """Fail closed if any configured profile without identity or legacy bench-state file owes state."""
    recs = find_unidentified_owed_records(cimp_mod, profile=profile)
    if not recs:
        return True, ""
    return False, _format_unidentified_owed_refusal(recs, profile=profile)


def _resolve_bench_equivalence(cimp_mod, profile: str, ident: dict, *,
                               live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Compute transitive equivalence on explicit (bench_id, mac_set) + physical live_macs across profiles and bench-state."""
    cur_prof = str(profile or "default")
    init_ids: set[str] = {ident["bench_id"]} if ident.get("bench_id") else set()
    init_macs: set[str] = set(ident.get("mac_set") or ())
    eff_live: set[str] = set(_canon_mac_list(live_macs))
    if not eff_live:
        eff_live = set(_cached_live_macs_for_profile(cimp_mod, cur_prof, ident=ident))
    empty_res = {
        "lock_key": "",
        "conflicts": [],
        "conflict_profiles": [],
        "conflict_files": [],
        "matched_profiles": {cur_prof},
        "bench_ids": set(init_ids),
        "bench_macs": set(init_macs | eff_live),
        "cfg_bench_ids": set(init_ids),
        "cfg_bench_macs": set(init_macs),
        "live_macs": set(eff_live),
        "closure_ident": dict(ident),
    }
    if not _identity_nonempty(ident) and not eff_live:
        return empty_res

    cfg_profiles = _load_config_profiles(cimp_mod)
    bdir = _bench_state_dir(cimp_mod, profile)

    all_ids: set[str] = set(init_ids)
    all_macs: set[str] = set(init_macs | eff_live)
    cfg_ids: set[str] = set(init_ids)
    cfg_macs: set[str] = set(init_macs)
    matched_profiles: set[str] = {cur_prof}
    conflicts: list[str] = []
    conflict_profiles: list[str] = []
    conflict_files: list[str] = []

    def _add_conflict(msg: str, *, other_prof: str = "", fpath: str = ""):
        if msg and msg not in conflicts:
            conflicts.append(msg)
        if other_prof and other_prof not in conflict_profiles:
            conflict_profiles.append(other_prof)
        if fpath and fpath not in conflict_files:
            conflict_files.append(fpath)

    prof_idents: dict[str, dict] = {}
    for name, pcfg in sorted(cfg_profiles.items()):
        if not isinstance(pcfg, dict):
            continue
        pi = _identity_from_dict(pcfg)
        if _identity_nonempty(pi):
            prof_idents[name] = pi

    # Config-only transitive closure first (stable across mutable burnstate writes for controller_lock_paths).
    cfg_matched: set[str] = {cur_prof}
    cfg_changed = True
    while cfg_changed:
        cfg_changed = False
        cur_cfg_agg = {
            "bench_id": sorted(cfg_ids)[0] if len(cfg_ids) == 1 else "",
            "bench_ids": set(cfg_ids),
            "mac_set": sorted(cfg_macs),
            "bench_macs": set(cfg_macs),
        }
        for name, pi in sorted(prof_idents.items()):
            if name in cfg_matched:
                continue
            rel = _compare_identities(cur_cfg_agg, pi)
            if rel.startswith("conflict:"):
                _add_conflict(
                    "profile %r conflicts with profile %r (%s)" % (cur_prof, name, rel.split(":", 1)[1]),
                    other_prof=name,
                )
                continue
            if rel == "match":
                cfg_matched.add(name)
                if pi.get("bench_id"):
                    cfg_ids.add(pi["bench_id"])
                cfg_macs.update(pi.get("mac_set") or ())
                cfg_changed = True

    # Anti-split multi-NIC check: if live physical NICs are known, flag any non-matching configured profile sharing them.
    if eff_live:
        cur_cfg_agg = {
            "bench_id": sorted(cfg_ids)[0] if len(cfg_ids) == 1 else "",
            "bench_ids": set(cfg_ids),
            "mac_set": sorted(cfg_macs),
            "bench_macs": set(cfg_macs),
        }
        for name, pi in sorted(prof_idents.items()):
            if name in cfg_matched:
                continue
            o_macs = set(pi.get("mac_set") or ())
            if o_macs and (o_macs & eff_live):
                rel = _compare_identities(cur_cfg_agg, pi)
                if rel != "match" and not cfg_macs:
                    _add_conflict(
                        "profile %r has no bench_mac and %s profile %r, which is bound to this bench's NIC(s) %s; "
                        "%s: use profile %r for this bench, or if profile %r belongs to another bench set its own NIC "
                        "with `./cimp --profile %s config --set bench_mac=<mac>`"
                        % (
                            cur_prof,
                            ("its bench_id %r differs from" % sorted(cfg_ids)[0]) if cfg_ids else "no bench_id to match",
                            name, ",".join(sorted(o_macs & eff_live)), ONE_PROFILE_PHRASE, name, cur_prof, cur_prof,
                        ),
                        other_prof=name,
                    )
                elif rel != "match":
                    _add_conflict(
                        "profile %r (MACs %s) and profile %r (MACs %s) target different NICs of the same physical bench "
                        "(live physical NICs: %s); %s"
                        % (
                            cur_prof,
                            ",".join(sorted(cfg_macs)) or "none",
                            name,
                            ",".join(sorted(o_macs)),
                            ",".join(sorted(eff_live)),
                            split_nic_exit(cur_prof, name, cfg_macs),
                        ),
                        other_prof=name,
                    )

    all_ids.update(cfg_ids)
    all_macs.update(cfg_macs)
    matched_profiles.update(cfg_matched)

    shared_records: list[tuple[str, dict, dict, bool]] = []
    if bdir and os.path.isdir(bdir):
        for p in sorted(glob.glob(os.path.join(bdir, "*.json"))):
            if _is_non_burnstate_shared_file(p):
                continue
            try:
                with open(p, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            ri = _identity_from_dict(raw)
            rec_live = set(_extract_live_macs(raw))
            if rec_live:
                merged_m = sorted(set(ri.get("mac_set") or ()) | rec_live)
                ri = dict(ri, mac_set=merged_m, bench_macs=set(merged_m))
            if _identity_nonempty(ri):
                shared_records.append((p, raw, ri, _record_has_owed_state(raw)))

    matched_shared: set[str] = set()
    changed = True
    while changed:
        changed = False
        cur_agg = {
            "bench_id": sorted(all_ids)[0] if len(all_ids) == 1 else "",
            "bench_ids": set(all_ids),
            "mac_set": sorted(all_macs),
            "bench_macs": set(all_macs),
        }
        for name, pi in sorted(prof_idents.items()):
            if name in matched_profiles:
                continue
            rel = _compare_identities(cur_agg, pi)
            if rel.startswith("conflict:"):
                _add_conflict(
                    "profile %r conflicts with profile %r (%s)" % (cur_prof, name, rel.split(":", 1)[1]),
                    other_prof=name,
                )
                continue
            if rel == "match":
                matched_profiles.add(name)
                if pi.get("bench_id"):
                    all_ids.add(pi["bench_id"])
                all_macs.update(pi.get("mac_set") or ())
                changed = True

        cur_agg = {
            "bench_id": sorted(all_ids)[0] if len(all_ids) == 1 else "",
            "bench_ids": set(all_ids),
            "mac_set": sorted(all_macs),
            "bench_macs": set(all_macs),
        }
        for p, raw, ri, owes in shared_records:
            if p in matched_shared:
                continue
            rel = _compare_identities(cur_agg, ri)
            if rel.startswith("conflict:"):
                if not owes:
                    continue
                src_p = str(raw.get("source_profile") or os.path.basename(p))
                _add_conflict(
                    "profile %r conflicts with bench-state %r (%s: %s)" % (cur_prof, src_p, p, rel.split(":", 1)[1]),
                    other_prof=str(raw.get("source_profile") or ""),
                    fpath=p,
                )
                continue
            if rel == "match":
                matched_shared.add(p)
                if owes:
                    if ri.get("bench_id"):
                        all_ids.add(ri["bench_id"])
                    all_macs.update(ri.get("mac_set") or ())
                    changed = True

    if cfg_ids:
        mat = "id:%s" % sorted(cfg_ids)[0]
    elif cfg_macs:
        mat = "mac:%s" % sorted(cfg_macs)[0]
    elif eff_live:
        mat = "mac:%s" % sorted(eff_live)[0]
    else:
        mat = ident.get("bench_key") or ""
    lock_key = hashlib.sha256(mat.encode("utf-8")).hexdigest()[:24] if mat else ""

    closure_ident = {
        "bench_id": sorted(all_ids)[0] if len(all_ids) == 1 else (ident.get("bench_id") or ""),
        "bench_ids": set(all_ids),
        "bench_mac": sorted(all_macs)[0] if all_macs else (ident.get("bench_mac") or ""),
        "mac_set": sorted(all_macs),
        "bench_macs": set(all_macs),
        "bench_key": lock_key or ident.get("bench_key") or "",
    }
    return {
        "lock_key": lock_key,
        "conflicts": conflicts,
        "conflict_profiles": conflict_profiles,
        "conflict_files": conflict_files,
        "matched_profiles": matched_profiles,
        "bench_ids": all_ids,
        "bench_macs": all_macs,
        "cfg_bench_ids": cfg_ids,
        "cfg_bench_macs": cfg_macs,
        "live_macs": set(eff_live),
        "closure_ident": closure_ident,
    }


def _bench_shared_paths(cimp_mod, profile: str, ident: dict, include_existing_matches: bool = False,
                        eq: dict | None = None,
                        live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[list[str], list[str], list[str]]:
    """Return (matching_shared_paths, conflict_messages, conflict_files) inside bench-state/.

    Writes ONLY bench-<sha(id)>.json and mac-<sha(mac)>.json (zero ep-*.json writes).
    On scan (include_existing_matches=True), includes legacy ep-*/host-*/ipmi-* mirrors belonging to this
    bench/profile so owed state migrates seamlessly before stale legacy files are unlinked.
    """
    bdir = _bench_state_dir(cimp_mod, profile)
    if not bdir:
        return [], [], []
    eff_live = set(_canon_mac_list(live_macs))
    if eq:
        eff_live.update(eq.get("live_macs") or ())
    out: list[str] = []
    conflicts: list[str] = []
    conflict_files: list[str] = []
    cur_prof = str(profile or "default")

    def _add_path(p: str):
        ap = os.path.abspath(p)
        if ap not in out:
            out.append(ap)

    has_id = _identity_nonempty(ident) or bool(eff_live)
    if has_id:
        if ident.get("bench_id"):
            _add_path(os.path.join(bdir, "bench-%s.json" % hashlib.sha256(ident["bench_id"].encode("utf-8")).hexdigest()[:16]))
        for mac in sorted(set(ident.get("mac_set") or ()) | eff_live):
            _add_path(os.path.join(bdir, "mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24]))

    cmp_ident = eq["closure_ident"] if (eq and eq.get("closure_ident")) else ident
    matched_profs = set(eq.get("matched_profiles") or {cur_prof}) if eq else {cur_prof}
    if eq and has_id:
        for bid in sorted(eq.get("bench_ids") or ()):
            p = os.path.join(bdir, "bench-%s.json" % hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16])
            if include_existing_matches or os.path.lexists(p):
                _add_path(p)
        for mac in sorted(eq.get("bench_macs") or ()):
            p = os.path.join(bdir, "mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24])
            if include_existing_matches or os.path.lexists(p):
                _add_path(p)

    if include_existing_matches and os.path.isdir(bdir):
        for p in sorted(glob.glob(os.path.join(bdir, "*.json"))):
            if _is_non_burnstate_shared_file(p):
                continue
            try:
                with open(p, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            ri = _identity_from_dict(raw)
            rec_live = set(_extract_live_macs(raw))
            if rec_live:
                merged_m = sorted(set(ri.get("mac_set") or ()) | rec_live)
                ri = dict(ri, mac_set=merged_m, bench_macs=set(merged_m))
            bn = os.path.basename(p)
            is_legacy_ep = bn.startswith(("ep-", "host-", "ipmi-"))
            if is_legacy_ep and not _identity_nonempty(ri):
                src_p = str(raw.get("source_profile") or "").strip()
                if src_p and src_p in matched_profs:
                    _add_path(p)
                continue
            if not has_id or not _identity_nonempty(ri):
                continue
            rel = _compare_identities(cmp_ident, ri)
            if rel.startswith("conflict:"):
                if not _record_has_owed_state(raw):
                    continue
                src_p = str(raw.get("source_profile") or bn)
                msg = "profile %r conflicts with bench-state %r (%s: %s)" % (
                    profile, src_p, p, rel.split(":", 1)[1],
                )
                if msg not in conflicts:
                    conflicts.append(msg)
                if p not in conflict_files:
                    conflict_files.append(p)
            elif rel == "match":
                _add_path(p)
    return out, conflicts, conflict_files


def _legacy_shared_mirrors_to_unlink(cimp_mod, profile: str, ident: dict, eq: dict | None = None,
                                     live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return existing legacy ep-*/host-*/ipmi-* files in bench-state/ owned by this bench/profile for post-migration unlink."""
    sh_paths, _c, _cf = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=live_macs,
    )
    return [p for p in sh_paths if os.path.basename(p).startswith(("ep-", "host-", "ipmi-")) and os.path.lexists(p)]


def _matching_sibling_burnstate_paths(cimp_mod, profile: str, ident: dict,
                                      eq: dict | None = None,
                                      live_macs: list[str] | set[str] | tuple[str, ...] | None = None
                                      ) -> tuple[list[tuple[str, str]], list[str], list[str], list[str]]:
    """Return ([(sibling_profile, path), ...], conflicts, conflict_profiles, conflict_files) for same-bench siblings."""
    eff_live = set(_canon_mac_list(live_macs))
    if eq:
        eff_live.update(eq.get("live_macs") or ())
    if not _identity_nonempty(ident) and not eff_live:
        return [], [], [], []
    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    profiles_root = os.path.dirname(pd)
    if os.path.basename(profiles_root) != "profiles" or not os.path.isdir(profiles_root):
        return [], [], [], []
    cfg_profiles = _load_config_profiles(cimp_mod)
    cmp_ident = dict(eq["closure_ident"]) if (eq and eq.get("closure_ident")) else dict(ident)
    if eff_live:
        all_m = sorted(set(cmp_ident.get("mac_set") or ()) | eff_live)
        cmp_ident["mac_set"] = all_m
        cmp_ident["bench_macs"] = set(all_m)
    eq_matched = set(eq.get("matched_profiles") or set()) if eq else set()

    matches: list[tuple[str, str]] = []
    seen_paths: set[str] = set()
    conflicts: list[str] = []
    conflict_profiles: list[str] = []
    conflict_files: list[str] = []
    try:
        sib_names = sorted(os.listdir(profiles_root))
    except OSError:
        return [], [], [], []
    for name in sib_names:
        sib_dir = os.path.join(profiles_root, name)
        if os.path.abspath(sib_dir) == pd or not os.path.isdir(sib_dir):
            continue
        prof_cfg = cfg_profiles.get(name) if isinstance(cfg_profiles.get(name), dict) else {}
        cfg_matches = name in eq_matched
        if not cfg_matches and prof_cfg:
            cfg_rel = _compare_identities(cmp_ident, _identity_from_dict(prof_cfg))
            if cfg_rel.startswith("conflict:"):
                msg = "profile %r conflicts with profile %r (%s)" % (profile, name, cfg_rel.split(":", 1)[1])
                if msg not in conflicts:
                    conflicts.append(msg)
                if name not in conflict_profiles:
                    conflict_profiles.append(name)
                sib_p = os.path.join(sib_dir, "bench-burnstate.json")
                if os.path.lexists(sib_p) and sib_p not in conflict_files:
                    conflict_files.append(sib_p)
                continue
            cfg_matches = (cfg_rel == "match")
        sib_files = []
        primary_sib = os.path.join(sib_dir, "bench-burnstate.json")
        if os.path.lexists(primary_sib):
            sib_files.append(primary_sib)
        for p in sorted(glob.glob(os.path.join(sib_dir, "*-burnstate.json"))):
            if _is_profile_sidecar_file(p):
                continue
            if p not in sib_files:
                sib_files.append(p)
        for p in sib_files:
            if cfg_matches:
                if p not in seen_paths:
                    seen_paths.add(p)
                    matches.append((name, p))
                continue
            try:
                with open(p, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            ri = _identity_from_dict(raw)
            rec_live = set(_extract_live_macs(raw))
            if rec_live:
                merged_m = sorted(set(ri.get("mac_set") or ()) | rec_live)
                ri = dict(ri, mac_set=merged_m, bench_macs=set(merged_m))
            rel = _compare_identities(cmp_ident, ri)
            if rel.startswith("conflict:"):
                if not _record_has_owed_state(raw):
                    continue
                msg = "profile %r conflicts with profile %r (%s: %s)" % (
                    profile, name, p, rel.split(":", 1)[1],
                )
                if msg not in conflicts:
                    conflicts.append(msg)
                if name not in conflict_profiles:
                    conflict_profiles.append(name)
                if p not in conflict_files:
                    conflict_files.append(p)
            elif rel == "match" and p not in seen_paths:
                seen_paths.add(p)
                matches.append((name, p))
    return matches, conflicts, conflict_profiles, conflict_files


def controller_lock_paths(cimp_mod, profile: str, cfg: dict | None = None, *,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return deterministically sorted lock paths from (bench_id, mac_set, live_macs) + profile bench.lock.

    Raises BenchIdentityConflictError if conflicting profiles or owing burnstate files exist.
    """
    profile_lock = os.path.abspath(os.path.join(cimp_mod.profile_dir(profile), "bench.lock"))
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    bdir = _bench_state_dir(cimp_mod, profile)
    if not bdir or (not _identity_nonempty(ident) and not eff_live):
        return [profile_lock]
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    conflicts = list(eq["conflicts"])
    conflict_profiles = list(eq["conflict_profiles"])
    conflict_files = list(eq["conflict_files"])
    _sh, sh_conf, sh_files = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
    )
    for c in sh_conf:
        if c not in conflicts:
            conflicts.append(c)
    for fp in sh_files:
        if fp not in conflict_files:
            conflict_files.append(fp)
    _sib, sib_conf, sib_profs, sib_files = _matching_sibling_burnstate_paths(
        cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
    )
    for c in sib_conf:
        if c not in conflicts:
            conflicts.append(c)
    for pn in sib_profs:
        if pn not in conflict_profiles:
            conflict_profiles.append(pn)
    for fp in sib_files:
        if fp not in conflict_files:
            conflict_files.append(fp)
    if conflicts:
        raise BenchIdentityConflictError(
            "; ".join(conflicts), profiles=conflict_profiles, files=conflict_files, profile=profile,
        )

    lock_paths: set[str] = {profile_lock}
    for bid in sorted(eq["cfg_bench_ids"]):
        lock_paths.add(os.path.abspath(os.path.join(
            bdir, "id-%s.lock" % hashlib.sha256(bid.encode("utf-8")).hexdigest()[:16],
        )))
    for mac in sorted(set(eq["cfg_bench_macs"]) | set(eq.get("live_macs") or ())):
        lock_paths.add(os.path.abspath(os.path.join(
            bdir, "mac-%s.lock" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24],
        )))
    return sorted(lock_paths)


def controller_lock_path(cimp_mod, profile: str, cfg: dict | None = None, *,
                         live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[str, str]:
    """Return (primary_bench_lock_path, profile_lock_path); raises BenchIdentityConflictError on bench identity conflict."""
    profile_lock = os.path.abspath(os.path.join(cimp_mod.profile_dir(profile), "bench.lock"))
    paths = controller_lock_paths(cimp_mod, profile, cfg=cfg, live_macs=live_macs)
    id_locks = [p for p in paths if os.path.basename(p).startswith("id-")]
    mac_locks = [p for p in paths if os.path.basename(p).startswith("mac-")]
    if id_locks:
        return id_locks[0], profile_lock
    if mac_locks:
        return mac_locks[0], profile_lock
    return profile_lock, profile_lock


def check_identity_edit_lock_free(cimp_mod, profile: str, cfg: dict | None = None) -> tuple[bool, str]:
    """Non-blocking flock probe on all active locks for profile before editing bench_id/bench_mac/wol_mac."""
    prof_lp = os.path.abspath(os.path.join(cimp_mod.profile_dir(profile), "bench.lock"))
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    bdir = _bench_state_dir(cimp_mod, profile)
    cand_paths: set[str] = {prof_lp}
    try:
        cand_paths.update(controller_lock_paths(cimp_mod, profile, cfg=cfg))
    except BenchIdentityConflictError:
        if bdir:
            if ident.get("bench_id"):
                cand_paths.add(os.path.abspath(os.path.join(
                    bdir, "id-%s.lock" % hashlib.sha256(ident["bench_id"].encode("utf-8")).hexdigest()[:16],
                )))
            for mac in sorted(set(ident.get("mac_set") or ()) | set(_cached_live_macs_for_profile(cimp_mod, profile, ident=ident))):
                cand_paths.add(os.path.abspath(os.path.join(
                    bdir, "mac-%s.lock" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24],
                )))
    for ap in sorted(cand_paths):
        if not os.path.isfile(ap):
            continue
        with _LOCK_REG_MUTEX:
            if _HELD_LOCK_DEPTH.get(ap, 0) > 0:
                continue
        if _external_lock_still_held(ap):
            continue
        fd = -1
        try:
            fd = os.open(ap, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            return (
                False,
                "REFUSED: cannot edit bench identity while controller bench lock is busy (%s; another session is active): %s"
                % (ap, e),
            )
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return True, ""


def register_external_lock_fd(path: str, fd: int) -> None:
    """Register an externally held flock fd (e.g. acquire_controller_lock) so bench_locked stays re-entrant."""
    try:
        st = os.fstat(fd)
    except OSError:
        return
    ap = os.path.abspath(path)
    with _LOCK_REG_MUTEX:
        _EXTERNAL_HELD_FDS.setdefault(ap, set()).add((int(fd), int(st.st_dev), int(st.st_ino)))


def _external_lock_still_held(abs_path: str) -> bool:
    with _LOCK_REG_MUTEX:
        entries = _EXTERNAL_HELD_FDS.get(abs_path)
        if not entries:
            return False
        alive = set()
        found = False
        for fd, dev, ino in list(entries):
            try:
                st = os.fstat(fd)
                if int(st.st_dev) == dev and int(st.st_ino) == ino:
                    alive.add((fd, dev, ino))
                    found = True
            except OSError:
                continue
        if alive:
            _EXTERNAL_HELD_FDS[abs_path] = alive
        else:
            _EXTERNAL_HELD_FDS.pop(abs_path, None)
        return found


@contextlib.contextmanager
def bench_locked(cimp_mod, profile: str, cfg: dict | None = None, *,
                 non_blocking: bool = False, allow_conflict_fallback: bool = False,
                 live_macs: list[str] | set[str] | tuple[str, ...] | None = None):
    """Hold all identity + physical-MAC flocks + per-profile bench.lock in sorted order (re-entrant, leak-free)."""
    prof_lp = os.path.abspath(os.path.join(cimp_mod.profile_dir(profile), "bench.lock"))
    try:
        paths = controller_lock_paths(cimp_mod, profile, cfg=cfg, live_macs=live_macs)
    except BenchIdentityConflictError:
        if not allow_conflict_fallback:
            raise
        paths = [prof_lp]
    acquired_rlocks: list[threading.RLock] = []
    acquired_paths: list[str] = []
    pending_fd: int | None = None
    try:
        for ap in paths:
            with _LOCK_REG_MUTEX:
                rl = _HELD_PATH_RLOCKS.setdefault(ap, threading.RLock())
            rl.acquire()
            acquired_rlocks.append(rl)
            with _LOCK_REG_MUTEX:
                cur_depth = _HELD_LOCK_DEPTH.get(ap, 0)
            if cur_depth > 0:
                with _LOCK_REG_MUTEX:
                    _HELD_LOCK_DEPTH[ap] = cur_depth + 1
                acquired_paths.append(ap)
                continue
            if _external_lock_still_held(ap):
                with _LOCK_REG_MUTEX:
                    _HELD_LOCK_DEPTH[ap] = 1
                acquired_paths.append(ap)
                continue
            parent = os.path.abspath(os.path.dirname(ap) or ".")
            old = os.umask(0o077)
            try:
                os.makedirs(parent, mode=0o700, exist_ok=True)
                pending_fd = os.open(ap, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            finally:
                os.umask(old)
            try:
                os.fchmod(pending_fd, 0o600)
                flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking else 0)
                fcntl.flock(pending_fd, flags)
            except OSError as e:
                fd_to_close = pending_fd
                pending_fd = None
                try:
                    os.close(fd_to_close)
                except OSError:
                    pass
                raise SystemExit(
                    "REFUSED: controller bench lock busy (%s; another cimp hunt or burn is active): %s" % (ap, e)
                )
            except BaseException:
                fd_to_close = pending_fd
                pending_fd = None
                if fd_to_close is not None:
                    try:
                        os.close(fd_to_close)
                    except OSError:
                        pass
                raise
            with _LOCK_REG_MUTEX:
                _HELD_LOCK_FDS[ap] = pending_fd
                _HELD_LOCK_DEPTH[ap] = 1
                pending_fd = None
            acquired_paths.append(ap)
        yield
    finally:
        if pending_fd is not None:
            try:
                os.close(pending_fd)
            except OSError:
                pass
        for ap in reversed(acquired_paths):
            close_fd = None
            with _LOCK_REG_MUTEX:
                d = _HELD_LOCK_DEPTH.get(ap, 0)
                if d <= 1:
                    _HELD_LOCK_DEPTH.pop(ap, None)
                    close_fd = _HELD_LOCK_FDS.pop(ap, None)
                else:
                    _HELD_LOCK_DEPTH[ap] = d - 1
            if close_fd is not None:
                try:
                    os.close(close_fd)
                except OSError:
                    pass
        for rl in reversed(acquired_rlocks):
            rl.release()


def burnstate_path(cimp_mod, profile: str, card_label: str = "") -> str:
    return os.path.join(cimp_mod.profile_dir(profile), "bench-burnstate.json")


def burnstate_journal_path(cimp_mod, profile: str) -> str:
    return os.path.join(cimp_mod.profile_dir(profile), "burnstate-journal.jsonl")


def _current_tty_name() -> str:
    try:
        if sys.stdin.isatty():
            return os.ttyname(sys.stdin.fileno())
    except (OSError, ValueError, io.UnsupportedOperation):
        pass
    return ""


def append_burnstate_journal(cimp_mod, profile: str, event: dict) -> str:
    """Append one JSON line to burnstate-journal.jsonl (mode 0600, O_APPEND|O_CREAT|O_NOFOLLOW, fsynced)."""
    path = burnstate_journal_path(cimp_mod, profile)
    parent = os.path.abspath(os.path.dirname(path) or ".")
    rec = dict(event)
    rec.setdefault("tty", _current_tty_name())
    rec.setdefault("tmux", bool(os.environ.get("TMUX")))
    rec.setdefault("screen", bool(os.environ.get("STY")))
    line = (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")
    old = os.umask(0o077)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            _j_deadline = time.monotonic() + 5.0
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= _j_deadline:
                        raise TimeoutError("timed out after 5.0s waiting for burnstate journal lock on %s" % path)
                    time.sleep(0.02)
                except OSError as _fe:
                    if _fe.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        if time.monotonic() >= _j_deadline:
                            raise TimeoutError("timed out after 5.0s waiting for burnstate journal lock on %s" % path)
                        time.sleep(0.02)
                    elif _fe.errno == errno.EINTR:
                        continue
                    else:
                        raise
            try:
                os.fchmod(fd, 0o600)
                st_j = os.fstat(fd)
                if st_j.st_size > 0:
                    try:
                        if os.pread(fd, 1, st_j.st_size - 1) != b"\n":
                            line = b"\n" + line
                    except OSError:
                        pass
                view = memoryview(line)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write to burnstate journal")
                    written += n
                os.fsync(fd)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)
        _fsync_dir(parent)
    finally:
        os.umask(old)
    return path


def _strip_runtime_keys(data: dict) -> dict:
    return {k: v for k, v in data.items() if not str(k).startswith("_") and k != "writer_stamp"}


def _apply_current_identity(out: dict, profile: str, ident: dict, *,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None,
                            stamp_armed_live_macs: bool = False) -> None:
    """Stamp the current profile's explicit (bench_id, mac_set) and observed physical live_macs onto burnstate JSON."""
    for k in (
        "bench_id", "resolved_bench_id", "bench_key", "bench_host", "bench_addr",
        "bench_hka", "bench_port", "jump_host", "ipmi_host", "bench_mac", "mac_set", "bench_endpoints",
    ):
        out.pop(k, None)
    out["burnstate_format"] = BURNSTATE_FORMAT_VERSION
    out["source_profile"] = str(profile or "default")
    if ident.get("bench_id"):
        out["bench_id"] = ident["bench_id"]
    if ident.get("resolved_bench_id"):
        out["resolved_bench_id"] = ident["resolved_bench_id"]
    if ident.get("bench_key"):
        out["bench_key"] = ident["bench_key"]
    if ident.get("bench_mac"):
        out["bench_mac"] = ident["bench_mac"]
    if ident.get("mac_set"):
        out["mac_set"] = list(ident["mac_set"])
    lmacs = _canon_mac_list(live_macs) or _canon_mac_list(out.get("live_macs"))
    if lmacs:
        out["live_macs"] = lmacs
        if stamp_armed_live_macs or (out.get("armed_boot_id") or "").strip():
            out["armed_live_macs"] = list(lmacs)
    elif not (out.get("armed_boot_id") or "").strip():
        out.pop("armed_live_macs", None)


def _write_burnstate_synced(cimp_mod, profile: str, data: dict, card_label: str = "",
                            cfg: dict | None = None,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None, *,
                            replace_media_sidecar: bool = False,
                            replace_mf: bool = False,
                            replace_partial: bool = False) -> str:
    """Atomically persist burnstate (mode 0600, format 2) to profile dir, shared bench-state, siblings, retired & media-owed sidecars."""
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg) or _extract_live_macs(data)
    if not eff_live:
        eff_live = _cached_live_macs_for_profile(cimp_mod, profile, ident=ident)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    out = _strip_runtime_keys(data)
    ret_plans, ret_raws, ret_canons, ret_entries = _fold_replans_to_retired(
        _extract_replan_list(out),
        _extract_retired_plan_shas(out),
        _extract_retired_snap_raw_shas(out),
        _extract_retired_snap_canon_shas(out),
        _extract_retired_entries(out),
    )
    _set_retired_plan_shas(out, ret_plans)
    _set_retired_snap_raw_shas(out, ret_raws)
    _set_retired_snap_canon_shas(out, ret_canons)
    _set_retired_entries(out, ret_entries)

    msc_existing = _load_media_owed_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)
    out_mf = _extract_media_owed_list(out)
    out_pp = _extract_partial_pending_list(out)
    if not (replace_media_sidecar and replace_mf):
        out_mf = _union_media_owed_lists(msc_existing["media_functional_owed"], out_mf)
    if not (replace_media_sidecar and replace_partial):
        out_pp = _union_partial_pending_lists(msc_existing["partial_pending"], out_pp)
    _set_media_owed_list(out, out_mf)
    _set_partial_pending_list(out, out_pp)
    _apply_current_identity(out, profile, ident, live_macs=eff_live)
    out["writer_stamp"] = _compute_writer_stamp(out)

    primary = burnstate_path(cimp_mod, profile, card_label)
    shared_targets, _conflicts, _cfiles = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=False, eq=eq, live_macs=eff_live,
    )
    payload = (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_private_bytes(primary, payload, mode=0o600)
    for sp in shared_targets:
        _write_private_bytes(sp, payload, mode=0o600)
    sib_matches, _sib_conflicts, _sp, _sf = _matching_sibling_burnstate_paths(
        cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
    )
    for _sname, sib in sib_matches:
        if os.path.basename(sib) == "bench-burnstate.json":
            _write_private_bytes(sib, payload, mode=0o600)

    if ret_plans or ret_raws or ret_canons or ret_entries:
        _write_retired_sidecar(
            cimp_mod, profile, ident, eq, ret_plans, ret_raws, ret_canons, ret_entries,
            live_macs=eff_live,
        )
    if out_mf or out_pp or replace_media_sidecar:
        _write_media_owed_sidecar(
            cimp_mod, profile, ident, eq, out_mf, out_pp, live_macs=eff_live,
            replace_mf=bool(replace_media_sidecar and replace_mf),
            replace_partial=bool(replace_media_sidecar and replace_partial),
        )

    # Migrate and unlink stale legacy ep-*/host-*/ipmi-* shared mirrors belonging to this bench/profile.
    legacy_mirrors = _legacy_shared_mirrors_to_unlink(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)
    if legacy_mirrors:
        touched_dirs: set[str] = set()
        for lp in legacy_mirrors:
            try:
                os.unlink(lp)
                touched_dirs.add(os.path.abspath(os.path.dirname(lp)))
            except OSError:
                pass
        for dpath in sorted(touched_dirs):
            try:
                _fsync_dir(dpath)
            except OSError:
                pass
    return primary


def _shared_source_label(path: str) -> str:
    bn = os.path.basename(path)
    if bn.startswith("bench-"):
        return "shared/bench-id:%s" % bn
    if bn.startswith("mac-"):
        return "shared/mac:%s" % bn
    if bn.startswith(("ep-", "host-", "ipmi-")):
        return "shared/legacy:%s" % bn
    return "shared/%s" % bn


def _scan_burnstate_candidates(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                               live_macs: list[str] | set[str] | tuple[str, ...] | None = None):
    """Inspect primary, legacy, shared bench-state, and transitive matching sibling burnstate files."""
    pd = cimp_mod.profile_dir(profile)
    bench_path = burnstate_path(cimp_mod, profile, card_label)
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)

    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    conflicts: list[str] = list(eq["conflicts"])
    conflict_profiles: list[str] = list(eq["conflict_profiles"])
    conflict_files: list[str] = list(eq["conflict_files"])

    def _add(label: str, path: str):
        ap = os.path.abspath(path)
        if ap not in seen:
            seen.add(ap)
            candidates.append((label, path))

    if os.path.lexists(bench_path):
        _add("profile/%s/local" % profile, bench_path)
    for p in sorted(glob.glob(os.path.join(pd, "*-burnstate.json"))):
        bn = os.path.basename(p)
        if bn == "bench-burnstate.json" or _is_profile_sidecar_file(p):
            continue
        _add("profile/%s/legacy:%s" % (profile, bn), p)

    shared_paths, sh_conflicts, sh_cfiles = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
    )
    for c in sh_conflicts:
        if c not in conflicts:
            conflicts.append(c)
    for fp in sh_cfiles:
        if fp not in conflict_files:
            conflict_files.append(fp)
    for sp in shared_paths:
        if os.path.lexists(sp):
            _add(_shared_source_label(sp), sp)

    sib_matches, sib_conflicts, sib_cprofs, sib_cfiles = _matching_sibling_burnstate_paths(
        cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
    )
    for c in sib_conflicts:
        if c not in conflicts:
            conflicts.append(c)
    for pn in sib_cprofs:
        if pn not in conflict_profiles:
            conflict_profiles.append(pn)
    for fp in sib_cfiles:
        if fp not in conflict_files:
            conflict_files.append(fp)
    for sname, sib in sib_matches:
        _add("sibling/%s:%s" % (sname, os.path.basename(sib)), sib)

    parsed: list[tuple[str, str, dict]] = []
    corrupt_paths: list[str] = []
    unsupported_msgs: list[str] = []
    unsupported_paths: list[str] = []
    for src_label, p in candidates:
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            corrupt_paths.append(p)
            continue
        if not isinstance(d, dict):
            corrupt_paths.append(p)
            continue
        fmt_err = _check_burnstate_format(d, p)
        if fmt_err:
            unsupported_msgs.append(fmt_err)
            unsupported_paths.append(p)
            continue
        raw_armed = d.get("armed_boot_id")
        raw_cycled = d.get("cycled_boot_id")
        raw_vr = d.get("verify_required")
        raw_vrl = d.get("verify_required_list")
        raw_susp = d.get("suspect")
        raw_spl = d.get("suspect_list")
        raw_replan = d.get("replan_required")
        raw_acked = d.get("acked_burn_boot_ids")
        raw_ret_p = d.get("retired_plan_shas")
        raw_ret_r = d.get("retired_snapshot_raw_shas")
        raw_ret_s = d.get("retired_snapshot_canonical_shas")
        raw_ret_e = d.get("retired_entries")
        raw_caps = d.get("fresh_cold_captures")
        raw_mf = d.get("media_functional_owed")
        if raw_armed is not None and not isinstance(raw_armed, str):
            corrupt_paths.append(p)
            continue
        if raw_cycled is not None and not isinstance(raw_cycled, str):
            corrupt_paths.append(p)
            continue
        if raw_vr is not None and not isinstance(raw_vr, dict):
            corrupt_paths.append(p)
            continue
        if raw_vrl is not None and (not isinstance(raw_vrl, list) or not all(isinstance(x, dict) for x in raw_vrl)):
            corrupt_paths.append(p)
            continue
        if raw_susp is not None and not isinstance(raw_susp, dict):
            corrupt_paths.append(p)
            continue
        if raw_spl is not None and (not isinstance(raw_spl, list) or not all(isinstance(x, dict) for x in raw_spl)):
            corrupt_paths.append(p)
            continue
        if raw_replan is not None and (not isinstance(raw_replan, list) or not all(isinstance(x, dict) for x in raw_replan)):
            corrupt_paths.append(p)
            continue
        if raw_acked is not None and (not isinstance(raw_acked, list) or not all(isinstance(x, str) for x in raw_acked)):
            corrupt_paths.append(p)
            continue
        if raw_ret_p is not None and (not isinstance(raw_ret_p, list) or not all(isinstance(x, str) for x in raw_ret_p)):
            corrupt_paths.append(p)
            continue
        if raw_ret_r is not None and (not isinstance(raw_ret_r, list) or not all(isinstance(x, str) for x in raw_ret_r)):
            corrupt_paths.append(p)
            continue
        if raw_ret_s is not None and (not isinstance(raw_ret_s, list) or not all(isinstance(x, str) for x in raw_ret_s)):
            corrupt_paths.append(p)
            continue
        if raw_ret_e is not None and (not isinstance(raw_ret_e, list) or not all(isinstance(x, dict) for x in raw_ret_e)):
            corrupt_paths.append(p)
            continue
        if raw_caps is not None and (not isinstance(raw_caps, list) or not all(isinstance(x, dict) for x in raw_caps)):
            corrupt_paths.append(p)
            continue
        if raw_mf is not None and (not isinstance(raw_mf, list) or not all(isinstance(x, dict) for x in raw_mf)):
            corrupt_paths.append(p)
            continue
        armed_s = (raw_armed or "").strip()
        cycled_s = (raw_cycled or "").strip()
        has_vr = bool(_extract_vr_list(d))
        has_susp = bool(_extract_susp_list(d))
        has_replan = bool(_extract_replan_list(d))
        has_acked = bool(_extract_acked_ids(d))
        has_retired = bool(
            _extract_retired_plan_shas(d)
            or _extract_retired_snap_raw_shas(d)
            or _extract_retired_snap_canon_shas(d)
            or _extract_retired_entries(d)
        )
        has_caps = bool(_extract_fresh_captures(d))
        has_ext = bool(_record_has_extended_state(d) or _extract_media_owed_list(d) or _extract_partial_pending_list(d))
        if armed_s in _SENTINEL_ARMED or (
            not cycled_s and not armed_s and not has_vr and not has_susp
            and not has_replan and not has_acked and not has_retired and not has_caps and not has_ext
        ):
            corrupt_paths.append(p)
            continue
        parsed.append((src_label, p, d))

    return (
        bench_path, candidates, parsed, corrupt_paths,
        unsupported_msgs, unsupported_paths,
        conflicts, conflict_profiles, conflict_files,
    )


def _armed_priority(d: dict) -> int:
    if not (d.get("armed_boot_id") or "").strip():
        return 0
    r = (d.get("reason") or "").strip()
    if r in ("", "burn"):
        return 3
    if r == "arm-check":
        return 2
    return 1


def _synthesize_migrated_abandoned_replans(susps: list[dict], replans: list[dict]) -> list[dict]:
    """Synthesize a replan_required entry for any legacy abandoned_verify suspect lacking a matching replan entry."""
    extra: list[dict] = []
    for sp in susps or []:
        if str(sp.get("reason") or "").strip() != "abandoned_verify":
            continue
        sp_bid = str(sp.get("burn_boot_id") or "").strip()
        sp_card = str(sp.get("card") or "").strip()
        if any(_suspect_matches_replan(sp, rp) for rp in replans or []):
            continue
        seen_bids = sorted({
            x for x in (
                sp_bid,
                str(sp.get("after_boot_id") or "").strip(),
                str(sp.get("last_verify_boot_id") or "").strip(),
            ) if x
        })
        ts = str(sp.get("ts") or "").strip()
        extra.append({
            "abandoned_plan_sha256": str(sp.get("plan_sha256") or "").strip().lower(),
            "abandoned_snapshot_sha256": str(sp.get("snapshot_sha256") or "").strip().lower(),
            "abandoned_snapshot_canonical_sha256": str(sp.get("snapshot_canonical_sha256") or "").strip().lower(),
            "die_id_sha256": str(sp.get("die_id_sha256") or "").strip().lower(),
            "card": sp_card,
            "burn_boot_id": sp_bid,
            "abandon_boot_id": str(sp.get("after_boot_id") or "").strip(),
            "abandon_ts": ts,
            "seen_boot_ids": seen_bids,
            "synthesized_from_suspect": True,
            "ts": ts,
        })
    return _union_replan_lists(replans, extra) if extra else list(replans)


def _scan_journal_abandon_events(cimp_mod, profile: str, eq: dict | None = None) -> list[dict]:
    """Read abandon_verify events from local burnstate journals for this profile and matching siblings."""
    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    profiles_root = os.path.dirname(pd)
    jpaths: list[str] = []
    seen_jp: set[str] = set()

    def _add_dir_journals(dpath: str):
        if not dpath or not os.path.isdir(dpath):
            return
        for jp in sorted(glob.glob(os.path.join(dpath, "*.jsonl"))):
            ap = os.path.abspath(jp)
            if ap not in seen_jp and os.path.isfile(ap):
                seen_jp.add(ap)
                jpaths.append(ap)

    _add_dir_journals(pd)
    if eq and os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        for sname in sorted(eq.get("matched_profiles") or ()):
            if sname != str(profile or "default"):
                _add_dir_journals(os.path.join(profiles_root, sname))
    try:
        cfg_p = cimp_mod.config_path()
        if cfg_p and cfg_p != os.devnull:
            _add_dir_journals(os.path.dirname(os.path.abspath(cfg_p)))
    except Exception:
        pass

    events: list[dict] = []
    for jp in jpaths:
        try:
            with open(jp, encoding="utf-8") as fh:
                for line in fh:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        ev = json.loads(s)
                    except ValueError:
                        continue
                    if not isinstance(ev, dict) or ev.get("event") != "abandon_verify":
                        continue
                    vr = ev.get("verify_required") if isinstance(ev.get("verify_required"), dict) else {}
                    ab_p = str(vr.get("plan_sha256") or ev.get("plan_sha256") or "").strip().lower()
                    ab_r = str(vr.get("snapshot_sha256") or ev.get("snapshot_sha256") or "").strip().lower()
                    ab_c = str(vr.get("snapshot_canonical_sha256") or ev.get("snapshot_canonical_sha256") or "").strip().lower()
                    ab_die = str(vr.get("die_id_sha256") or ev.get("die_id_sha256") or "").strip().lower()
                    ab_sp = str(vr.get("snapshot_path") or ev.get("snapshot_path") or "").strip()
                    ab_card = str(ev.get("card") or vr.get("card") or "").strip()
                    ab_bid = str(vr.get("burn_boot_id") or ev.get("burn_boot_id") or "").strip()
                    ab_ts = str(ev.get("ts") or vr.get("ts") or "").strip()
                    seen_bids = sorted({
                        x for x in (ab_bid, str(ev.get("last_verify_boot_id") or "").strip()) if x
                    })
                    if not (ab_p or ab_r or ab_c or ab_die or ab_sp or ab_bid):
                        continue
                    rec = {
                        "abandoned_plan_sha256": ab_p,
                        "abandoned_snapshot_sha256": ab_r,
                        "abandoned_snapshot_canonical_sha256": ab_c,
                        "die_id_sha256": ab_die,
                        "card": ab_card,
                        "burn_boot_id": ab_bid,
                        "abandon_ts": ab_ts,
                        "seen_boot_ids": seen_bids,
                        "ts": ab_ts,
                    }
                    if ab_sp:
                        rec["abandoned_snapshot_path"] = ab_sp
                    events.append(rec)
        except OSError:
            continue
    return events


def _collect_local_snapshot_candidates(cimp_mod, profile: str, entries: list[dict],
                                       eff: dict | None = None, eq: dict | None = None) -> list[str]:
    """Collect candidate local snapshot JSON paths for backfilling missing die_id/canonical SHAs."""
    paths: list[str] = []
    seen: set[str] = set()
    skip_names = {"bench-burnstate.json", "burnstate.retired.json", "retired-burnstate.json",
                  "burnstate.media-owed.json", "config.json", "anchor-cache.json"}

    def _add_file(p: str):
        s = str(p or "").strip()
        if not s:
            return
        ap = os.path.abspath(os.path.expanduser(s))
        if ap in seen or not os.path.isfile(ap):
            return
        bn = os.path.basename(ap)
        if bn in skip_names or bn.endswith("-burnstate.json"):
            return
        try:
            if os.path.getsize(ap) > 4 * 1024 * 1024:
                return
        except OSError:
            return
        seen.add(ap)
        paths.append(ap)

    def _add_dir_jsons(dpath: str):
        if not dpath or not os.path.isdir(dpath):
            return
        for jp in sorted(glob.glob(os.path.join(dpath, "*.json"))):
            _add_file(jp)

    for e in entries or []:
        if not isinstance(e, dict):
            continue
        _add_file(e.get("abandoned_snapshot_path") or "")
        _add_file(e.get("snapshot_path") or "")

    cfg_profiles = _load_config_profiles(cimp_mod)
    for _pname, pcfg in sorted(cfg_profiles.items()):
        if not isinstance(pcfg, dict):
            continue
        cards = pcfg.get("cards") if isinstance(pcfg.get("cards"), dict) else {}
        for _cname, cc in sorted(cards.items()):
            if not isinstance(cc, dict):
                continue
            _add_file(cc.get("snapshot_path") or "")
            pl = str(cc.get("plan_local") or "").strip()
            dd = str(cc.get("die_dump") or "").strip()
            if pl and dd:
                _add_file(os.path.join(pl, dd))
            if pl:
                _add_dir_jsons(pl)

    if isinstance(eff, dict):
        _add_file(eff.get("snapshot_path") or "")
        pl = str(eff.get("plan_local") or "").strip()
        dd = str(eff.get("die_dump") or "").strip()
        if pl and dd:
            _add_file(os.path.join(pl, dd))
        if pl:
            _add_dir_jsons(pl)

    pd = os.path.abspath(cimp_mod.profile_dir(profile))
    _add_dir_jsons(os.path.join(pd, "plans"))
    _add_dir_jsons(pd)
    profiles_root = os.path.dirname(pd)
    if eq and os.path.basename(profiles_root) == "profiles" and os.path.isdir(profiles_root):
        for sname in sorted(eq.get("matched_profiles") or ()):
            sdir = os.path.join(profiles_root, sname)
            _add_dir_jsons(os.path.join(sdir, "plans"))
            _add_dir_jsons(sdir)
    return paths


def backfill_legacy_retirement_shas(cimp_mod, profile: str, bs: dict | None,
                                    eff: dict | None = None, *, eq: dict | None = None) -> dict:
    """Backfill missing die_id_sha256 and canonical_sha256 on legacy replan/retired entries and fold journal abandons."""
    out = dict(bs) if isinstance(bs, dict) else {}
    replans = _extract_replan_list(out)
    ret_plans = _extract_retired_plan_shas(out)
    ret_raws = _extract_retired_snap_raw_shas(out)
    ret_canons = _extract_retired_snap_canon_shas(out)
    ret_entries = _extract_retired_entries(out)

    journal_abandons = _scan_journal_abandon_events(cimp_mod, profile, eq=eq)

    def _enrich_from_journal(entries: list[dict]) -> list[dict]:
        if not journal_abandons:
            return [dict(e) for e in entries]
        updated: list[dict] = []
        for e in entries:
            rec = dict(e)
            e_r = str(rec.get("abandoned_snapshot_sha256") or "").strip().lower()
            e_p = str(rec.get("abandoned_plan_sha256") or "").strip().lower()
            e_bid = str(rec.get("burn_boot_id") or "").strip()
            e_card = str(rec.get("card") or "").strip()
            for je in journal_abandons:
                j_r = str(je.get("abandoned_snapshot_sha256") or "").strip().lower()
                j_p = str(je.get("abandoned_plan_sha256") or "").strip().lower()
                j_bid = str(je.get("burn_boot_id") or "").strip()
                j_card = str(je.get("card") or "").strip()
                matched = bool(
                    (e_r and j_r and e_r == j_r)
                    or (e_p and j_p and e_p == j_p)
                    or (e_bid and j_bid and e_bid == j_bid and (not e_card or not j_card or e_card == j_card))
                )
                if matched:
                    for fk in (
                        "abandoned_plan_sha256", "abandoned_snapshot_sha256",
                        "abandoned_snapshot_canonical_sha256", "die_id_sha256",
                        "abandoned_snapshot_path", "card", "burn_boot_id", "abandon_ts",
                    ):
                        if not rec.get(fk) and je.get(fk):
                            rec[fk] = je[fk]
            updated.append(rec)
        return updated

    replans = _enrich_from_journal(replans)
    ret_entries = _enrich_from_journal(ret_entries)

    # Fold journal abandon_verify events into permanent retired lists/entries (catches already-acked legacy abandons).
    if journal_abandons:
        ret_plans, ret_raws, ret_canons, ret_entries = _fold_replans_to_retired(
            journal_abandons, ret_plans, ret_raws, ret_canons, ret_entries,
        )

    all_for_check = list(replans) + list(ret_entries)
    need_raw_shas: set[str] = set()
    need_direct_paths: list[str] = []
    for e in all_for_check:
        if not isinstance(e, dict):
            continue
        if e.get("die_id_sha256") and e.get("abandoned_snapshot_canonical_sha256"):
            continue
        rsha = str(e.get("abandoned_snapshot_sha256") or "").strip().lower()
        if rsha:
            need_raw_shas.add(rsha)
        sp = str(e.get("abandoned_snapshot_path") or e.get("snapshot_path") or "").strip()
        if sp:
            need_direct_paths.append(sp)
    for rsha in ret_raws:
        # Also allow backfilling canonical/die_id for raw-only retired SHAs if missing canonical.
        if not any(
            str(e.get("abandoned_snapshot_sha256") or "").strip().lower() == rsha
            and e.get("die_id_sha256")
            and e.get("abandoned_snapshot_canonical_sha256")
            for e in ret_entries
        ):
            need_raw_shas.add(rsha)

    sha_map: dict[str, tuple[str, str, str]] = {}
    path_map: dict[str, tuple[str, str, str]] = {}
    if need_raw_shas or need_direct_paths:
        cand_files = _collect_local_snapshot_candidates(cimp_mod, profile, all_for_check, eff=eff, eq=eq)
        for cp_file in cand_files:
            try:
                rsha = fc.sha256_file(cp_file).strip().lower()
            except OSError:
                continue
            if rsha in need_raw_shas and rsha not in sha_map:
                csha = canonical_snapshot_sha256(cp_file)
                dsha = snapshot_die_id_sha256(cp_file)
                if csha or dsha:
                    sha_map[rsha] = (csha, dsha, cp_file)
            if cp_file in {os.path.abspath(os.path.expanduser(x)) for x in need_direct_paths}:
                csha = canonical_snapshot_sha256(cp_file)
                dsha = snapshot_die_id_sha256(cp_file)
                if csha or dsha:
                    path_map[cp_file] = (rsha, csha, dsha)

    def _apply_backfill(entries: list[dict]) -> list[dict]:
        out_list: list[dict] = []
        for e in entries:
            rec = dict(e)
            rsha = str(rec.get("abandoned_snapshot_sha256") or "").strip().lower()
            sp = str(rec.get("abandoned_snapshot_path") or rec.get("snapshot_path") or "").strip()
            if rsha and rsha in sha_map:
                csha, dsha, matched_p = sha_map[rsha]
                if csha and not rec.get("abandoned_snapshot_canonical_sha256"):
                    rec["abandoned_snapshot_canonical_sha256"] = csha
                if dsha and not rec.get("die_id_sha256"):
                    rec["die_id_sha256"] = dsha
                if matched_p and not rec.get("abandoned_snapshot_path"):
                    rec["abandoned_snapshot_path"] = matched_p
            elif (not rsha) and sp:
                ap = os.path.abspath(os.path.expanduser(sp))
                if ap in path_map:
                    fr, fc_sha, fd_sha = path_map[ap]
                    if fr and not rec.get("abandoned_snapshot_sha256"):
                        rec["abandoned_snapshot_sha256"] = fr
                    if fc_sha and not rec.get("abandoned_snapshot_canonical_sha256"):
                        rec["abandoned_snapshot_canonical_sha256"] = fc_sha
                    if fd_sha and not rec.get("die_id_sha256"):
                        rec["die_id_sha256"] = fd_sha
            out_list.append(rec)
        return _union_replan_lists(out_list)

    replans = _apply_backfill(replans)
    ret_entries = _apply_backfill(ret_entries)

    extra_canons = [csha for (csha, _dsha, _p) in sha_map.values() if csha]
    ret_canons = _union_str_list(ret_canons, extra_canons, lower=True)
    ret_plans, ret_raws, ret_canons, ret_entries = _fold_replans_to_retired(
        replans, ret_plans, ret_raws, ret_canons, ret_entries,
    )
    ret_plans, ret_raws, ret_canons, ret_entries = _fold_replans_to_retired(
        ret_entries, ret_plans, ret_raws, ret_canons, ret_entries,
    )

    # Also backfill missing die_id_sha256 on legacy media_functional_owed and partial_pending entries.
    mf_list = _extract_media_owed_list(out)
    pp_list = _extract_partial_pending_list(out)
    need_ext_entries = [e for e in (mf_list + pp_list) if isinstance(e, dict) and not (e.get("die_id_sha256") or "").strip()]
    if need_ext_entries:
        ext_snaps = _collect_local_snapshot_candidates(cimp_mod, profile, need_ext_entries, eff=eff, eq=eq)
        ext_sha_die: dict[str, str] = {}
        ext_path_die: dict[str, str] = {}
        for sp_cand in ext_snaps:
            dsha = snapshot_die_id_sha256(sp_cand)
            if not dsha:
                continue
            ext_path_die[os.path.abspath(sp_cand)] = dsha
            try:
                ext_sha_die[fc.sha256_file(sp_cand).strip().lower()] = dsha
            except OSError:
                pass
        for lst_target in (mf_list, pp_list):
            for ent in lst_target:
                if (ent.get("die_id_sha256") or "").strip():
                    continue
                sp_e = str(ent.get("snapshot_path") or "").strip()
                ss_e = str(ent.get("snapshot_sha256") or "").strip().lower()
                found_d = ""
                if sp_e:
                    found_d = ext_path_die.get(os.path.abspath(os.path.expanduser(sp_e)), "") or snapshot_die_id_sha256(sp_e)
                if not found_d and ss_e:
                    found_d = ext_sha_die.get(ss_e, "")
                if found_d:
                    ent["die_id_sha256"] = found_d
        _set_media_owed_list(out, mf_list)
        _set_partial_pending_list(out, pp_list)

    _set_replan_list(out, replans)
    _set_retired_plan_shas(out, ret_plans)
    _set_retired_snap_raw_shas(out, ret_raws)
    _set_retired_snap_canon_shas(out, ret_canons)
    _set_retired_entries(out, ret_entries)
    return out


def load_burnstate(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                   live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Load persisted bench burnstate (unconditional union across local, shared, siblings, journals, and retired sidecars)."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    (
        bench_path, candidates, parsed, corrupt_paths,
        unsupported_msgs, unsupported_paths,
        conflicts, conflict_profiles, conflict_files,
    ) = _scan_burnstate_candidates(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)

    cand_abs = {os.path.abspath(p) for _, p in candidates}
    unidentified = find_unidentified_owed_records(cimp_mod, profile=profile)
    foreign_unidentified = [u for u in unidentified if os.path.abspath(u["path"]) not in cand_abs]

    if conflicts or foreign_unidentified:
        all_conflicts = list(conflicts)
        all_cfiles = list(conflict_files)
        all_cprofs = list(conflict_profiles)
        if foreign_unidentified:
            all_conflicts.append(_format_unidentified_owed_refusal(foreign_unidentified, profile=profile))
            for u in foreign_unidentified:
                if u["path"] not in all_cfiles:
                    all_cfiles.append(u["path"])
                if u.get("profile") and u["profile"] not in all_cprofs:
                    all_cprofs.append(u["profile"])
        owed_summaries: list[dict] = []
        seen_sum: set[str] = set()
        for _el, p, d in parsed:
            ap = os.path.abspath(p)
            if ap not in seen_sum:
                seen_sum.add(ap)
                owed_summaries.append(_summarize_burnstate_dict(d, ap))
        for fp in all_cfiles:
            ap = os.path.abspath(fp)
            if ap in seen_sum:
                continue
            seen_sum.add(ap)
            try:
                with open(ap, encoding="utf-8") as fh:
                    raw = json.load(fh)
                owed_summaries.append(_summarize_burnstate_dict(raw if isinstance(raw, dict) else None, ap, corrupt=not isinstance(raw, dict)))
            except (OSError, ValueError):
                owed_summaries.append(_summarize_burnstate_dict(None, ap, corrupt=True))
        for cp_path in corrupt_paths:
            ap = os.path.abspath(cp_path)
            if ap not in seen_sum:
                seen_sum.add(ap)
                owed_summaries.append(_summarize_burnstate_dict(None, ap, corrupt=True))
        msg = "; ".join(all_conflicts)
        return {
            "armed_boot_id": "__conflict__",
            "reason": "bench identity conflict",
            "conflict": msg,
            "conflicts": list(all_conflicts),
            "_conflict_profiles": list(all_cprofs),
            "_conflict_files": list(all_cfiles),
            "_unidentified_owed": list(foreign_unidentified),
            "_conflict_owed_summaries": owed_summaries,
        }

    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    sidecar = _load_retired_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)
    media_sc = _load_media_owed_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)

    all_unsup_msgs = list(unsupported_msgs) + list(sidecar["unsupported_msgs"]) + list(media_sc["unsupported_msgs"])
    all_unsup_paths = list(unsupported_paths) + list(sidecar["unsupported_paths"]) + list(media_sc["unsupported_paths"])
    if all_unsup_msgs:
        return {
            "armed_boot_id": "__unsupported_format__",
            "reason": "unsupported burnstate_format",
            "unsupported_format": "; ".join(all_unsup_msgs),
            "_unsupported_paths": all_unsup_paths,
        }

    all_corrupt = list(corrupt_paths) + list(sidecar["corrupt_paths"]) + list(media_sc["corrupt_paths"])
    if all_corrupt:
        out_c = dict(_CORRUPT_BURNSTATE)
        out_c["_corrupt_paths"] = all_corrupt
        return out_c

    armed_hit = None
    bench_cycled = None
    any_cycled = None
    merged_vrs: list[dict] = []
    merged_susps: list[dict] = []
    merged_replans: list[dict] = []
    merged_acked: list[str] = []
    merged_ret_plans: list[str] = list(sidecar["plans"])
    merged_ret_raws: list[str] = list(sidecar["raws"])
    merged_ret_canons: list[str] = list(sidecar["canons"])
    merged_ret_entries: list[dict] = list(sidecar["entries"])
    merged_caps: list[dict] = []
    merged_mf: list[dict] = list(media_sc["media_functional_owed"])
    merged_partial: list[dict] = list(media_sc["partial_pending"])
    matched_sources: list[str] = []

    for eff_label, p, d in parsed:
        src_tag = "%s (%s)" % (eff_label, p)
        if src_tag not in matched_sources:
            matched_sources.append(src_tag)
        if _armed_priority(d) > (_armed_priority(armed_hit) if armed_hit is not None else 0):
            armed_hit = d
        cycled_s = (d.get("cycled_boot_id") or "").strip()
        armed_s = (d.get("armed_boot_id") or "").strip()
        if os.path.abspath(p) == os.path.abspath(bench_path) and cycled_s and not armed_s:
            bench_cycled = d
        elif cycled_s and not armed_s and any_cycled is None:
            any_cycled = d
        merged_vrs = _union_vr_lists(merged_vrs, _extract_vr_list(d))
        merged_susps = _union_susp_lists(merged_susps, _extract_susp_list(d))
        merged_replans = _union_replan_lists(merged_replans, _extract_replan_list(d))
        merged_acked = _union_acked_ids(merged_acked, _extract_acked_ids(d))
        merged_ret_plans = _union_str_list(merged_ret_plans, _extract_retired_plan_shas(d), lower=True)
        merged_ret_raws = _union_str_list(merged_ret_raws, _extract_retired_snap_raw_shas(d), lower=True)
        merged_ret_canons = _union_str_list(merged_ret_canons, _extract_retired_snap_canon_shas(d), lower=True)
        merged_ret_entries = _union_replan_lists(merged_ret_entries, _extract_retired_entries(d))
        merged_caps = _union_fresh_captures(merged_caps, _extract_fresh_captures(d))
        merged_mf = _union_media_owed_lists(merged_mf, _extract_media_owed_list(d))
        merged_partial = _union_partial_pending_lists(merged_partial, _extract_partial_pending_list(d))

    # Synthesize replan_required for migrated pre-replan abandoned_verify suspect entries.
    merged_replans = _synthesize_migrated_abandoned_replans(merged_susps, merged_replans)

    # Backfill die_id/canonical SHAs from local snapshots & fold journal abandon_verify events into retired lists.
    bf_seed: dict = {}
    _set_replan_list(bf_seed, merged_replans)
    _set_retired_plan_shas(bf_seed, merged_ret_plans)
    _set_retired_snap_raw_shas(bf_seed, merged_ret_raws)
    _set_retired_snap_canon_shas(bf_seed, merged_ret_canons)
    _set_retired_entries(bf_seed, merged_ret_entries)
    _set_media_owed_list(bf_seed, merged_mf)
    _set_partial_pending_list(bf_seed, merged_partial)
    bf_done = backfill_legacy_retirement_shas(cimp_mod, profile, bf_seed, eff=cfg, eq=eq)
    merged_replans = _extract_replan_list(bf_done)
    merged_ret_plans = _extract_retired_plan_shas(bf_done)
    merged_ret_raws = _extract_retired_snap_raw_shas(bf_done)
    merged_ret_canons = _extract_retired_snap_canon_shas(bf_done)
    merged_ret_entries = _extract_retired_entries(bf_done)
    merged_mf = _extract_media_owed_list(bf_done)
    merged_partial = _extract_partial_pending_list(bf_done)

    has_retired_now = bool(merged_ret_plans or merged_ret_raws or merged_ret_canons or merged_ret_entries)
    has_ext_owed_now = bool(merged_mf or merged_partial)
    if not candidates and not has_retired_now and not has_ext_owed_now:
        return {}

    sidecar_paths = list(sidecar["paths"])
    sidecar_sync_error = ""
    has_only_legacy_sc = bool(sidecar_paths) and all(os.path.basename(sp) == "retired-burnstate.json" for sp in sidecar_paths)
    # A profile-local legacy retired-burnstate.json sits inside the *-burnstate.json glob that older builds unlink on a
    # cold cycle: copy its entries into the current sidecar names on first read, then move it out of that glob.
    _own_pd = os.path.abspath(cimp_mod.profile_dir(profile))
    legacy_own_sc = [
        sp for sp in sidecar_paths
        if os.path.basename(sp) == "retired-burnstate.json" and os.path.dirname(os.path.abspath(sp)) == _own_pd
    ]
    needs_sidecar_sync = has_retired_now and (
        bool(set(merged_ret_plans) - set(sidecar["plans"]))
        or bool(set(merged_ret_raws) - set(sidecar["raws"]))
        or bool(set(merged_ret_canons) - set(sidecar["canons"]))
        or (len(merged_ret_entries) > len(sidecar["entries"]))
        or any(
            (e.get("die_id_sha256") and not any(se.get("die_id_sha256") == e.get("die_id_sha256") for se in sidecar["entries"]))
            for e in merged_ret_entries
        )
        or (not sidecar_paths)
        or has_only_legacy_sc
        or bool(legacy_own_sc)
    )
    if needs_sidecar_sync:
        # Non-blocking try-lock so TUI redraws/read-only loads never hang while another session holds the bench lock.
        try:
            with bench_locked(cimp_mod, profile, cfg=cfg, non_blocking=True, live_macs=eff_live):
                written_sc = _write_retired_sidecar(
                    cimp_mod, profile, ident, eq,
                    merged_ret_plans, merged_ret_raws, merged_ret_canons, merged_ret_entries,
                    live_macs=eff_live,
                )
                for sp in written_sc:
                    if sp not in sidecar_paths:
                        sidecar_paths.append(sp)
                if legacy_own_sc and written_sc and all(
                    os.path.basename(w) != "retired-burnstate.json" for w in written_sc
                ):
                    for lp in legacy_own_sc:
                        os.replace(lp, lp + ".migrated")
                        if lp in sidecar_paths:
                            sidecar_paths.remove(lp)
                    _dfd = os.open(_own_pd, os.O_RDONLY)
                    try:
                        os.fsync(_dfd)
                    finally:
                        os.close(_dfd)
        except BenchIdentityConflictError:
            sidecar_sync_error = "bench identity conflict"
        except (SystemExit, OSError) as e:
            sidecar_sync_error = str(e) or type(e).__name__

    for sp in sidecar_paths:
        sc_tag = "retired-sidecar:%s (%s)" % (os.path.basename(sp), sp)
        if sc_tag not in matched_sources:
            matched_sources.append(sc_tag)

    media_sc_paths = list(media_sc["paths"])
    needs_media_sc_sync = has_ext_owed_now and (
        (len(merged_mf) > len(media_sc["media_functional_owed"]))
        or (len(merged_partial) > len(media_sc["partial_pending"]))
        or (not media_sc_paths)
        or (bool(media_sc["target_paths"]) and not all(tp in media_sc_paths for tp in media_sc["target_paths"]))
    )
    if needs_media_sc_sync:
        try:
            with bench_locked(cimp_mod, profile, cfg=cfg, non_blocking=True, live_macs=eff_live):
                written_msc = _write_media_owed_sidecar(
                    cimp_mod, profile, ident, eq, merged_mf, merged_partial, live_macs=eff_live,
                )
                for msp in written_msc:
                    if msp not in media_sc_paths:
                        media_sc_paths.append(msp)
        except (BenchIdentityConflictError, SystemExit, OSError):
            pass

    for msp in media_sc_paths:
        msc_tag = "media-owed-sidecar:%s (%s)" % (os.path.basename(msp), msp)
        if msc_tag not in matched_sources:
            matched_sources.append(msc_tag)

    base = None
    if armed_hit is not None:
        base = dict(armed_hit)
    elif bench_cycled is not None:
        base = dict(bench_cycled)
    elif any_cycled is not None:
        base = dict(any_cycled)
    elif parsed:
        base = dict(parsed[0][2])
    elif has_retired_now or has_ext_owed_now:
        base = {
            "armed_boot_id": "",
            "cycled_boot_id": "",
            "burnstate_format": BURNSTATE_FORMAT_VERSION,
        }
    if base is None:
        return {}

    for _el, _p, d in parsed:
        _preserve_unknown_keys(base, d)
    if parsed:
        for _el, _p, _d in parsed:
            if isinstance(_d, dict):
                _d.pop("_maps_merged_from_disk", None)
        _merge_card_binding_maps(base, *[d for _el, _p, d in parsed])
        base["_maps_merged_from_disk"] = _RUNTIME_MERGED_TOKEN

    _set_vr_list(base, merged_vrs)
    _set_susp_list(base, merged_susps)
    _set_replan_list(base, merged_replans)
    _set_acked_ids(base, merged_acked)
    _set_retired_plan_shas(base, merged_ret_plans)
    _set_retired_snap_raw_shas(base, merged_ret_raws)
    _set_retired_snap_canon_shas(base, merged_ret_canons)
    _set_retired_entries(base, merged_ret_entries)
    _set_fresh_captures(base, merged_caps)
    _set_media_owed_list(base, merged_mf)
    _set_partial_pending_list(base, merged_partial)

    for _el, _p, d in parsed:
        if "last_verify_rc" in d and (
            "last_verify_rc" not in base
            or _ts_after(str(d.get("last_verify_ts") or ""), str(base.get("last_verify_ts") or ""))
        ):
            for k in (
                "last_verify_rc", "last_verify_boot_id", "last_verify_dsov",
                "last_verify_ts", "last_verify_detail", "last_verify_card",
                "last_verify_plan_sha256", "last_verify_snapshot_sha256",
            ):
                if k in d:
                    base[k] = d[k]
    if matched_sources:
        base["_matched_sources"] = matched_sources
    if sidecar_paths:
        base["_retired_sidecar_paths"] = sidecar_paths
    if sidecar_sync_error:
        base["_sidecar_sync_error"] = sidecar_sync_error
    ext_sc = _scan_extended_sidecars(cimp_mod, profile, ident, eq=eq, live_macs=eff_live)
    if ext_sc:
        base["_extended_sidecar_paths"] = ext_sc
    return base


def inspect_bench_conflicts(cimp_mod, profile: str, cfg: dict | None = None, *,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Return structured details of bench identity conflicts, unidentified owed records, and owed state for owner-only rebind."""
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    conflicts = list(eq["conflicts"])
    c_profs = list(eq["conflict_profiles"])
    c_files = list(eq["conflict_files"])
    _sh, sh_c, sh_f = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
    )
    for c in sh_c:
        if c not in conflicts:
            conflicts.append(c)
    for f in sh_f:
        if f not in c_files:
            c_files.append(f)
    _sib, sib_c, sib_p, sib_f = _matching_sibling_burnstate_paths(
        cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
    )
    for c in sib_c:
        if c not in conflicts:
            conflicts.append(c)
    for p in sib_p:
        if p not in c_profs:
            c_profs.append(p)
    for f in sib_f:
        if f not in c_files:
            c_files.append(f)

    unidentified = find_unidentified_owed_records(cimp_mod, profile=profile)
    for u in unidentified:
        msg = "unidentified owed burnstate from %s (%s)" % (u["source"], u["path"])
        if msg not in conflicts:
            conflicts.append(msg)
        if u["path"] not in c_files:
            c_files.append(u["path"])

    file_summaries = []
    seen_fp: set[str] = set()
    for fp in c_files:
        ap = os.path.abspath(fp)
        if ap in seen_fp:
            continue
        seen_fp.add(ap)
        try:
            with open(ap, encoding="utf-8") as fh:
                raw = json.load(fh)
            rec_sum = _summarize_burnstate_dict(raw if isinstance(raw, dict) else None, ap, corrupt=not isinstance(raw, dict))
        except (OSError, ValueError):
            rec_sum = _summarize_burnstate_dict(None, ap, corrupt=True)
        file_summaries.append(rec_sum)

    return {
        "profile": profile,
        "identity": ident,
        "conflicts": conflicts,
        "conflict_profiles": c_profs,
        "conflict_files": c_files,
        "unidentified_records": unidentified,
        "file_summaries": file_summaries,
    }


def rebind_bench_identity(cimp_mod, profile: str, typed_token: str,
                          source: str = "cli", cfg: dict | None = None, *,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Owner-only recovery: union owed/permanent/unidentified state for THIS bench, refuse disjoint-MAC or conflicting config profiles."""
    prof = str(profile or "").strip()
    if not prof:
        return False, "REFUSED: profile name required for rebind"
    ok_id, id_msg = require_bench_identity(cimp_mod, prof, cfg=cfg)
    if not ok_id:
        return False, id_msg
    want = "REBIND " + prof
    if typed_token != want:
        return False, "REFUSED: confirmation did not match exact %r; burnstate unchanged" % want

    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, prof, cfg=cfg, allow_conflict_fallback=True, live_macs=eff_live):
        info = inspect_bench_conflicts(cimp_mod, prof, cfg=cfg, live_macs=eff_live)
        ident = info["identity"]
        if not eff_live:
            eff_live = _cached_live_macs_for_profile(cimp_mod, prof, ident=ident)
        cur_macs = set(ident.get("mac_set") or ())
        bdir = _bench_state_dir(cimp_mod, prof)
        primary = burnstate_path(cimp_mod, prof)
        pd = cimp_mod.profile_dir(prof)

        # Never absorb or unlink another physical bench's state or bypass unresolved config.json profile conflicts.
        cfg_profiles = _load_config_profiles(cimp_mod)
        for cprof in info["conflict_profiles"]:
            if cprof == prof:
                continue
            pcfg = cfg_profiles.get(cprof) if isinstance(cfg_profiles.get(cprof), dict) else {}
            if not pcfg:
                continue
            oi = _identity_from_dict(pcfg)
            o_macs = set(oi.get("mac_set") or ())
            if cur_macs and o_macs and not (cur_macs & o_macs):
                return (
                    False,
                    "REFUSED: cannot rebind across disjoint NIC MACs (profile %r has %s vs profile %r %s); "
                    "if both profiles name NICs of one physical bench, %s; if they are different benches, "
                    "give each its own bench_id"
                    % (prof, ",".join(sorted(cur_macs)), cprof, ",".join(sorted(o_macs)),
                       split_nic_exit(prof, cprof, cur_macs)),
                )
            rel_cfg = _compare_identities(ident, oi)
            if rel_cfg.startswith("conflict:"):
                return (
                    False,
                    "REFUSED: configured profile %r conflicts with profile %r (%s); "
                    "align or update profile %r with `./cimp --profile %s config ...` before rebinding"
                    % (cprof, prof, rel_cfg.split(":", 1)[1], cprof, cprof),
                )

        read_paths: list[str] = []

        def _add_rp(p: str):
            ap = os.path.abspath(p)
            if os.path.lexists(ap) and ap not in read_paths:
                read_paths.append(ap)

        _add_rp(primary)
        for p in sorted(glob.glob(os.path.join(pd, "*-burnstate.json"))):
            if _is_profile_sidecar_file(p):
                continue
            _add_rp(p)
        eq = _resolve_bench_equivalence(cimp_mod, prof, ident, live_macs=eff_live)
        sh_paths, _sc, _sf = _bench_shared_paths(
            cimp_mod, prof, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
        )
        for sp in sh_paths:
            _add_rp(sp)
        sib_matches, _sibc, _sibp, _sibf = _matching_sibling_burnstate_paths(
            cimp_mod, prof, ident, eq=eq, live_macs=eff_live,
        )
        for _sn, sib in sib_matches:
            _add_rp(sib)
        for cf in info["conflict_files"]:
            if not _is_non_burnstate_shared_file(cf) and os.path.basename(cf) != "burnstate.media-owed.json":
                _add_rp(cf)

        parsed_dicts: list[tuple[str, dict]] = []
        corrupt_found: list[str] = []
        unsupported_found: list[str] = []
        for rp in read_paths:
            try:
                with open(rp, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, ValueError):
                corrupt_found.append(rp)
                continue
            if not isinstance(d, dict):
                corrupt_found.append(rp)
                continue
            fmt_err = _check_burnstate_format(d, rp)
            if fmt_err:
                unsupported_found.append(fmt_err)
                continue
            d_macs = set(_identity_from_dict(d).get("mac_set") or ()) | set(_extract_live_macs(d))
            if cur_macs and d_macs and not ((cur_macs | set(eff_live)) & d_macs):
                return (
                    False,
                    "REFUSED: cannot absorb %s belonging to another physical bench (MACs %s vs profile %r MACs %s)"
                    % (rp, ",".join(sorted(d_macs)), prof, ",".join(sorted(cur_macs))),
                )
            parsed_dicts.append((rp, d))

        if unsupported_found:
            return False, _format_unsupported_format_refusal("; ".join(unsupported_found))

        sidecar = _load_retired_sidecar(cimp_mod, prof, ident, eq=eq, live_macs=eff_live)
        if sidecar["unsupported_msgs"]:
            return False, _format_unsupported_format_refusal("; ".join(sidecar["unsupported_msgs"]))
        if sidecar["corrupt_paths"]:
            corrupt_found.extend(sidecar["corrupt_paths"])

        armed_hit = None
        any_cycled = ""
        merged_vrs: list[dict] = []
        merged_susps: list[dict] = []
        merged_replans: list[dict] = []
        merged_acked: list[str] = []
        merged_ret_plans: list[str] = list(sidecar["plans"])
        merged_ret_raws: list[str] = list(sidecar["raws"])
        merged_ret_canons: list[str] = list(sidecar["canons"])
        merged_ret_entries: list[dict] = list(sidecar["entries"])
        media_sc_rb = _load_media_owed_sidecar(cimp_mod, prof, ident, eq=eq, live_macs=eff_live)
        merged_caps: list[dict] = []
        merged_mf: list[dict] = list(media_sc_rb["media_functional_owed"])
        merged_partial: list[dict] = list(media_sc_rb["partial_pending"])

        for _rp, d in parsed_dicts:
            if _armed_priority(d) > (_armed_priority(armed_hit) if armed_hit is not None else 0):
                armed_hit = d
            c_bid = (d.get("cycled_boot_id") or "").strip()
            if c_bid and not any_cycled:
                any_cycled = c_bid
            merged_vrs = _union_vr_lists(merged_vrs, _extract_vr_list(d))
            merged_susps = _union_susp_lists(merged_susps, _extract_susp_list(d))
            merged_replans = _union_replan_lists(merged_replans, _extract_replan_list(d))
            merged_acked = _union_acked_ids(merged_acked, _extract_acked_ids(d))
            merged_ret_plans = _union_str_list(merged_ret_plans, _extract_retired_plan_shas(d), lower=True)
            merged_ret_raws = _union_str_list(merged_ret_raws, _extract_retired_snap_raw_shas(d), lower=True)
            merged_ret_canons = _union_str_list(merged_ret_canons, _extract_retired_snap_canon_shas(d), lower=True)
            merged_ret_entries = _union_replan_lists(merged_ret_entries, _extract_retired_entries(d))
            merged_caps = _union_fresh_captures(merged_caps, _extract_fresh_captures(d))
            merged_mf = _union_media_owed_lists(merged_mf, _extract_media_owed_list(d))
            merged_partial = _union_partial_pending_lists(merged_partial, _extract_partial_pending_list(d))

        merged_replans = _synthesize_migrated_abandoned_replans(merged_susps, merged_replans)
        bf_seed: dict = {}
        _set_replan_list(bf_seed, merged_replans)
        _set_retired_plan_shas(bf_seed, merged_ret_plans)
        _set_retired_snap_raw_shas(bf_seed, merged_ret_raws)
        _set_retired_snap_canon_shas(bf_seed, merged_ret_canons)
        _set_retired_entries(bf_seed, merged_ret_entries)
        bf_done = backfill_legacy_retirement_shas(cimp_mod, prof, bf_seed, eff=cfg, eq=eq)
        merged_replans = _extract_replan_list(bf_done)
        merged_ret_plans = _extract_retired_plan_shas(bf_done)
        merged_ret_raws = _extract_retired_snap_raw_shas(bf_done)
        merged_ret_canons = _extract_retired_snap_canon_shas(bf_done)
        merged_ret_entries = _extract_retired_entries(bf_done)

        stamp = _utc_now_iso()
        if corrupt_found:
            merged_vrs = _union_vr_lists(merged_vrs, [{
                "rc": "unknown",
                "corrupt": True,
                "burn_boot_id": "",
                "plan_sha256": "",
                "snapshot_sha256": "",
                "plan_path": "",
                "snapshot_path": "",
                "card": "",
                "ts": stamp,
            }])

        data: dict = {
            "armed_boot_id": (armed_hit.get("armed_boot_id") or "").strip() if armed_hit else "",
            "card": str(armed_hit.get("card") or "") if armed_hit else "",
            "cycled_boot_id": "" if armed_hit else any_cycled,
            "reason": str(armed_hit.get("reason") or "rebind") if armed_hit else "rebind",
            "ts": stamp,
            "rebound_at": stamp,
            "rebound_by_profile": prof,
        }
        if armed_hit:
            for k in ("plan_sha256", "snapshot_sha256", "snapshot_canonical_sha256", "die_id_sha256",
                      "plan_path", "snapshot_path", "write_token"):
                if armed_hit.get(k):
                    data[k] = armed_hit[k]
        for _rp, d in parsed_dicts:
            _preserve_unknown_keys(data, d)
        _set_vr_list(data, merged_vrs)
        _set_susp_list(data, merged_susps)
        _set_replan_list(data, merged_replans)
        _set_acked_ids(data, merged_acked)
        _set_retired_plan_shas(data, merged_ret_plans)
        _set_retired_snap_raw_shas(data, merged_ret_raws)
        _set_retired_snap_canon_shas(data, merged_ret_canons)
        _set_retired_entries(data, merged_ret_entries)
        _set_fresh_captures(data, merged_caps)
        _set_media_owed_list(data, merged_mf)
        _set_partial_pending_list(data, merged_partial)

        # Preserve per-card last_burn / last_verified maps, foreign-write watermark, and newest top-level
        # verification/burn metadata across rebind so Stage 7 [D] evidence and mixed-version detection survive.
        best_lv_src: dict | None = None
        best_lv_at = ""
        best_lb_src: dict | None = None
        best_lb_ts = ""
        for _rp, d in parsed_dicts:
            d_lvat = str(d.get("last_verified_at") or "").strip()
            if d_lvat and (best_lv_src is None or _ts_after(d_lvat, best_lv_at)):
                best_lv_src = d
                best_lv_at = d_lvat
            elif best_lv_src is None and any(d.get(k) for k in ("last_verified_burn_boot_id", "last_verified_plan_sha256", "last_verified_after_boot_id", "last_verified_card")):
                best_lv_src = d
            d_lbb = str(d.get("last_burn_boot_id") or "").strip()
            d_ts_b = str(d.get("ts") or "").strip()
            if d_lbb and (best_lb_src is None or _ts_after(d_ts_b, best_lb_ts)):
                best_lb_src = d
                best_lb_ts = d_ts_b
        if best_lv_src is not None:
            for lk in (
                "last_verified_at", "last_verified_sync_at", "last_verified_rc",
                "last_verified_card", "last_verified_burn_boot_id",
                "last_verified_plan_sha256", "last_verified_after_boot_id",
            ):
                if lk in best_lv_src and best_lv_src[lk] not in (None, ""):
                    data[lk] = best_lv_src[lk]
        if best_lb_src is not None:
            for bk in ("last_burn_boot_id", "last_burn_card", "prev_last_burn_boot_id", "prev_last_burn_card"):
                if bk in best_lb_src and best_lb_src[bk] not in (None, ""):
                    data[bk] = best_lb_src[bk]
        for _rp, _d in parsed_dicts:
            if isinstance(_d, dict):
                _d.pop("_maps_merged_from_disk", None)
        merged_lb, merged_lv = _merge_card_binding_maps(data, *(d for _rp, d in parsed_dicts))
        _apply_current_identity(data, prof, ident, live_macs=eff_live)
        data["writer_stamp"] = _compute_writer_stamp(data)

        cur_shared: list[str] = []
        if bdir:
            if ident.get("bench_id"):
                cur_shared.append(os.path.abspath(os.path.join(
                    bdir, "bench-%s.json" % hashlib.sha256(ident["bench_id"].encode("utf-8")).hexdigest()[:16],
                )))
            for mac in sorted(set(ident.get("mac_set") or ()) | set(eff_live)):
                p_m = os.path.abspath(os.path.join(
                    bdir, "mac-%s.json" % hashlib.sha256(mac.encode("utf-8")).hexdigest()[:24],
                ))
                if p_m not in cur_shared:
                    cur_shared.append(p_m)

        has_any_state = bool(
            data["armed_boot_id"] or data["cycled_boot_id"] or merged_vrs or merged_susps
            or merged_replans or merged_acked or merged_ret_plans or merged_ret_raws
            or merged_ret_canons or merged_ret_entries or merged_caps or merged_mf
            or merged_partial or merged_lb or merged_lv
            or data.get("legacy_unscoped_verified_at")
            or _record_has_extended_state(data)
        )
        jpath = append_burnstate_journal(cimp_mod, prof, {
            "event": "rebind_bench_identity",
            "profile": prof,
            "source": source,
            "typed": typed_token,
            "conflicts": list(info["conflicts"]),
            "conflict_files": list(info["conflict_files"]),
            "unioned_armed_boot_id": data["armed_boot_id"],
            "unioned_verify_required_count": len(merged_vrs),
            "unioned_suspect_count": len(merged_susps),
            "unioned_replan_required_count": len(merged_replans),
            "unioned_retired_plan_count": len(merged_ret_plans),
            "unioned_media_functional_owed_count": len(merged_mf),
            "ts": stamp,
        })

        payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if has_any_state:
            _write_private_bytes(primary, payload, mode=0o600)
            for sp in cur_shared:
                _write_private_bytes(sp, payload, mode=0o600)
            for _sn, sib in sib_matches:
                if os.path.basename(sib) == "bench-burnstate.json":
                    _write_private_bytes(sib, payload, mode=0o600)
        if merged_ret_plans or merged_ret_raws or merged_ret_canons or merged_ret_entries:
            _write_retired_sidecar(
                cimp_mod, prof, ident, eq,
                merged_ret_plans, merged_ret_raws, merged_ret_canons, merged_ret_entries,
                live_macs=eff_live,
            )
        if merged_mf or merged_partial:
            _write_media_owed_sidecar(
                cimp_mod, prof, ident, eq, merged_mf, merged_partial, live_macs=eff_live,
            )

        cur_shared_set = set(cur_shared)
        bdir_abs = os.path.abspath(bdir) if bdir else ""
        unlinked: list[str] = []
        touched_dirs: set[str] = set()
        stale_candidates = list(info["conflict_files"]) + _legacy_shared_mirrors_to_unlink(
            cimp_mod, prof, ident, eq=eq, live_macs=eff_live,
        )
        for cf in stale_candidates:
            ap = os.path.abspath(cf)
            if ap == os.path.abspath(primary) or ap in cur_shared_set:
                continue
            if _is_non_burnstate_shared_file(ap) or _is_profile_sidecar_file(ap):
                continue
            if bdir_abs and os.path.dirname(ap) == bdir_abs:
                try:
                    os.unlink(ap)
                    unlinked.append(ap)
                    touched_dirs.add(bdir_abs)
                except OSError:
                    pass
            elif os.path.basename(ap) in ("bench-burnstate.json", "burnstate.json"):
                if has_any_state:
                    _write_private_bytes(ap, payload, mode=0o600)
                else:
                    try:
                        os.unlink(ap)
                        unlinked.append(ap)
                        touched_dirs.add(os.path.dirname(ap))
                    except OSError:
                        pass
            elif os.path.basename(ap).endswith("-burnstate.json"):
                try:
                    os.unlink(ap)
                    unlinked.append(ap)
                    touched_dirs.add(os.path.dirname(ap))
                except OSError:
                    pass
        for dpath in sorted(touched_dirs):
            try:
                _fsync_dir(dpath)
            except OSError:
                pass

        extra_cfg = ""
        if info["conflict_profiles"]:
            extra_cfg = " (also check `cimp config` on conflicting profile(s): %s)" % ", ".join(info["conflict_profiles"])
        return (
            True,
            "Rebound bench identity to profile %r (preserved armed=%s, verify_required=%d, suspect=%d, replan=%d; "
            "unlinked %d stale mirror(s); journaled to %s)%s"
            % (
                prof, data["armed_boot_id"][:12] or "none", len(merged_vrs), len(merged_susps),
                len(merged_replans), len(unlinked), jpath, extra_cfg,
            ),
        )


def burn_rc_requires_verify(rc: int) -> bool:
    """Return True for any real burn exit that may have armed or programmed the card."""
    rc_i = int(rc)
    return (rc_i in (0, 2, 3, 6, 255)) or (rc_i < 0) or (rc_i >= 128)


def _norm_abs_path(path: str) -> str:
    s = str(path or "").strip()
    return os.path.abspath(os.path.expanduser(s)) if s else ""


def mark_boot_armed(cimp_mod, profile: str, card_label: str, boot_id: str, reason: str = "burn",
                    plan_sha256: str = "", snapshot_sha256: str = "",
                    plan_path: str = "", snapshot_path: str = "",
                    set_verify_pending: bool | None = None, cfg: dict | None = None,
                    write_token: str = "", wrapper_pid: int | None = None,
                    live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> str:
    """Persist armed_boot_id (mode 0600, fsynced + dir-fsynced) BEFORE arm-check or burn so crash/relaunch stays gated.

    For real burns (reason == 'burn' or set_verify_pending=True), atomically writes verify_required {rc: 'pending', ...}
    in the same fsynced write so an abrupt SIGHUP/SIGKILL/disconnect mid-burn cannot drop the post-burn verify gate.
    """
    bid = (boot_id or "").strip()
    if not bid:
        raise ValueError("mark_boot_armed requires a non-empty boot_id")
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        prev = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        prev_armed = (prev.get("armed_boot_id") or "").strip()
        if prev_armed == "__unsupported_format__":
            raise SystemExit(_format_unsupported_format_refusal(prev.get("unsupported_format"), prev.get("_unsupported_paths")))
        prev_ok = prev_armed not in _SENTINEL_ARMED
        prev_vrs = _extract_vr_list(prev) if prev_ok else []
        prev_susps = _extract_susp_list(prev) if prev_ok else []
        prev_replans = _extract_replan_list(prev) if prev_ok else []
        prev_acked = _extract_acked_ids(prev) if prev_ok else []
        prev_ret_plans = _extract_retired_plan_shas(prev) if prev_ok else []
        prev_ret_raws = _extract_retired_snap_raw_shas(prev) if prev_ok else []
        prev_ret_snaps = _extract_retired_snap_canon_shas(prev) if prev_ok else []
        prev_ret_entries = _extract_retired_entries(prev) if prev_ok else []
        prev_caps = _extract_fresh_captures(prev) if prev_ok else []
        prev_mf = _extract_media_owed_list(prev) if prev_ok else []
        prev_partial = _extract_partial_pending_list(prev) if prev_ok else []
        stamp = _utc_now_iso()
        psha = str(plan_sha256 or "").strip().lower()
        ssha = str(snapshot_sha256 or "").strip().lower()
        ppath = _norm_abs_path(plan_path)
        spath = _norm_abs_path(snapshot_path)
        scanon = canonical_snapshot_sha256(spath) if spath else ""
        die_sha = snapshot_die_id_sha256(spath) if spath else ""
        tok = (write_token or "").strip() or uuid.uuid4().hex
        data = {
            "armed_boot_id": bid,
            "card": card_label or "default",
            "cycled_boot_id": "",
            "reason": reason,
            "ts": stamp,
            "write_token": tok,
        }
        if prev_ok:
            _preserve_unknown_keys(data, prev)
            _merge_card_binding_maps(data, prev)
            for _lvk in (
                "last_burn_boot_id", "last_burn_card", "prev_last_burn_boot_id", "prev_last_burn_card",
                "last_verified_at",
            ):
                if prev.get(_lvk) not in (None, ""):
                    data[_lvk] = prev[_lvk]
            _prev_has_lv = isinstance(prev.get("last_verified_by_card"), dict) and bool(prev.get("last_verified_by_card"))
            _prev_sync = str(prev.get("last_verified_sync_at") or "").strip()
            _prev_lvat = str(prev.get("last_verified_at") or "").strip()
            _prev_lv_synced = (bool(_prev_sync) and _prev_sync == _prev_lvat) or (not _prev_has_lv and not _prev_sync)
            if _prev_lv_synced:
                for _lvk in (
                    "last_verified_burn_boot_id", "last_verified_plan_sha256",
                    "last_verified_card", "last_verified_after_boot_id",
                ):
                    if prev.get(_lvk) not in (None, ""):
                        data[_lvk] = prev[_lvk]
                if _prev_sync:
                    data["last_verified_sync_at"] = _prev_sync
                else:
                    data.pop("last_verified_sync_at", None)
            else:
                for _lvk in (
                    "last_verified_burn_boot_id", "last_verified_plan_sha256",
                    "last_verified_card", "last_verified_after_boot_id", "last_verified_sync_at",
                ):
                    data.pop(_lvk, None)
        if psha:
            data["plan_sha256"] = psha
        if ssha:
            data["snapshot_sha256"] = ssha
        if ppath:
            data["plan_path"] = ppath
        if spath:
            data["snapshot_path"] = spath
        if scanon:
            data["snapshot_canonical_sha256"] = scanon
        if die_sha:
            data["die_id_sha256"] = die_sha
        want_pending = (reason == "burn") if set_verify_pending is None else bool(set_verify_pending)
        if want_pending:
            _arm_c = str(card_label or "").strip()
            _prev_lbb = str(prev.get("last_burn_boot_id") or "").strip() if prev_ok else ""
            _prev_lbc = str(prev.get("last_burn_card") or prev.get("card") or "").strip() if prev_ok else ""
            if _prev_lbb and _prev_lbb != bid:
                data["prev_last_burn_boot_id"] = _prev_lbb
                if _prev_lbc:
                    data["prev_last_burn_card"] = _prev_lbc
                else:
                    data.pop("prev_last_burn_card", None)
            elif not _prev_lbb:
                data.pop("prev_last_burn_boot_id", None)
                data.pop("prev_last_burn_card", None)
            data["last_burn_boot_id"] = bid
            data["last_burn_card"] = _arm_c
            if _arm_c:
                _lb_m = dict(data.get("last_burn_by_card") or {})
                _old_ce = _lb_m.get(_arm_c) if isinstance(_lb_m.get(_arm_c), dict) else {}
                _new_ce: dict[str, str] = {"boot_id": bid, "plan_sha256": psha, "ts": stamp}
                _old_cbid = str(_old_ce.get("boot_id") or "").strip()
                if _old_cbid and _old_cbid != bid:
                    _new_ce["prev_boot_id"] = _old_cbid
                    _new_ce["prev_plan_sha256"] = str(_old_ce.get("plan_sha256") or "").strip().lower()
                    _new_ce["prev_ts"] = str(_old_ce.get("ts") or "").strip()
                elif _old_cbid == bid and _old_ce.get("prev_boot_id"):
                    _new_ce["prev_boot_id"] = str(_old_ce.get("prev_boot_id") or "").strip()
                    _new_ce["prev_plan_sha256"] = str(_old_ce.get("prev_plan_sha256") or "").strip().lower()
                    _new_ce["prev_ts"] = str(_old_ce.get("prev_ts") or "").strip()
                _lb_m[_arm_c] = _new_ce
                data["last_burn_by_card"] = _lb_m
            new_vr = {
                "rc": "pending",
                "burn_boot_id": bid,
                "plan_sha256": psha,
                "snapshot_sha256": ssha,
                "snapshot_canonical_sha256": scanon,
                "die_id_sha256": die_sha,
                "plan_path": ppath,
                "snapshot_path": spath,
                "card": str(card_label or ""),
                "ts": stamp,
                "write_token": tok,
                "wrapper_pid": int(wrapper_pid if wrapper_pid is not None else os.getpid()),
                "session_id": tok,
                "tty": _current_tty_name(),
                "tmux_pane": str(os.environ.get("TMUX_PANE") or "").strip(),
            }
            _set_vr_list(data, _union_vr_lists([new_vr], prev_vrs))
        elif prev_vrs:
            _set_vr_list(data, prev_vrs)
        if prev_susps:
            _set_susp_list(data, prev_susps)
        if prev_replans:
            _set_replan_list(data, prev_replans)
        if prev_acked:
            _set_acked_ids(data, prev_acked)
        if prev_ret_plans:
            _set_retired_plan_shas(data, prev_ret_plans)
        if prev_ret_raws:
            _set_retired_snap_raw_shas(data, prev_ret_raws)
        if prev_ret_snaps:
            _set_retired_snap_canon_shas(data, prev_ret_snaps)
        if prev_ret_entries:
            _set_retired_entries(data, prev_ret_entries)
        if prev_caps:
            _set_fresh_captures(data, prev_caps)
        if prev_mf:
            _set_media_owed_list(data, prev_mf)
        if prev_partial:
            _set_partial_pending_list(data, prev_partial)
        return _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)


def clear_pending_verify_on_clean_refusal(cimp_mod, profile: str, card_label: str, burn_boot_id: str,
                                          cfg: dict | None = None, write_token: str = "",
                                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> bool:
    """Remove ONLY the pending verify_required matching burn_boot_id (and write_token if set) on vfi_burn rc in (1, 4, 5)."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return False
        vr_list = _extract_vr_list(bs)
        if not vr_list:
            return False
        bid = (burn_boot_id or "").strip()
        if not bid:
            return False
        tok = (write_token or "").strip()
        kept = []
        removed = False
        for vr in vr_list:
            is_match = (
                vr.get("rc") == "pending"
                and (vr.get("burn_boot_id") or "").strip() == bid
                and (not tok or not vr.get("write_token") or vr.get("write_token") == tok)
            )
            if is_match and not removed:
                removed = True
                continue
            kept.append(vr)
        if not removed:
            return False
        data = _strip_runtime_keys(bs)
        _set_vr_list(data, kept)
        if (data.get("reason") or "").strip() in ("", "burn"):
            data["reason"] = "burn-refused"
        _merge_card_binding_maps(data, bs)
        _ref_c = str(card_label or data.get("card") or "").strip()
        _lb_m = dict(data.get("last_burn_by_card") or {})
        _lv_m = dict(data.get("last_verified_by_card") or {})
        if _ref_c and isinstance(_lb_m.get(_ref_c), dict) and str(_lb_m[_ref_c].get("boot_id") or "").strip() == bid:
            _ce = dict(_lb_m[_ref_c])
            _p_bid = str(_ce.get("prev_boot_id") or "").strip()
            if _p_bid:
                _lb_m[_ref_c] = {
                    "boot_id": _p_bid,
                    "plan_sha256": str(_ce.get("prev_plan_sha256") or "").strip().lower(),
                    "ts": str(_ce.get("prev_ts") or "").strip(),
                }
            else:
                _lv_ce = _lv_m.get(_ref_c) if isinstance(_lv_m.get(_ref_c), dict) else {}
                _lv_cbid = str(_lv_ce.get("burn_boot_id") or "").strip()
                if _lv_cbid and _lv_cbid != bid and not _card_has_abandoned_or_retired_history(data, _ref_c):
                    _lb_m[_ref_c] = {
                        "boot_id": _lv_cbid,
                        "plan_sha256": str(_lv_ce.get("plan_sha256") or "").strip().lower(),
                        "ts": str(_lv_ce.get("at") or "").strip(),
                    }
                else:
                    _lb_m.pop(_ref_c, None)
            if _lb_m:
                data["last_burn_by_card"] = _lb_m
            else:
                data.pop("last_burn_by_card", None)
        if str(data.get("last_burn_boot_id") or "").strip() == bid:
            _rest_lbb = str(data.pop("prev_last_burn_boot_id", "") or "").strip()
            _rest_lbc = str(data.pop("prev_last_burn_card", "") or "").strip()
            if not _rest_lbb:
                _lv_bb = str(data.get("last_verified_burn_boot_id") or "").strip()
                _lv_c_top = str(data.get("last_verified_card") or "").strip()
                if _lv_bb and _lv_bb != bid and not _card_has_abandoned_or_retired_history(data, _lv_c_top or _ref_c):
                    _rest_lbb = _lv_bb
                    _rest_lbc = _lv_c_top
            if _rest_lbb:
                data["last_burn_boot_id"] = _rest_lbb
                if _rest_lbc:
                    data["last_burn_card"] = _rest_lbc
                else:
                    data.pop("last_burn_card", None)
            else:
                data.pop("last_burn_boot_id", None)
                data.pop("last_burn_card", None)
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return True


def _unlink_if_token_matches(paths: list[str], write_token: str) -> None:
    """CAS unlink helper: only unlink files whose on-disk JSON carries this exact write_token."""
    for p in paths:
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(raw, dict) and raw.get("write_token") == write_token:
            try:
                os.unlink(p)
            except OSError:
                pass


def cas_restore_burnstate_after_lock_refusal(cimp_mod, profile: str, card_label: str, prev_bs: dict,
                                             write_token: str, cfg: dict | None = None,
                                             live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> bool:
    """Compare-and-swap restore after remote pre-exec flock refusal: only reverts entries tagged with write_token.

    Never calls clear_burnstate() blindly; never clears armed_boot_id if another session owns a pending or
    differently tokenized verify_required entry.
    """
    tok = (write_token or "").strip()
    if not tok:
        return False
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        cur = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        cur_armed = (cur.get("armed_boot_id") or "").strip()
        if cur_armed in _SENTINEL_ARMED:
            return False
        cur_vrs = _extract_vr_list(cur)
        cur_susps = _extract_susp_list(cur)
        cur_replans = _extract_replan_list(cur)
        cur_acked = _extract_acked_ids(cur)
        cur_ret_plans = _extract_retired_plan_shas(cur)
        cur_ret_raws = _extract_retired_snap_raw_shas(cur)
        cur_ret_snaps = _extract_retired_snap_canon_shas(cur)
        cur_ret_entries = _extract_retired_entries(cur)
        cur_caps = _extract_fresh_captures(cur)
        cur_mf = _extract_media_owed_list(cur)
        remaining_vrs = [
            vr for vr in cur_vrs
            if not (vr.get("rc") == "pending" and vr.get("write_token") == tok)
        ]

        other_active_pending = any(
            vr.get("rc") == "pending"
            or (bool(vr.get("write_token")) and vr.get("write_token") != tok)
            for vr in remaining_vrs
        )

        if cur.get("write_token") != tok or other_active_pending:
            if len(remaining_vrs) != len(cur_vrs):
                data = _strip_runtime_keys(cur)
                _set_vr_list(data, remaining_vrs)
                _set_susp_list(data, cur_susps)
                _set_replan_list(data, cur_replans)
                _set_acked_ids(data, cur_acked)
                _set_retired_plan_shas(data, cur_ret_plans)
                _set_retired_snap_raw_shas(data, cur_ret_raws)
                _set_retired_snap_canon_shas(data, cur_ret_snaps)
                _set_retired_entries(data, cur_ret_entries)
                _set_fresh_captures(data, cur_caps)
                _set_media_owed_list(data, cur_mf)
                _set_partial_pending_list(data, _extract_partial_pending_list(cur))
                _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
            return False

        prev_clean = _strip_runtime_keys(prev_bs) if isinstance(prev_bs, dict) else {}
        prev_armed = (prev_clean.get("armed_boot_id") or "").strip()
        if prev_armed in _SENTINEL_ARMED:
            return False
        prev_vrs = _extract_vr_list(prev_clean)
        prev_susps = _extract_susp_list(prev_clean)
        prev_replans = _extract_replan_list(prev_clean)
        prev_acked = _extract_acked_ids(prev_clean)
        prev_ret_plans = _extract_retired_plan_shas(prev_clean)
        prev_ret_raws = _extract_retired_snap_raw_shas(prev_clean)
        prev_ret_snaps = _extract_retired_snap_canon_shas(prev_clean)
        prev_ret_entries = _extract_retired_entries(prev_clean)
        prev_caps = _extract_fresh_captures(prev_clean)
        prev_mf = _extract_media_owed_list(prev_clean)

        merged_vrs = _union_vr_lists(remaining_vrs, prev_vrs)
        merged_susps = _union_susp_lists(cur_susps, prev_susps)
        merged_replans = _union_replan_lists(cur_replans, prev_replans)
        merged_acked = _union_acked_ids(cur_acked, prev_acked)
        merged_ret_plans = _union_str_list(cur_ret_plans, prev_ret_plans, lower=True)
        merged_ret_raws = _union_str_list(cur_ret_raws, prev_ret_raws, lower=True)
        merged_ret_snaps = _union_str_list(cur_ret_snaps, prev_ret_snaps, lower=True)
        merged_ret_entries = _union_replan_lists(cur_ret_entries, prev_ret_entries)
        merged_caps = _union_fresh_captures(cur_caps, prev_caps)
        merged_mf = _union_media_owed_lists(cur_mf, prev_mf)
        merged_partial = _union_partial_pending_lists(_extract_partial_pending_list(cur), _extract_partial_pending_list(prev_clean))
        prev_cycled = (prev_clean.get("cycled_boot_id") or "").strip()
        has_ext = bool(_record_has_extended_state(cur) or _record_has_extended_state(prev_clean) or merged_mf or merged_partial)

        if (
            prev_armed or prev_cycled or merged_vrs or merged_susps
            or merged_replans or merged_acked or merged_ret_plans or merged_ret_raws
            or merged_ret_snaps or merged_ret_entries or merged_caps or has_ext
        ):
            restored = dict(prev_clean)
            _preserve_unknown_keys(restored, cur)
            restored.pop("write_token", None)
            restored["armed_boot_id"] = prev_armed
            restored["cycled_boot_id"] = prev_cycled
            restored.setdefault("card", prev_clean.get("card") or "")
            restored.setdefault("reason", prev_clean.get("reason") or ("cold-cycle" if prev_cycled else ""))
            restored.setdefault("ts", prev_clean.get("ts") or _utc_now_iso())
            _set_vr_list(restored, merged_vrs)
            _set_susp_list(restored, merged_susps)
            _set_replan_list(restored, merged_replans)
            _set_acked_ids(restored, merged_acked)
            _set_retired_plan_shas(restored, merged_ret_plans)
            _set_retired_snap_raw_shas(restored, merged_ret_raws)
            _set_retired_snap_canon_shas(restored, merged_ret_snaps)
            _set_retired_entries(restored, merged_ret_entries)
            _set_fresh_captures(restored, merged_caps)
            _set_media_owed_list(restored, merged_mf)
            _set_partial_pending_list(restored, merged_partial)
            _write_burnstate_synced(cimp_mod, profile, restored, card_label=card_label, cfg=cfg, live_macs=eff_live)
            return True

        ident = _bench_identity(cimp_mod, profile, cfg=cfg)
        eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
        targets = [burnstate_path(cimp_mod, profile, card_label)]
        sh_paths, _sc, _sf = _bench_shared_paths(
            cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
        )
        targets.extend(sh_paths)
        sib_matches, _sibc, _sibp, _sibf = _matching_sibling_burnstate_paths(
            cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
        )
        targets.extend(p for _sn, p in sib_matches if os.path.basename(p) == "bench-burnstate.json")
        _unlink_if_token_matches(targets, tok)
        return True


def record_burn_outcome(cimp_mod, profile: str, card_label: str, burn_boot_id: str, rc: int,
                        plan_sha256: str = "", snapshot_sha256: str = "",
                        plan_path: str = "", snapshot_path: str = "",
                        cfg: dict | None = None,
                        live_macs: list[str] | set[str] | tuple[str, ...] | None = None, *,
                        partial_pending: dict | None = None,
                        clear_partial_for_plan: str = "") -> dict:
    """Persist verify_required (and optional partial_pending) in bench-burnstate.json and sidecars for any burn exit."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return dict(bs)
        rc_i = int(rc)
        if not burn_rc_requires_verify(rc_i) and not partial_pending:
            return dict(bs)
        bid = (burn_boot_id or "").strip()
        stamp = _utc_now_iso()
        vr_list = _extract_vr_list(bs)
        psha = str(plan_sha256 or "").strip().lower()
        ssha = str(snapshot_sha256 or "").strip().lower()
        prev_vr_match = None
        for vr in vr_list:
            if (vr.get("burn_boot_id") or "").strip() == bid and (
                (vr.get("card") or "").strip() == str(card_label or "").strip() or not vr.get("card")
            ):
                prev_vr_match = vr
                break
        ppath = _norm_abs_path(plan_path) or str((prev_vr_match or {}).get("plan_path") or bs.get("plan_path") or "")
        spath = _norm_abs_path(snapshot_path) or str((prev_vr_match or {}).get("snapshot_path") or bs.get("snapshot_path") or "")
        scanon = (
            str((prev_vr_match or {}).get("snapshot_canonical_sha256") or bs.get("snapshot_canonical_sha256") or "").strip().lower()
            or (canonical_snapshot_sha256(spath) if spath else "")
        )
        die_sha = (
            str((prev_vr_match or {}).get("die_id_sha256") or bs.get("die_id_sha256") or "").strip().lower()
            or (snapshot_die_id_sha256(spath) if spath else "")
        )

        new_vr = {
            "rc": rc_i,
            "burn_boot_id": str(burn_boot_id or ""),
            "plan_sha256": psha,
            "snapshot_sha256": ssha,
            "snapshot_canonical_sha256": scanon,
            "die_id_sha256": die_sha,
            "plan_path": ppath,
            "snapshot_path": spath,
            "card": str(card_label or ""),
            "ts": stamp,
        }
        next_vrs = []
        replaced = False
        for vr in vr_list:
            same_burn = (
                (vr.get("burn_boot_id") or "").strip() == bid
                and (vr.get("card") or "").strip() == str(card_label or "").strip()
                and (
                    (vr.get("plan_sha256") or "").strip().lower() == psha
                    or vr.get("rc") == "pending"
                )
            )
            if same_burn and not replaced:
                next_vrs.append(new_vr)
                replaced = True
            else:
                next_vrs.append(vr)
        if not replaced:
            next_vrs.insert(0, new_vr)

        data = _strip_runtime_keys(bs)
        if not (data.get("armed_boot_id") or "").strip():
            data["armed_boot_id"] = bid
        _merge_card_binding_maps(data, bs)
        if bid and burn_rc_requires_verify(rc_i):
            _rbo_c = str(card_label or data.get("card") or "").strip()
            data["last_burn_boot_id"] = bid
            data["last_burn_card"] = _rbo_c
            data.pop("prev_last_burn_boot_id", None)
            data.pop("prev_last_burn_card", None)
            if _rbo_c:
                _lb_m = dict(data.get("last_burn_by_card") or {})
                _lb_m[_rbo_c] = {"boot_id": bid, "plan_sha256": psha, "ts": stamp}
                data["last_burn_by_card"] = _lb_m
        if not data.get("card"):
            data["card"] = card_label or "default"
        data.setdefault("cycled_boot_id", "")
        data.setdefault("reason", "burn")
        data.setdefault("ts", stamp)
        if ppath:
            data["plan_path"] = ppath
        if spath:
            data["snapshot_path"] = spath
        if scanon:
            data["snapshot_canonical_sha256"] = scanon
        if die_sha:
            data["die_id_sha256"] = die_sha
        if burn_rc_requires_verify(rc_i):
            _set_vr_list(data, next_vrs)
        pp_list = _extract_partial_pending_list(bs)
        replace_pp = False
        if isinstance(partial_pending, dict) and partial_pending:
            pp_entry = dict(partial_pending)
            pp_entry.setdefault("plan_sha256", psha)
            pp_entry.setdefault("card", str(card_label or ""))
            pp_entry.setdefault("burn_boot_id", bid)
            pp_entry.setdefault("rc", rc_i)
            pp_entry.setdefault("ts", stamp)
            if die_sha and not pp_entry.get("die_id_sha256"):
                pp_entry["die_id_sha256"] = die_sha
            pp_list = _union_partial_pending_lists(pp_list, [pp_entry])
        elif clear_partial_for_plan and rc_i == 0:
            want_cp = str(clear_partial_for_plan).strip().lower()
            kept_pp = [
                pe for pe in pp_list
                if (pe.get("plan_sha256") or "").strip().lower() not in ("", want_cp)
            ]
            if len(kept_pp) != len(pp_list):
                pp_list = kept_pp
                replace_pp = True
        _set_partial_pending_list(data, pp_list)
        _write_burnstate_synced(
            cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live,
            replace_media_sidecar=replace_pp, replace_partial=replace_pp,
        )
        return data


def record_fresh_cold_capture(cimp_mod, profile: str, *, snap_path: str, boot_id: str, dsov: int = 1,
                              card_label: str = "", cfg: dict | None = None,
                              always_record: bool = False,
                              live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict | None:
    """Persist verified cold capture provenance in burnstate so replan_required can prove post-abandon freshness."""
    bid = (boot_id or "").strip()
    if not bid or int(dsov) != 1 or not snap_path or not os.path.isfile(snap_path):
        return None
    try:
        raw_sha = fc.sha256_file(snap_path).strip().lower()
    except OSError:
        return None
    canon_sha = canonical_snapshot_sha256(snap_path)
    die_sha = snapshot_die_id_sha256(snap_path)
    if not (raw_sha or canon_sha):
        return None
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return None
        if not bs and not always_record:
            return None
        stamp = _utc_now_iso()
        entry = {
            "snapshot_sha256": raw_sha,
            "canonical_sha256": canon_sha,
            "die_id_sha256": die_sha,
            "boot_id": bid,
            "dsov": 1,
            "card": str(card_label or "").strip(),
            "ts": stamp,
        }
        data = _strip_runtime_keys(bs) if bs else {
            "armed_boot_id": "",
            "card": str(card_label or "").strip(),
            "cycled_boot_id": bid,
            "reason": "cold-capture",
            "ts": stamp,
        }
        caps = _union_fresh_captures(_extract_fresh_captures(bs), [entry])
        _set_fresh_captures(data, caps)
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return entry


def record_verify_attempt(cimp_mod, profile: str, *, verify_rc: int, after_boot_id: str, dsov: int,
                          card_label: str = "", detail: str = "", cfg: dict | None = None,
                          plan_sha256: str = "", snapshot_sha256: str = "", burn_boot_id: str = "",
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Persist metadata of a post-burn cold verify attempt ONLY on a matching verify_required entry (and top-level)."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return dict(bs)
        after_bid = (after_boot_id or "").strip()
        stamp = _utc_now_iso()
        want_card = str(card_label or "").strip()
        want_psha = str(plan_sha256 or "").strip().lower()
        want_ssha = str(snapshot_sha256 or "").strip().lower()
        want_bbid = str(burn_boot_id or "").strip()

        data = _strip_runtime_keys(bs)
        data["last_verify_rc"] = int(verify_rc)
        data["last_verify_boot_id"] = after_bid
        data["last_verify_dsov"] = int(dsov)
        data["last_verify_ts"] = stamp
        data["last_verify_detail"] = str(detail or "").strip()
        if want_card:
            data["last_verify_card"] = want_card
            if not data.get("card"):
                data["card"] = want_card
        if want_psha:
            data["last_verify_plan_sha256"] = want_psha
        if want_ssha:
            data["last_verify_snapshot_sha256"] = want_ssha

        vr_list = _extract_vr_list(bs)
        if vr_list:
            match_idx = None
            if want_psha or want_ssha or want_bbid:
                for idx, vr in enumerate(vr_list):
                    vr_psha = (vr.get("plan_sha256") or "").strip().lower()
                    vr_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
                    vr_bbid = (vr.get("burn_boot_id") or "").strip()
                    vr_card = (vr.get("card") or "").strip()
                    if want_psha and vr_psha != want_psha:
                        continue
                    if want_ssha and vr_ssha != want_ssha:
                        continue
                    if want_bbid and vr_bbid != want_bbid:
                        continue
                    if want_card and vr_card and vr_card != want_card:
                        continue
                    match_idx = idx
                    break
            elif want_card:
                for idx, vr in enumerate(vr_list):
                    if (vr.get("card") or "").strip() == want_card:
                        match_idx = idx
                        break
                if match_idx is None:
                    for idx, vr in enumerate(vr_list):
                        if not (vr.get("card") or "").strip():
                            match_idx = idx
                            break
            else:
                if len(vr_list) == 1 and not (vr_list[0].get("card") or "").strip():
                    match_idx = 0

            if match_idx is not None:
                upd = dict(vr_list[match_idx])
                upd["last_verify_rc"] = int(verify_rc)
                upd["last_verify_boot_id"] = after_bid
                upd["last_verify_dsov"] = int(dsov)
                upd["last_verify_ts"] = stamp
                upd["last_verify_detail"] = str(detail or "").strip()
                vr_list[match_idx] = upd
                _set_vr_list(data, vr_list)

        if (
            not (data.get("armed_boot_id") or "").strip()
            and not (data.get("cycled_boot_id") or "").strip()
            and not _extract_vr_list(data)
            and not _extract_susp_list(data)
            and not _extract_replan_list(data)
            and not _extract_media_owed_list(data)
            and after_bid
        ):
            data["cycled_boot_id"] = after_bid
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return data


def get_verify_required(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                        live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict | None:
    """Return persisted verify_required dict (preferring matching card_label), sentinel error dict, or None."""
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return {"corrupt": True, "paths": list(bs.get("_corrupt_paths") or [])}
    if armed == "__unsupported_format__":
        return {
            "corrupt": True,
            "unsupported_format": bs.get("unsupported_format") or "unsupported burnstate_format",
            "paths": list(bs.get("_unsupported_paths") or []),
        }
    if armed == "__conflict__":
        return {"conflict": bs.get("conflict") or "bench identity conflict"}
    vr_list = _extract_vr_list(bs)
    if not vr_list:
        return None
    want_card = (card_label or "").strip()
    if want_card:
        for vr in vr_list:
            if (vr.get("card") or "").strip() == want_card:
                return dict(vr)
    return dict(vr_list[0])


def clear_verify_required(cimp_mod, profile: str, card_label: str, verify_rc: int,
                          plan_sha256: str = "", snapshot_sha256: str = "",
                          after_boot_id: str = "", cfg: dict | None = None, *,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None,
                          die_id_sha256: str = "",
                          snapshot_path: str = "",
                          after_snapshot_path: str = "") -> bool:
    """Clear ONLY the exact matching verify_required entry after cold verify (rc 0, 6, 7, or 8) with new boot_id and matching SHAs.

    Preserves any other distinct owed verify_required entries. If the matched burn rc was not a clean
    completion/abort/partial (0, 2, 6), records a persisted suspect entry requiring explicit SUSPECT acknowledgment.
    If verify_rc is 7 or 8 (media engines unverified) on a cold capture, persists a die_id_sha256-keyed
    media_functional_owed entry (and dedicated media-owed sidecar) even if no verify_required was owed.
    """
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return False
        rc_i = int(verify_rc)
        after_bid = (after_boot_id or "").strip()
        got_psha = (plan_sha256 or "").strip().lower()
        got_ssha = (snapshot_sha256 or "").strip().lower()
        want_card = (card_label or "").strip()
        stamp = _utc_now_iso()

        def _resolve_mf_die(vr_obj: dict | None) -> tuple[str, str, str]:
            sp_best = (
                _norm_abs_path(after_snapshot_path)
                or _norm_abs_path(snapshot_path)
                or str((vr_obj or {}).get("snapshot_path") or bs.get("snapshot_path") or "").strip()
            )
            ss_best = got_ssha or str((vr_obj or {}).get("snapshot_sha256") or bs.get("snapshot_sha256") or "").strip().lower()
            d_best = (
                (die_id_sha256 or "").strip().lower()
                or (snapshot_die_id_sha256(after_snapshot_path) if after_snapshot_path else "")
                or (snapshot_die_id_sha256(snapshot_path) if snapshot_path else "")
                or str((vr_obj or {}).get("die_id_sha256") or bs.get("die_id_sha256") or "").strip().lower()
                or (snapshot_die_id_sha256(sp_best) if sp_best else "")
            )
            if not d_best and ss_best:
                bf_tmp = backfill_legacy_retirement_shas(
                    cimp_mod, profile,
                    {"media_functional_owed": [{"card": want_card, "snapshot_sha256": ss_best, "snapshot_path": sp_best}]},
                    eff=cfg,
                )
                bf_mfs = _extract_media_owed_list(bf_tmp)
                if bf_mfs:
                    d_best = str(bf_mfs[0].get("die_id_sha256") or "").strip().lower()
            return d_best, ss_best, sp_best

        def _build_mf_entry(vr_obj: dict | None) -> dict:
            d_best, ss_best, sp_best = _resolve_mf_die(vr_obj)
            rec = {
                "card": str((vr_obj or {}).get("card") or want_card or "").strip(),
                "plan_sha256": got_psha or str((vr_obj or {}).get("plan_sha256") or "").strip().lower(),
                "verify_rc": rc_i,
                "after_boot_id": after_bid,
                "ts": stamp,
            }
            if d_best:
                rec["die_id_sha256"] = d_best
            if ss_best:
                rec["snapshot_sha256"] = ss_best
            if sp_best:
                rec["snapshot_path"] = sp_best
            return rec

        vr_list = _extract_vr_list(bs)
        if not vr_list:
            if rc_i in (0, 6, 7, 8) and after_bid:
                need_write_nv = (rc_i in (7, 8))
                _bs_nv = _strip_runtime_keys(bs) if bs else {"armed_boot_id": "", "cycled_boot_id": after_bid}
                _merge_card_binding_maps(_bs_nv, bs or {})
                _lv_nv = dict(_bs_nv.get("last_verified_by_card") or {})
                _lb_nv = dict(_bs_nv.get("last_burn_by_card") or {})
                _prev_lv_c0 = _lv_nv.get(want_card) if (want_card and isinstance(_lv_nv.get(want_card), dict)) else {}
                _prev_lb_c0 = _lb_nv.get(want_card) if (want_card and isinstance(_lb_nv.get(want_card), dict)) else {}
                _prev_lb_bid0 = str(_prev_lb_c0.get("boot_id") or "").strip()
                _prev_lv_bid0 = str(_prev_lv_c0.get("burn_boot_id") or "").strip()
                _own_abandoned_burn = bool(
                    _prev_lb_bid0
                    and any(
                        str(re_e.get("burn_boot_id") or re_e.get("abandoned_burn_boot_id") or "").strip() == _prev_lb_bid0
                        for re_e in _extract_retired_entries(bs or {})
                    )
                )
                _own_unverified_burn = _own_abandoned_burn or bool(
                    _prev_lb_bid0 and _prev_lv_bid0 and _prev_lb_bid0 != _prev_lv_bid0
                )
                _prev_lv_at0 = str(_prev_lv_c0.get("at") or "").strip()
                _uvat_nv = str(_bs_nv.get("legacy_unscoped_verified_at") or "").strip()
                if (
                    want_card
                    and rc_i in (0, 6)
                    and not _own_unverified_burn
                    and (
                        want_card not in _lv_nv
                        or (_prev_lb_bid0 and not _prev_lv_bid0)
                        or not str(_prev_lv_c0.get("after_boot_id") or "").strip()
                        or (_uvat_nv and (not _prev_lv_at0 or not _ts_after(_prev_lv_at0, _uvat_nv)))
                    )
                ):
                    need_write_nv = True
                if need_write_nv:
                    data_mf = _bs_nv
                    _nv_floor_cands = [_uvat_nv]
                    if want_card:
                        if isinstance(_prev_lv_c0, dict):
                            _nv_floor_cands.append(_prev_lv_c0.get("at"))
                    else:
                        _nv_floor_cands.append(data_mf.get("last_verified_at"))
                        _nv_floor_cands.extend(v.get("at") for v in _lv_nv.values() if isinstance(v, dict))
                    _floor_nv = _max_iso(_nv_floor_cands)
                    stamp_nv = _bump_iso_after(stamp, _floor_nv)
                    if not (data_mf.get("armed_boot_id") or "").strip() and not (data_mf.get("cycled_boot_id") or "").strip():
                        data_mf["cycled_boot_id"] = after_bid
                    if rc_i in (7, 8):
                        mf_next = _union_media_owed_lists(_extract_media_owed_list(bs), [_build_mf_entry(None)])
                        _set_media_owed_list(data_mf, mf_next)
                    data_mf["last_verified_rc"] = rc_i
                    data_mf["last_verified_at"] = stamp_nv
                    data_mf["last_verified_sync_at"] = stamp_nv
                    data_mf["last_verified_after_boot_id"] = after_bid
                    if want_card:
                        _prev_lv_c = _prev_lv_c0
                        _prev_lb_c = _prev_lb_c0
                        _nv_bbid = str(_prev_lv_c.get("burn_boot_id") or _prev_lb_c.get("boot_id") or "").strip()
                        _nv_psha = got_psha or str(_prev_lv_c.get("plan_sha256") or _prev_lb_c.get("plan_sha256") or "").strip().lower()
                        data_mf["last_verified_card"] = want_card
                        if _nv_bbid:
                            data_mf["last_verified_burn_boot_id"] = _nv_bbid
                        else:
                            data_mf.pop("last_verified_burn_boot_id", None)
                        if _nv_psha:
                            data_mf["last_verified_plan_sha256"] = _nv_psha
                        else:
                            data_mf.pop("last_verified_plan_sha256", None)
                        _lv_nv[want_card] = {
                            "at": stamp_nv,
                            "burn_boot_id": _nv_bbid,
                            "plan_sha256": _nv_psha,
                            "after_boot_id": after_bid,
                        }
                        data_mf["last_verified_by_card"] = _lv_nv
                    _write_burnstate_synced(cimp_mod, profile, data_mf, card_label=card_label, cfg=cfg, live_macs=eff_live)
            return True
        if rc_i not in (0, 6, 7, 8):
            return False
        if not after_bid:
            return False

        match_idx = None
        for idx, vr in enumerate(vr_list):
            burn_bid = (vr.get("burn_boot_id") or "").strip()
            if after_bid == burn_bid:
                continue
            want_psha = (vr.get("plan_sha256") or "").strip().lower()
            if want_psha and got_psha != want_psha:
                continue
            want_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
            if want_ssha and got_ssha != want_ssha:
                continue
            vr_card = (vr.get("card") or "").strip()
            if want_card and vr_card and vr_card != want_card and len(vr_list) > 1:
                continue
            match_idx = idx
            break
        if match_idx is None:
            if rc_i in (7, 8) and after_bid:
                data_mf = _strip_runtime_keys(bs)
                mf_next = _union_media_owed_lists(_extract_media_owed_list(bs), [_build_mf_entry(None)])
                _set_media_owed_list(data_mf, mf_next)
                _write_burnstate_synced(cimp_mod, profile, data_mf, card_label=card_label, cfg=cfg, live_macs=eff_live)
            return False

        vr = vr_list[match_idx]
        remaining_vrs = vr_list[:match_idx] + vr_list[match_idx + 1:]
        data = _strip_runtime_keys(bs)
        for stale_k in (
            "last_verify_rc", "last_verify_boot_id", "last_verify_dsov",
            "last_verify_ts", "last_verify_detail", "last_verify_card",
            "last_verify_plan_sha256", "last_verify_snapshot_sha256",
        ):
            data.pop(stale_k, None)
        _set_vr_list(data, remaining_vrs)
        susp_list = _extract_susp_list(bs)
        vr_rc = vr.get("rc")
        clean_burn = isinstance(vr_rc, int) and not isinstance(vr_rc, bool) and vr_rc in (0, 2, 6)
        if not clean_burn:
            susp_list = _union_susp_lists(susp_list, [{
                "burn_rc": vr_rc,
                "burn_boot_id": (vr.get("burn_boot_id") or "").strip(),
                "after_boot_id": after_bid,
                "verify_rc": rc_i,
                "card": str(vr.get("card") or card_label or ""),
                "reason": "post_fault_verify",
                "ts": stamp,
            }])
        _set_susp_list(data, susp_list)
        mf_list = _extract_media_owed_list(bs)
        if rc_i in (7, 8):
            mf_list = _union_media_owed_lists(mf_list, [_build_mf_entry(vr)])
        _set_media_owed_list(data, mf_list)
        cur_replans = _extract_replan_list(bs)
        if cur_replans and (got_psha or got_ssha):
            ver_card = str(vr.get("card") or card_label or "").strip()
            ver_die = str(vr.get("die_id_sha256") or "").strip().lower()
            kept_replans = []
            for rp in cur_replans:
                ab_p = (rp.get("abandoned_plan_sha256") or "").strip().lower()
                ab_s = (rp.get("abandoned_snapshot_sha256") or "").strip().lower()
                same_pair = (got_psha and ab_p and got_psha == ab_p) or (got_ssha and ab_s and got_ssha == ab_s)
                rp_die = _replan_entry_die(rp)
                rp_card = str(rp.get("card") or "").strip()
                if rp_die:
                    same_target = (ver_die == rp_die) if ver_die else False
                else:
                    same_target = bool(ver_card and rp_card and ver_card == rp_card)
                if same_pair or not same_target:
                    kept_replans.append(rp)
            _set_replan_list(data, kept_replans)
        if not (data.get("armed_boot_id") or "").strip() and not (data.get("cycled_boot_id") or "").strip():
            data["cycled_boot_id"] = after_bid
        _merge_card_binding_maps(data, bs)
        _ver_bbid = str(vr.get("burn_boot_id") or "").strip()
        _ver_card = str(vr.get("card") or want_card or "").strip()
        _lv_cur_m = data.get("last_verified_by_card") or {}
        _ver_floor_cands = [data.get("legacy_unscoped_verified_at")]
        if _ver_card:
            if isinstance(_lv_cur_m, dict) and isinstance(_lv_cur_m.get(_ver_card), dict):
                _ver_floor_cands.append(_lv_cur_m[_ver_card].get("at"))
        else:
            _ver_floor_cands.append(data.get("last_verified_at"))
            if isinstance(_lv_cur_m, dict):
                _ver_floor_cands.extend(v.get("at") for v in _lv_cur_m.values() if isinstance(v, dict))
        _floor_ver = _max_iso(_ver_floor_cands)
        stamp = _bump_iso_after(stamp, _floor_ver)
        _ver_psha = (got_psha or str(vr.get("plan_sha256") or "")).strip().lower()
        data["last_verified_rc"] = rc_i
        data["last_verified_at"] = stamp
        data["last_verified_sync_at"] = stamp
        data["last_verified_burn_boot_id"] = _ver_bbid
        data["last_verified_plan_sha256"] = _ver_psha
        data["last_verified_card"] = _ver_card
        data["last_verified_after_boot_id"] = after_bid
        if _ver_bbid:
            data["last_burn_boot_id"] = _ver_bbid
            if _ver_card:
                data["last_burn_card"] = _ver_card
            data.pop("prev_last_burn_boot_id", None)
            data.pop("prev_last_burn_card", None)
        if _ver_card:
            _lv_m = dict(data.get("last_verified_by_card") or {})
            _lv_m[_ver_card] = {
                "at": stamp,
                "burn_boot_id": _ver_bbid,
                "plan_sha256": _ver_psha,
                "after_boot_id": after_bid,
            }
            data["last_verified_by_card"] = _lv_m
            if _ver_bbid:
                _lb_m = dict(data.get("last_burn_by_card") or {})
                _lb_m[_ver_card] = {"boot_id": _ver_bbid, "plan_sha256": _ver_psha, "ts": stamp}
                data["last_burn_by_card"] = _lb_m
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return True


def check_verify_not_owed(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Return (True, empty str) when clean; else (False, refusal message) if verify_required is set or burnstate is corrupt/conflicting."""
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
    if armed == "__unsupported_format__":
        return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
    if armed == "__conflict__":
        return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
    vr_list = _extract_vr_list(bs)
    if not vr_list:
        return True, ""
    vr = vr_list[0]
    want_card = (card_label or "").strip()
    if want_card:
        for cand in vr_list:
            if (cand.get("card") or "").strip() == want_card:
                vr = cand
                break
    card = (vr.get("card") or card_label or "<card>").strip()
    rc_val = vr.get("rc", "?")
    extra = " (%d owed)" % len(vr_list) if len(vr_list) > 1 else ""
    src_note = _format_source_suffix(bs.get("_matched_sources"))
    if rc_val == "pending" and _pending_burn_pid_alive(vr) and _controller_lock_held_elsewhere(cimp_mod, profile):
        return (
            False,
            "REFUSED: another burn is live in another session (pid %s%s): do not cycle, verify or ABANDON while it "
            "runs; answer GO or STOP in that terminal and let it finish, then follow what it prints%s"
            % (vr.get("wrapper_pid"), (", tty %s" % vr["tty"]) if vr.get("tty") else "", src_note),
        )
    return (
        False,
        "REFUSED: cold verify owed after burn (rc=%s)%s: run Stage 7 [V] or ./cimp burn verify --card %s --capture "
        "(or owner-only: ./cimp burn resolve --card %s / ./cimp burnstate clear-verify --card %s (Stage 7 [A]))%s%s"
        % (rc_val, extra, card, card, card, src_note, half_take_note(rc_val)),
    )


HALF_TAKE_NOTE = (
    "; BUT if the faulting row may have half-taken (a PROGRAM fault or a stop mid-row), do NOT cold-boot and do NOT "
    "cycle or verify yet: a cold boot applies the partial record permanently; stop here, keep the window open, copy "
    "the burn journal from the bench (--outdir, default vfi-burns), and leave the next step to the owner "
    "(--complete-partial cannot run while this verify is owed)"
)


def half_take_note(rc_val) -> str:
    """Partial-row warning appended to verify-owed refusals after a stop (rc 2), a fault (rc 3) or a burn that was cut off."""
    return HALF_TAKE_NOTE if rc_val == 2 or burn_fault_note(rc_val) else ""


def burn_fault_note(rc_val) -> str:
    """What to do first after a burn that may have ended inside a row: a fault, a lost connection, a signal, or no result
    at all ("pending"); else "". The instruction comes first, so a narrow screen keeps it."""
    if rc_val == "pending":
        why = "BURN NOT FINISHED (CiMP was closed during it)"
    elif not isinstance(rc_val, int) or isinstance(rc_val, bool):
        return ""
    elif rc_val == 3:
        why = "BURN FAULT (rc=3)"
    elif rc_val == 255:
        why = "SSH CONNECTION LOST DURING THE BURN (rc=255)"
    elif rc_val < 0 or rc_val >= 128:
        why = "BURN KILLED BY A SIGNAL (rc=%d)" % rc_val
    else:
        return ""
    return "KEEP THE POWER ON: %s, a row may be half written. Copy the journal and read RECOVERY.md before a cold cycle." % why


def burn_fault_uncycled(cimp_mod, profile: str, bs: dict) -> str:
    """burn_fault_note() for the burn that armed this boot, whichever card it was, until a cold cycle is recorded; else ""."""
    armed = str(bs.get("armed_boot_id") or "").strip()
    if not armed or armed in _SENTINEL_ARMED:
        return ""
    for vr in _extract_vr_list(bs):
        if str(vr.get("burn_boot_id") or armed).strip() != armed:
            continue
        rc_val = vr.get("rc")
        if rc_val == "pending" and _pending_burn_pid_alive(vr) and _controller_lock_held_elsewhere(cimp_mod, profile):
            return "KEEP THE POWER ON: a burn is still open in another window (pid %s). Answer GO or STOP there." % vr.get("wrapper_pid")
        if burn_fault_note(rc_val):
            return burn_fault_note(rc_val)
    return ""


def _controller_lock_held_elsewhere(cimp_mod, profile: str) -> bool:
    """True when the controller bench lock is held (a live burn keeps it through its GO prompts); False if unknown."""
    fn = getattr(cimp_mod, "controller_lock_busy", None)
    if not callable(fn):
        return False
    try:
        return bool(fn(profile))
    except Exception:
        return False


def _pending_burn_pid_alive(vr: dict) -> bool:
    """True when a pending verify record names a wrapper PID that is still running on this controller."""
    try:
        pid = int(vr.get("wrapper_pid") or 0)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


LIVE_TEMP_ARMED_NEXT = (
    "NEXT: cold-cycle via Stage 7 [C] or ./cimp cycle; after a burn also run the cold verify, Stage 7 [V] or "
    "./cimp burn verify --card <card> --capture"
)


def live_temp_local_refusal(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> str:
    """Local (no SSH) recheck before every opt-in live Pico temp poll: '' when clear, else a REFUSED message with NEXT.

    Callers run the full enforce_bench_gate (identity, live physical NICs, armed/owed) once before the first poll;
    this repeats the identity and bench-wide armed / partial_pending / verify-owed / media-owed / extended checks before
    each later poll.
    """
    prof = str(profile or "default")
    ok_id, id_msg = require_bench_identity(cimp_mod, prof, cfg=cfg)
    if not ok_id:
        return id_msg
    try:
        ok_unid, unid_msg = check_unidentified_owed_records(cimp_mod, profile=prof)
        if not ok_unid:
            return unid_msg
        bs = load_burnstate(cimp_mod, prof, card_label, cfg=cfg, live_macs=live_macs)
        armed = (bs.get("armed_boot_id") or "").strip()
        if armed == "__corrupt__":
            return _format_corrupt_refusal(bs.get("_corrupt_paths"))
        if armed == "__unsupported_format__":
            return _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
        if armed == "__conflict__":
            return _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", prof)
        if armed:
            return "REFUSED: live temp opens the Pico, and the bench was armed/burned on boot %s (%s). %s" % (
                armed[:12], bs.get("reason") or "session", LIVE_TEMP_ARMED_NEXT,
            )
        ok_ext, ext_msg = check_no_extended_state(cimp_mod, prof, card_label, cfg=cfg, live_macs=live_macs, bs=bs)
        if not ok_ext:
            return ext_msg
        pp_l = _extract_partial_pending_list(bs)
        if pp_l:
            return "REFUSED: live temp opens the Pico: " + format_partial_pending_warning(pp_l[0])
        ok_v, msg_v = check_verify_not_owed(cimp_mod, prof, card_label, cfg=cfg, live_macs=live_macs)
        if not ok_v:
            return msg_v
        ok_mf, msg_mf = check_media_functional_not_owed(cimp_mod, prof, card_label, cfg=cfg, live_macs=live_macs)
        if not ok_mf:
            return msg_mf
    except BenchIdentityConflictError as e:
        return _format_conflict_refusal(str(e), prof)
    except (OSError, ValueError) as e:
        return "REFUSED: live temp: bench state unreadable (%s); inspect with ./cimp burnstate show" % (
            str(e).splitlines()[0][:120] if str(e) else type(e).__name__)
    return ""


def get_suspect(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict | None:
    """Return persisted suspect dict (preferring matching card_label), sentinel error dict, or None."""
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return {"corrupt": True, "paths": list(bs.get("_corrupt_paths") or [])}
    if armed == "__unsupported_format__":
        return {
            "corrupt": True,
            "unsupported_format": bs.get("unsupported_format") or "unsupported burnstate_format",
            "paths": list(bs.get("_unsupported_paths") or []),
        }
    if armed == "__conflict__":
        return {"conflict": bs.get("conflict") or "bench identity conflict"}
    susp_list = _extract_susp_list(bs)
    if not susp_list:
        return None
    want_card = (card_label or "").strip()
    if want_card:
        for sp in susp_list:
            if (sp.get("card") or "").strip() == want_card:
                return dict(sp)
    return dict(susp_list[0])


def check_not_suspect(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                      live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Return (True, empty str) when clean; else (False, refusal message) if suspect is set or burnstate is corrupt/conflicting."""
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
    if armed == "__unsupported_format__":
        return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
    if armed == "__conflict__":
        return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
    susp_list = _extract_susp_list(bs)
    if not susp_list:
        return True, ""
    susp = susp_list[0]
    want_card = (card_label or "").strip()
    if want_card:
        for cand in susp_list:
            if (cand.get("card") or "").strip() == want_card:
                susp = cand
                break
    card = (susp.get("card") or card_label or "<card>").strip()
    burn_rc = susp.get("burn_rc", "?")
    src_note = _format_source_suffix(bs.get("_matched_sources"))
    return (
        False,
        "REFUSED: bench/card marked SUSPECT after prior burn fault (burn_rc=%s); "
        "review cold verify and acknowledge with exact SUSPECT via Stage 7 [U]/[S] "
        "or ./cimp burnstate ack-suspect --card %s%s" % (burn_rc, card, src_note),
    )


def get_replan_required(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None,
                        die_id_sha256: str = "", *,
                        live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[dict]:
    """Return active replan_required entries matching card/die_id (raises BenchIdentityConflictError on conflict)."""
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__conflict__":
        raise BenchIdentityConflictError(
            bs.get("conflict") or "conflicting bench profiles",
            profiles=bs.get("_conflict_profiles"),
            files=bs.get("_conflict_files"),
            profile=profile,
        )
    if armed in ("__corrupt__", "__unsupported_format__"):
        return []
    replans = _extract_replan_list(bs)
    if not replans:
        return []
    want_card = (card_label or "").strip()
    want_die = (die_id_sha256 or "").strip().lower()
    if not (want_card or want_die):
        return [dict(rp) for rp in replans]
    return [
        dict(rp) for rp in replans
        if _replan_matches_target(rp, card_label=want_card, die_id_sha256=want_die)
    ]


def _replan_matches_target(rp: dict, *, card_label: str = "", die_id_sha256: str = "") -> bool:
    """Match replan_required / retired entry strictly by die_id_sha256; legacy entries without die_id fail closed bench-wide."""
    rp_die = _replan_entry_die(rp)
    want_die = str(die_id_sha256 or "").strip().lower()
    if not rp_die:
        return True
    if want_die:
        return rp_die == want_die
    return True


def _barriers_for_candidate(bs: dict, *, plan_sha256: str = "", snapshot_sha256: str = "",
                            snapshot_canonical_sha256: str = "", die_id_sha256: str = "",
                            card_label: str = "", explicit_entries: list[dict] | None = None) -> list[dict]:
    """Return all replan_required + retired_entries relevant to this candidate plan/snapshot/card."""
    if explicit_entries is not None:
        return [e for e in explicit_entries if isinstance(e, dict) and e]
    psha = str(plan_sha256 or "").strip().lower()
    ssha = str(snapshot_sha256 or "").strip().lower()
    csha = str(snapshot_canonical_sha256 or "").strip().lower()
    all_entries = _union_replan_lists(_extract_replan_list(bs), _extract_retired_entries(bs))
    out: list[dict] = []
    for e in all_entries:
        ab_p = str(e.get("abandoned_plan_sha256") or "").strip().lower()
        ab_s = str(e.get("abandoned_snapshot_sha256") or "").strip().lower()
        ab_c = str(e.get("abandoned_snapshot_canonical_sha256") or "").strip().lower()
        sha_hit = bool(
            (psha and ab_p and psha == ab_p)
            or (ssha and ab_s and ssha == ab_s)
            or (csha and ab_c and csha == ab_c)
        )
        if sha_hit or _replan_matches_target(e, card_label=card_label, die_id_sha256=die_id_sha256):
            out.append(e)
    return out


def _proven_post_abandon_fresh_capture(bs: dict, *, snapshot_sha256: str = "",
                                       snapshot_canonical_sha256: str = "",
                                       die_id_sha256: str = "", card_label: str = "",
                                       plan_sha256: str = "",
                                       fresh_capture: bool = False, captured_boot_id: str = "",
                                       captured_ts: str = "",
                                       explicit_entries: list[dict] | None = None) -> dict | None:
    """Return matching proven post-abandon cold DSOV=1 capture dict on a brand-new boot, or None.

    Never accepts a raw snapshot SHA that is already in retired_snapshot_raw_shas (blocks old file reuse).
    Requires exact raw snapshot_sha256 match against fresh_cold_captures so reformatted copies cannot pass.
    """
    ssha = str(snapshot_sha256 or "").strip().lower()
    csha = str(snapshot_canonical_sha256 or "").strip().lower()
    ret_raws = set(_extract_retired_snap_raw_shas(bs))
    for e in _union_replan_lists(_extract_replan_list(bs), _extract_retired_entries(bs)):
        ab_s = str(e.get("abandoned_snapshot_sha256") or "").strip().lower()
        if ab_s:
            ret_raws.add(ab_s)
    if ssha and ssha in ret_raws:
        return None

    barriers = _barriers_for_candidate(
        bs, plan_sha256=plan_sha256, snapshot_sha256=ssha,
        snapshot_canonical_sha256=csha, die_id_sha256=die_id_sha256,
        card_label=card_label, explicit_entries=explicit_entries,
    )
    blocked_bids: set[str] = set()
    latest_abandon_ts = ""
    for e in barriers:
        for b in ([e.get("burn_boot_id"), e.get("abandon_boot_id")] + list(e.get("seen_boot_ids") or [])):
            if isinstance(b, str) and b.strip():
                blocked_bids.add(b.strip())
        ats = str(e.get("abandon_ts") or e.get("ts") or "").strip()
        if ats and (not latest_abandon_ts or _ts_after(ats, latest_abandon_ts)):
            latest_abandon_ts = ats

    if fresh_capture:
        cbid = str(captured_boot_id or "").strip()
        cts = str(captured_ts or "").strip()
        if cbid and cbid not in blocked_bids and (not latest_abandon_ts or _ts_after(cts, latest_abandon_ts)):
            if ssha or csha:
                return {
                    "snapshot_sha256": ssha,
                    "canonical_sha256": csha,
                    "die_id_sha256": str(die_id_sha256 or "").strip().lower(),
                    "boot_id": cbid,
                    "dsov": 1,
                    "card": str(card_label or "").strip(),
                    "ts": cts or _utc_now_iso(),
                }

    if not ssha:
        return None
    for cap in _extract_fresh_captures(bs):
        if int(cap.get("dsov", 0)) != 1:
            continue
        cap_s = str(cap.get("snapshot_sha256") or "").strip().lower()
        cap_c = str(cap.get("canonical_sha256") or "").strip().lower()
        if not cap_s or cap_s != ssha:
            continue
        if csha and cap_c and cap_c != csha:
            continue
        cap_bid = str(cap.get("boot_id") or "").strip()
        cap_ts = str(cap.get("ts") or "").strip()
        if cap_bid and cap_bid not in blocked_bids and (not latest_abandon_ts or _ts_after(cap_ts, latest_abandon_ts)):
            return dict(cap)
    return None


def _snapshot_proven_fresh_for_replan(bs: dict, rp: dict, *, snapshot_sha256: str = "",
                                      snapshot_canonical_sha256: str = "",
                                      die_id_sha256: str = "", card_label: str = "",
                                      fresh_capture: bool = False, captured_boot_id: str = "",
                                      captured_ts: str = "") -> bool:
    """Return True ONLY when snapshot has proven post-abandon cold DSOV=1 capture provenance on a brand-new boot."""
    return _proven_post_abandon_fresh_capture(
        bs, snapshot_sha256=snapshot_sha256, snapshot_canonical_sha256=snapshot_canonical_sha256,
        die_id_sha256=die_id_sha256, card_label=card_label,
        fresh_capture=fresh_capture, captured_boot_id=captured_boot_id, captured_ts=captured_ts,
        explicit_entries=[rp],
    ) is not None


def _format_legacy_replan_refusal(card: str) -> str:
    c = (card or "").strip()
    if not c:
        return (
            "REFUSED: legacy replan_required with no recorded card label and no die_id (abandoned without a verified "
            "cold match; blocks bench-wide until resolved): seat the card whose burn was abandoned, capture a fresh "
            "cold snapshot of it on a new boot via Stage 1 [R] or ./cimp plan --card <label> --snap, then bind that "
            "capture with ./cimp burnstate bind-replan --card <label> (type exact REPLAN <label>; allowed once no labeled "
            "die-less entry is active; several unlabeled entries bind one at a time, oldest abandon first), then "
            "generate a new plan"
        )
    return (
        "REFUSED: legacy replan_required for card %r (no recorded die_id; abandoned without a verified cold match; "
        "blocks bench-wide until resolved): seat card %s, capture a fresh cold snapshot of it on a new boot via "
        "Stage 1 [R] or ./cimp plan --card %s --snap, then bind that capture to the abandoned card with "
        "./cimp burnstate bind-replan --card %s (type exact REPLAN %s), then generate a new plan" % (c, c, c, c, c)
    )


def _format_unacked_suspect_replan_refusal(card: str) -> str:
    c = (card or "").strip() or "<card>"
    return (
        "REFUSED: card %r still has an unacknowledged abandoned-burn SUSPECT record, so its replan_required cannot "
        "be cleared yet: type SUSPECT first (Stage 7 [S] or ./cimp burnstate ack-suspect --card %s), then lock the "
        "plan from the fresh Stage 1 [R] / ./cimp plan --card %s --snap capture again" % (c, c, c)
    )


def _replan_clear_blocker(bs: dict, rp: dict) -> str:
    """Refusal text when a fresh capture alone must NOT clear this replan entry (die-less legacy, or SUSPECT unacked)."""
    rp_card = _replan_entry_card(rp)
    if not _replan_entry_die(rp):
        return _format_legacy_replan_refusal(rp_card)
    if any(_suspect_matches_replan(sp, rp) for sp in _extract_susp_list(bs)):
        return _format_unacked_suspect_replan_refusal(rp_card)
    return ""


def _retired_die_stale_refusal(bs: dict, *, die_id_sha256: str, snapshot_sha256: str, card_label: str = "",
                               fresh_capture: bool = False, captured_boot_id: str = "",
                               captured_ts: str = "") -> str:
    """Refuse any snapshot of a die with an abandoned burn unless it is a proven cold capture taken after the abandon.

    Applies to active and retired (cleared) entries alike, so a pre-burn or otherwise older snapshot of an abandoned
    die can never drive a new plan, whatever its label, file name or formatting.
    """
    die = str(die_id_sha256 or "").strip().lower()
    if not die:
        return ""
    entries = [
        e for e in _union_replan_lists(_extract_replan_list(bs), _extract_retired_entries(bs))
        if _replan_entry_die(e) == die
    ]
    if not entries:
        return ""
    blocked: set[str] = set()
    latest = ""
    card = ""
    for e in entries:
        for b in [e.get("burn_boot_id"), e.get("abandon_boot_id")] + list(e.get("seen_boot_ids") or []):
            if isinstance(b, str) and b.strip():
                blocked.add(b.strip())
        ats = str(e.get("abandon_ts") or e.get("ts") or "").strip()
        if ats and (not latest or _ts_after(ats, latest)):
            latest = ats
        card = card or str(e.get("card") or "").strip()

    def _fresh(bid: str, ts: str) -> bool:
        return bool(bid) and bid not in blocked and (not latest or _ts_after(ts, latest))

    if fresh_capture and _fresh(str(captured_boot_id or "").strip(), str(captured_ts or "").strip()):
        return ""
    ssha = str(snapshot_sha256 or "").strip().lower()
    if ssha:
        for cap in _extract_fresh_captures(bs):
            if int(cap.get("dsov", 0)) != 1:
                continue
            if str(cap.get("snapshot_sha256") or "").strip().lower() != ssha:
                continue
            if _fresh(str(cap.get("boot_id") or "").strip(), str(cap.get("ts") or "").strip()):
                return ""
    lbl = (card_label or "").strip() or card or "<card>"
    return (
        "REFUSED: this snapshot is of a die whose burn was abandoned (card %r) and it is not a proven cold capture "
        "taken after that abandon (older snapshots of the die are retired): capture a fresh cold snapshot on a new "
        "boot via Stage 1 [R] or ./cimp plan --card %s --snap, then generate a new plan (a read on the same boot "
        "as the abandon does not count: cold cycle first with Stage 7 [C] or ./cimp cycle, then Stage 1 [R])"
        % (card or lbl, lbl)
    )


def _format_replan_refusal(card_label: str = "", *, blocking_rp: dict | None = None,
                           want_die: str = "") -> str:
    label = (card_label or "").strip() or "<card>"
    if isinstance(blocking_rp, dict):
        rp_card = _replan_entry_card(blocking_rp)
        rp_die = _replan_entry_die(blocking_rp)
        if not rp_die:
            return _format_legacy_replan_refusal(rp_card)
        if rp_card and card_label and rp_card != card_label and not (want_die or "").strip():
            return (
                "REFUSED: card %r was abandoned without a verified cold match (active replan_required on this bench; "
                "active snapshot die_id unknown): capture a fresh cold snapshot for %s via Stage 1 [R] "
                "or ./cimp plan --card %s --snap, or load a snapshot for %s to distinguish dies"
                % (rp_card, rp_card, rp_card, label)
            )
        wd = (want_die or "").strip().lower()
        if rp_card and card_label and rp_card != card_label and wd and rp_die == wd:
            label = "%s (abandoned as %s)" % (card_label, rp_card)
            return (
                "REFUSED: this plan/snapshot was abandoned without a verified cold match; "
                "capture a fresh cold snapshot on a new boot via Stage 1 [R] or ./cimp plan --card %s --snap "
                "(card %s), then generate a new plan" % (card_label, label)
            )
        if rp_card:
            label = rp_card
    return (
        "REFUSED: this plan/snapshot was abandoned without a verified cold match; "
        "capture a fresh cold snapshot on a new boot via Stage 1 [R] or ./cimp plan --card %s --snap, "
        "then generate a new plan" % label
    )


def check_plan_not_abandoned(cimp_mod, profile: str, plan_sha256: str = "", snapshot_sha256: str = "",
                             cfg: dict | None = None, *, snapshot_canonical_sha256: str = "",
                             snapshot_path: str = "", card_label: str = "",
                             die_id_sha256: str = "",
                             allow_fresh_replan: bool = False,
                             fresh_capture: bool = False, captured_boot_id: str = "",
                             captured_ts: str = "",
                             live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Refuse reusing abandoned/retired plans/snapshots or executing while replan_required is unresolved.

    Allows unchanged-card recovery ONLY when backed by a proven post-abandon fresh cold DSOV=1 capture
    on a brand-new boot (whose raw snapshot SHA is NOT in retired_snapshot_raw_shas).
    """
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
    if armed == "__unsupported_format__":
        return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
    if armed == "__conflict__":
        return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)

    psha = str(plan_sha256 or "").strip().lower()
    ssha = str(snapshot_sha256 or "").strip().lower()
    csha = str(snapshot_canonical_sha256 or "").strip().lower()
    die_sha = str(die_id_sha256 or "").strip().lower()
    if snapshot_path and os.path.isfile(snapshot_path):
        if not ssha:
            try:
                ssha = fc.sha256_file(snapshot_path).strip().lower()
            except OSError:
                pass
        if not csha:
            csha = canonical_snapshot_sha256(snapshot_path)
        if not die_sha:
            die_sha = snapshot_die_id_sha256(snapshot_path)

    refusal = _format_replan_refusal(card_label)

    # 1. Exact raw bytes of an abandoned snapshot are ALWAYS permanently refused.
    ret_raws = set(_extract_retired_snap_raw_shas(bs))
    replans = _extract_replan_list(bs)
    for rp in replans:
        ab_s = (rp.get("abandoned_snapshot_sha256") or "").strip().lower()
        if ab_s:
            ret_raws.add(ab_s)
    if ssha and ssha in ret_raws:
        return False, refusal

    proven_cap = _proven_post_abandon_fresh_capture(
        bs, plan_sha256=psha, snapshot_sha256=ssha, snapshot_canonical_sha256=csha,
        die_id_sha256=die_sha, card_label=card_label,
        fresh_capture=fresh_capture, captured_boot_id=captured_boot_id, captured_ts=captured_ts,
    )

    # 2. Permanent retired plan / canonical snapshot checks:
    #    Refuse unless backed by a proven post-abandon fresh capture (for unchanged-card recovery).
    if psha and psha in _extract_retired_plan_shas(bs):
        if proven_cap is None:
            return False, refusal
    if csha and csha in _extract_retired_snap_canon_shas(bs):
        if proven_cap is None:
            return False, refusal

    # 2b. A die with an abandoned burn (active or already cleared) only plans from a proven post-abandon capture.
    stale_msg = _retired_die_stale_refusal(
        bs, die_id_sha256=die_sha, snapshot_sha256=ssha, card_label=card_label,
        fresh_capture=fresh_capture, captured_boot_id=captured_boot_id, captured_ts=captured_ts,
    )
    if stale_msg:
        return False, stale_msg

    # 3. Active replan_required checks (keyed by die_id_sha256; legacy entries without die_id fail closed bench-wide).
    if not replans:
        return True, ""
    for rp in replans:
        ab_p = (rp.get("abandoned_plan_sha256") or "").strip().lower()
        ab_s = (rp.get("abandoned_snapshot_sha256") or "").strip().lower()
        ab_c = (rp.get("abandoned_snapshot_canonical_sha256") or "").strip().lower()
        if ssha and ab_s and ssha == ab_s:
            return False, _format_replan_refusal(card_label, blocking_rp=rp, want_die=die_sha)
        sha_hit = bool((psha and ab_p and psha == ab_p) or (csha and ab_c and csha == ab_c))
        target_hit = _replan_matches_target(rp, card_label=card_label, die_id_sha256=die_sha)
        if sha_hit or target_hit:
            if allow_fresh_replan:
                blocker = _replan_clear_blocker(bs, rp)
                if blocker:
                    return False, blocker
            if allow_fresh_replan and _snapshot_proven_fresh_for_replan(
                bs, rp, snapshot_sha256=ssha, snapshot_canonical_sha256=csha,
                die_id_sha256=die_sha, card_label=card_label,
                fresh_capture=fresh_capture, captured_boot_id=captured_boot_id, captured_ts=captured_ts,
            ):
                continue
            return False, _format_replan_refusal(card_label, blocking_rp=rp, want_die=die_sha)
    return True, ""


def clear_replan_required_for_new_plan(cimp_mod, profile: str, new_plan_sha256: str = "",
                                       new_snapshot_sha256: str = "", card_label: str = "",
                                       cfg: dict | None = None, *,
                                       new_snapshot_canonical_sha256: str = "",
                                       new_snapshot_path: str = "",
                                       die_id_sha256: str = "",
                                       fresh_capture: bool = False,
                                       captured_boot_id: str = "",
                                       captured_ts: str = "",
                                       live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> bool:
    """Clear active replan_required ONLY when backed by a proven post-abandon fresh cold capture on a new boot.

    Folds every replan_required entry into the permanent retired sidecar before clearing, and journals replan_cleared.
    """
    npsha = str(new_plan_sha256 or "").strip().lower()
    nssha = str(new_snapshot_sha256 or "").strip().lower()
    ncsha = str(new_snapshot_canonical_sha256 or "").strip().lower()
    ndie = str(die_id_sha256 or "").strip().lower()
    if new_snapshot_path and os.path.isfile(new_snapshot_path):
        if not nssha:
            try:
                nssha = fc.sha256_file(new_snapshot_path).strip().lower()
            except OSError:
                pass
        if not ncsha:
            ncsha = canonical_snapshot_sha256(new_snapshot_path)
        if not ndie:
            ndie = snapshot_die_id_sha256(new_snapshot_path)
    if not (npsha or nssha or ncsha):
        return False
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return False
        replans = _extract_replan_list(bs)
        if not replans:
            return False

        # Fold EVERY active replan entry into permanent retired lists/sidecar before clearing anything.
        ret_plans, ret_raws, ret_canons, ret_entries = _fold_replans_to_retired(
            replans,
            _extract_retired_plan_shas(bs),
            _extract_retired_snap_raw_shas(bs),
            _extract_retired_snap_canon_shas(bs),
            _extract_retired_entries(bs),
        )
        if nssha and nssha in set(ret_raws):
            return False

        kept: list[dict] = []
        cleared: list[dict] = []
        for rp in replans:
            ab_s = (rp.get("abandoned_snapshot_sha256") or "").strip().lower()
            if _replan_clear_blocker(bs, rp):
                # Die-less legacy entry (needs owner-typed REPLAN <card> bind) or SUSPECT not yet acked:
                # a fresh capture alone never clears it (else the unacked suspect re-synthesizes it on the next load).
                kept.append(rp)
                continue
            same_target = _replan_matches_target(rp, card_label=card_label, die_id_sha256=ndie)
            proven_fresh = _snapshot_proven_fresh_for_replan(
                bs, rp, snapshot_sha256=nssha, snapshot_canonical_sha256=ncsha,
                die_id_sha256=ndie, card_label=card_label,
                fresh_capture=fresh_capture, captured_boot_id=captured_boot_id, captured_ts=captured_ts,
            )
            if same_target and proven_fresh and not (nssha and ab_s and nssha == ab_s):
                cleared.append(dict(rp))
                continue
            kept.append(rp)
        if not cleared:
            return False

        stamp = _utc_now_iso()
        caps = _extract_fresh_captures(bs)
        if fresh_capture and captured_boot_id and (nssha or ncsha):
            caps = _union_fresh_captures(caps, [{
                "snapshot_sha256": nssha,
                "canonical_sha256": ncsha,
                "die_id_sha256": ndie,
                "boot_id": str(captured_boot_id).strip(),
                "dsov": 1,
                "card": str(card_label or "").strip(),
                "ts": str(captured_ts or "").strip() or stamp,
            }])

        data = _strip_runtime_keys(bs)
        _set_replan_list(data, kept)
        _set_retired_plan_shas(data, ret_plans)
        _set_retired_snap_raw_shas(data, ret_raws)
        _set_retired_snap_canon_shas(data, ret_canons)
        _set_retired_entries(data, ret_entries)
        _set_fresh_captures(data, caps)

        append_burnstate_journal(cimp_mod, profile, {
            "event": "replan_cleared",
            "profile": str(profile or "default"),
            "card": str(card_label or ""),
            "die_id_sha256": ndie,
            "new_plan_sha256": npsha,
            "new_snapshot_sha256": nssha,
            "new_snapshot_canonical_sha256": ncsha,
            "cleared_count": len(cleared),
            "cleared_replan": cleared,
            "ts": stamp,
        })
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return True


def is_burn_suspect_acked(cimp_mod, profile: str, burn_boot_id: str, cfg: dict | None = None, *,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> bool:
    """Return True if burn_boot_id was already acknowledged via ack_suspect."""
    bid = (burn_boot_id or "").strip()
    if not bid:
        return False
    bs = load_burnstate(cimp_mod, profile, cfg=cfg, live_macs=live_macs)
    if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
        return False
    return bid in _extract_acked_ids(bs)


def _resolve_vr_verify_meta(bs: dict, vr: dict, last_verify_rc=None,
                            last_verify_boot_id: str | None = None,
                            last_verify_dsov: int | None = None) -> tuple[object, str, object]:
    """Resolve effective (last_verify_rc, last_verify_boot_id, last_verify_dsov) strictly per verify_required entry."""
    if last_verify_rc is not None or last_verify_boot_id is not None or last_verify_dsov is not None:
        vrc = last_verify_rc if last_verify_rc is not None else vr.get("last_verify_rc")
        vbid = (last_verify_boot_id if last_verify_boot_id is not None else (vr.get("last_verify_boot_id") or "")).strip()
        vdsov = last_verify_dsov if last_verify_dsov is not None else vr.get("last_verify_dsov")
        return vrc, vbid, vdsov

    if "last_verify_rc" in vr or "last_verify_boot_id" in vr or "last_verify_dsov" in vr:
        return vr.get("last_verify_rc"), str(vr.get("last_verify_boot_id") or "").strip(), vr.get("last_verify_dsov")

    vr_list = _extract_vr_list(bs)
    if len(vr_list) != 1:
        return None, "", None
    vr_card = (vr.get("card") or "").strip()
    top_card = (bs.get("last_verify_card") or "").strip()
    if top_card and vr_card != top_card:
        return None, "", None
    top_psha = (bs.get("last_verify_plan_sha256") or "").strip().lower()
    vr_psha = (vr.get("plan_sha256") or "").strip().lower()
    if top_psha and vr_psha and top_psha != vr_psha:
        return None, "", None
    top_ssha = (bs.get("last_verify_snapshot_sha256") or "").strip().lower()
    vr_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
    if top_ssha and vr_ssha and top_ssha != vr_ssha:
        return None, "", None
    return bs.get("last_verify_rc"), str(bs.get("last_verify_boot_id") or "").strip(), bs.get("last_verify_dsov")


def can_abandon_verify_entry(bs: dict, vr: dict, card_label: str = "",
                             last_verify_rc=None, last_verify_boot_id: str | None = None,
                             last_verify_dsov: int | None = None) -> tuple[bool, str]:
    """Check whether owner-only ABANDON is permitted for a specific verify_required entry."""
    label = (card_label or (vr.get("card") or "").strip() or "<card>").strip()
    burn_bid = (vr.get("burn_boot_id") or "").strip()
    cycled_bid = (bs.get("cycled_boot_id") or "").strip()
    if not cycled_bid or (burn_bid and cycled_bid == burn_bid):
        return False, "REFUSED: no verified cold cycle recorded since the burn; run ./cimp cycle or Stage 7 [C] first"

    vr_rc = vr.get("rc")
    vr_psha = (vr.get("plan_sha256") or "").strip().lower()
    vr_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
    has_burned_pair = bool(vr_psha or vr_ssha)
    is_corrupt_unpaired = bool(vr.get("corrupt")) and not has_burned_pair

    eff_vrc, eff_vbid, eff_vdsov = _resolve_vr_verify_meta(
        bs, vr, last_verify_rc=last_verify_rc,
        last_verify_boot_id=last_verify_boot_id, last_verify_dsov=last_verify_dsov,
    )
    has_cold_verify_attempt = (
        eff_vdsov == 1
        and bool(eff_vbid)
        and (not burn_bid or eff_vbid != burn_bid)
        and eff_vrc is not None
        and not isinstance(eff_vrc, bool)
    )
    has_failed_cold_verify = has_cold_verify_attempt and isinstance(eff_vrc, int) and eff_vrc in (1, 3, 5)
    is_pending_or_unknown = (vr_rc in ("pending", "unknown")) or bool(vr.get("corrupt"))

    if is_corrupt_unpaired:
        return True, ""
    if is_pending_or_unknown:
        if has_cold_verify_attempt:
            return True, ""
        return (
            False,
            "REFUSED: run Stage 7 [V] or ./cimp burn verify --card %s --capture on the new boot first; "
            "owner-only abandon requires a recorded cold DSOV=1 verify attempt on the new boot" % label,
        )
    if has_failed_cold_verify:
        return True, ""
    return (
        False,
        "REFUSED: run Stage 7 [V] or ./cimp burn verify --card %s --capture on the new boot first; "
        "owner-only abandon requires a recorded cold DSOV=1 verify with rc 1, 3, or 5" % label,
    )


def abandon_verify_required(cimp_mod, profile: str, card_label: str, typed_token: str,
                            last_verify_rc=None, last_verify_boot_id: str | None = None,
                            last_verify_dsov: int | None = None,
                            source: str = "cli", cfg: dict | None = None, *,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Owner-only exit from a matching verify_required entry after verified cold cycle and per-entry cold verify attempt."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, (card_label or "").strip(), cfg=cfg, live_macs=eff_live)
        armed_bid = (bs.get("armed_boot_id") or "").strip()
        if armed_bid == "__corrupt__":
            return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
        if armed_bid == "__unsupported_format__":
            return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
        if armed_bid == "__conflict__":
            return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
        if armed_bid:
            return False, "REFUSED: bench is still armed; run ./cimp cycle or Stage 7 [C] first"
        vr_list = _extract_vr_list(bs)
        if not vr_list:
            return False, "No verify_required active."

        req_label = (card_label or "").strip()
        match_idx = None
        if req_label:
            for idx, cand in enumerate(vr_list):
                if (cand.get("card") or "").strip() == req_label:
                    match_idx = idx
                    break
            if match_idx is None:
                for idx, cand in enumerate(vr_list):
                    if not (cand.get("card") or "").strip():
                        match_idx = idx
                        break
            if match_idx is None:
                want_cards = sorted({(c.get("card") or "").strip() for c in vr_list if (c.get("card") or "").strip()})
                return (
                    False,
                    "REFUSED: --card %r does not match verify_required card %s; pass --card %s"
                    % (req_label, ", ".join(repr(x) for x in want_cards), want_cards[0]),
                )
        else:
            match_idx = 0

        vr = vr_list[match_idx]
        vr_card = (vr.get("card") or "").strip()
        label = req_label or vr_card
        if not label or not re.fullmatch(r"[A-Za-z0-9_]+", label):
            return False, "REFUSED: invalid card label %r (letters, digits and _ only)" % card_label
        if vr_card and label != vr_card:
            return False, "REFUSED: --card %r does not match verify_required card %r; pass --card %s" % (label, vr_card, vr_card)

        ok_can, why_can = can_abandon_verify_entry(
            bs, vr, card_label=label,
            last_verify_rc=last_verify_rc, last_verify_boot_id=last_verify_boot_id, last_verify_dsov=last_verify_dsov,
        )
        if not ok_can:
            return False, why_can

        burn_bid = (vr.get("burn_boot_id") or "").strip()
        cycled_bid = (bs.get("cycled_boot_id") or "").strip()
        eff_vrc, eff_vbid, eff_vdsov = _resolve_vr_verify_meta(
            bs, vr, last_verify_rc=last_verify_rc,
            last_verify_boot_id=last_verify_boot_id, last_verify_dsov=last_verify_dsov,
        )

        want = "ABANDON " + label
        if typed_token != want:
            return False, "REFUSED: confirmation did not match exact %r; burnstate unchanged" % want
        stamp = _utc_now_iso()
        jpath = append_burnstate_journal(cimp_mod, profile, {
            "event": "abandon_verify",
            "card": label,
            "source": source,
            "verify_required": dict(vr),
            "last_verify_rc": eff_vrc,
            "last_verify_boot_id": eff_vbid,
            "last_verify_dsov": eff_vdsov,
            "typed": typed_token,
            "ts": stamp,
        })
        remaining_vrs = vr_list[:match_idx] + vr_list[match_idx + 1:]
        susp_list = _union_susp_lists(_extract_susp_list(bs), [{
            "burn_rc": vr.get("rc"),
            "burn_boot_id": burn_bid,
            "after_boot_id": cycled_bid,
            "last_verify_rc": eff_vrc,
            "last_verify_boot_id": eff_vbid,
            "last_verify_dsov": eff_vdsov,
            "card": str(vr_card or label),
            "reason": "abandoned_verify",
            "ts": stamp,
        }])
        replan_list = _extract_replan_list(bs)
        ret_plans = _extract_retired_plan_shas(bs)
        ret_raws = _extract_retired_snap_raw_shas(bs)
        ret_snaps = _extract_retired_snap_canon_shas(bs)
        ret_entries = _extract_retired_entries(bs)
        vr_psha = (vr.get("plan_sha256") or "").strip().lower()
        vr_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
        vr_spath = str(vr.get("snapshot_path") or bs.get("snapshot_path") or "").strip()
        vr_scanon = (
            (vr.get("snapshot_canonical_sha256") or "").strip().lower()
            or (canonical_snapshot_sha256(vr_spath) if vr_spath else "")
        )
        vr_die = (
            (vr.get("die_id_sha256") or bs.get("die_id_sha256") or "").strip().lower()
            or (snapshot_die_id_sha256(vr_spath) if vr_spath else "")
        )
        seen_bids = sorted({
            x for x in (burn_bid, cycled_bid, eff_vbid, str(bs.get("last_verify_boot_id") or "").strip())
            if x
        })
        if vr_psha or vr_ssha or vr_scanon or vr_die:
            rp_entry = {
                "abandoned_plan_sha256": vr_psha,
                "abandoned_snapshot_sha256": vr_ssha,
                "abandoned_snapshot_canonical_sha256": vr_scanon,
                "die_id_sha256": vr_die,
                "card": str(vr_card or label),
                "burn_boot_id": burn_bid,
                "abandon_boot_id": cycled_bid,
                "abandon_ts": stamp,
                "seen_boot_ids": seen_bids,
                "ts": stamp,
            }
            if vr_spath:
                rp_entry["abandoned_snapshot_path"] = vr_spath
            replan_list = _union_replan_lists(replan_list, [rp_entry])
            ret_plans, ret_raws, ret_snaps, ret_entries = _fold_replans_to_retired(
                [rp_entry], ret_plans, ret_raws, ret_snaps, ret_entries,
            )

        data = _strip_runtime_keys(bs)
        for stale_k in (
            "last_verify_rc", "last_verify_boot_id", "last_verify_dsov",
            "last_verify_ts", "last_verify_detail", "last_verify_card",
            "last_verify_plan_sha256", "last_verify_snapshot_sha256",
        ):
            data.pop(stale_k, None)
        _merge_card_binding_maps(data, bs)
        if burn_bid:
            _ab_c = str(vr_card or label).strip()
            data["last_burn_boot_id"] = burn_bid
            data["last_burn_card"] = _ab_c
            data.pop("prev_last_burn_boot_id", None)
            data.pop("prev_last_burn_card", None)
            if _ab_c:
                _lb_m = dict(data.get("last_burn_by_card") or {})
                _lb_m[_ab_c] = {"boot_id": burn_bid, "plan_sha256": vr_psha, "ts": stamp}
                data["last_burn_by_card"] = _lb_m
        _set_vr_list(data, remaining_vrs)
        _set_susp_list(data, susp_list)
        _set_replan_list(data, replan_list)
        _set_retired_plan_shas(data, ret_plans)
        _set_retired_snap_raw_shas(data, ret_raws)
        _set_retired_snap_canon_shas(data, ret_snaps)
        _set_retired_entries(data, ret_entries)
        _set_media_owed_list(data, _extract_media_owed_list(bs))
        _set_partial_pending_list(data, _extract_partial_pending_list(bs))
        _write_burnstate_synced(cimp_mod, profile, data, card_label=label, cfg=cfg, live_macs=eff_live)
        return (
            True,
            "verify_required replaced with SUSPECT record (journaled to %s); "
            "acknowledge via Stage 7 [U]/[S] or ./cimp burnstate ack-suspect --card %s" % (jpath, label),
        )


def ack_suspect(cimp_mod, profile: str, card_label: str, typed_token: str,
                source: str = "cli", cfg: dict | None = None, *,
                live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Owner-only acknowledgment of a persisted suspect entry: logs journal and removes only the matching entry."""
    label = (card_label or "").strip()
    if label and not re.fullmatch(r"[A-Za-z0-9_]+", label):
        return False, "REFUSED: invalid card label %r (letters, digits and _ only)" % card_label
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, label, cfg=cfg, live_macs=eff_live)
        armed_bid = (bs.get("armed_boot_id") or "").strip()
        if armed_bid == "__corrupt__":
            return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
        if armed_bid == "__unsupported_format__":
            return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
        if armed_bid == "__conflict__":
            return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
        if armed_bid:
            return False, "REFUSED: bench is still armed; run ./cimp cycle or Stage 7 [C] first"
        vr_list = _extract_vr_list(bs)
        if vr_list:
            return False, "REFUSED: verify_required is still active; run cold verify or ./cimp burn resolve / ./cimp burnstate clear-verify first"
        susp_list = _extract_susp_list(bs)
        if not susp_list:
            return False, "No suspect record active."

        match_idx = None
        if label:
            for idx, sp in enumerate(susp_list):
                if (sp.get("card") or "").strip() == label:
                    match_idx = idx
                    break
            if match_idx is None:
                for idx, sp in enumerate(susp_list):
                    if not (sp.get("card") or "").strip():
                        match_idx = idx
                        break
            if match_idx is None and len(susp_list) == 1:
                match_idx = 0
            if match_idx is None:
                want_cards = sorted({(s.get("card") or "").strip() for s in susp_list if (s.get("card") or "").strip()})
                return False, "REFUSED: --card %r does not match active suspect card (%s)" % (label, ", ".join(want_cards))
        else:
            match_idx = 0

        if typed_token != "SUSPECT":
            return False, "REFUSED: confirmation did not match exact 'SUSPECT'; burnstate unchanged"
        susp = susp_list[match_idx]
        remaining_susps = susp_list[:match_idx] + susp_list[match_idx + 1:]
        stamp = _utc_now_iso()
        jpath = append_burnstate_journal(cimp_mod, profile, {
            "event": "ack_suspect",
            "card": label or str(susp.get("card") or ""),
            "source": source,
            "suspect": dict(susp),
            "typed": typed_token,
            "ts": stamp,
        })
        data = _strip_runtime_keys(bs)
        _set_susp_list(data, remaining_susps)
        replan_list = _extract_replan_list(bs)
        _set_replan_list(data, replan_list)
        ret_plans = _extract_retired_plan_shas(bs)
        ret_raws = _extract_retired_snap_raw_shas(bs)
        ret_snaps = _extract_retired_snap_canon_shas(bs)
        ret_entries = _extract_retired_entries(bs)
        _set_retired_plan_shas(data, ret_plans)
        _set_retired_snap_raw_shas(data, ret_raws)
        _set_retired_snap_canon_shas(data, ret_snaps)
        _set_retired_entries(data, ret_entries)
        mf_list = _extract_media_owed_list(bs)
        _set_media_owed_list(data, mf_list)
        acked_ids = _extract_acked_ids(bs)
        susp_bid = (susp.get("burn_boot_id") or "").strip()
        if susp_bid:
            acked_ids = _union_acked_ids(acked_ids, [susp_bid])
        _set_acked_ids(data, acked_ids)
        data["last_suspect_ack_at"] = stamp
        if (
            not (data.get("armed_boot_id") or "").strip()
            and not (data.get("cycled_boot_id") or "").strip()
            and not _extract_vr_list(data)
            and not remaining_susps
            and not replan_list
            and not mf_list
            and not acked_ids
            and not ret_plans
            and not ret_raws
            and not ret_snaps
            and not ret_entries
            and not _record_has_extended_state(data)
        ):
            clear_burnstate(cimp_mod, profile, label, cfg=cfg, live_macs=eff_live)
        else:
            _write_burnstate_synced(cimp_mod, profile, data, card_label=label, cfg=cfg, live_macs=eff_live)
        return True, "SUSPECT acknowledged and cleared (journaled to %s)." % jpath


def find_legacy_replan_bind(bs: dict, card_label: str) -> tuple[dict | None, dict | None, str]:
    """Return (die-less replan entry for exactly card_label, latest proven post-abandon fresh capture of it, error).

    Die-less entries with no recorded card label bind under the owner's label only once no labeled die-less entry is
    active, one at a time, oldest abandon first. A capture is offered only when the entry, once bound to its die, would accept it as a post-abandon capture
    (same blocked boots as the 2b retired-die check: journal abandons, retired copies and matching SUSPECT records).
    """
    label = card_label or ""
    all_dieless = [rp for rp in _extract_replan_list(bs) if not _replan_entry_die(rp)]
    entries = [rp for rp in all_dieless if str(rp.get("card") or "") == label]
    if not entries and label and all_dieless and not any(str(rp.get("card") or "").strip() for rp in all_dieless):
        # Only unlabeled die-less entries are left: bind them one at a time, oldest abandon first.
        entries = [min(all_dieless, key=lambda e: (str(e.get("abandon_ts") or e.get("ts") or ""), _replan_key(e)))]
    if not entries:
        dieless = sorted({str(rp.get("card") or "") for rp in all_dieless})
        if dieless:
            note = ""
            if "" in dieless:
                note = ("; entries with no recorded card label bind only once no labeled die-less entry is "
                        "active: bind the labeled entries first")
            return None, None, "REFUSED: no die-less legacy replan_required for card %r (die-less entries: %s)%s" % (
                label, ", ".join(repr(c) for c in dieless), note)
        return None, None, "No die-less legacy replan_required is active."
    if len(entries) > 1:
        return None, None, (
            "REFUSED: %d die-less legacy replan_required entries for card %r; cannot tell which abandoned die a "
            "capture belongs to" % (len(entries), label)
        )
    rp = entries[0]
    blocked: set[str] = set()
    for b in [rp.get("burn_boot_id"), rp.get("abandon_boot_id")] + list(rp.get("seen_boot_ids") or []):
        if isinstance(b, str) and b.strip():
            blocked.add(b.strip())
    for sp in _extract_susp_list(bs):
        if _suspect_matches_replan(sp, rp):
            for b in (sp.get("burn_boot_id"), sp.get("after_boot_id"), sp.get("last_verify_boot_id")):
                if isinstance(b, str) and b.strip():
                    blocked.add(b.strip())
    ab_ts = str(rp.get("abandon_ts") or rp.get("ts") or "").strip()
    ret_raws = set(_extract_retired_snap_raw_shas(bs))
    ret_raws.update(
        str(e.get("abandoned_snapshot_sha256") or "").strip().lower()
        for e in _union_replan_lists(_extract_replan_list(bs), _extract_retired_entries(bs))
    )
    rp_key = _replan_key(rp)
    best: dict | None = None
    for cap in _extract_fresh_captures(bs):
        cap_s = str(cap.get("snapshot_sha256") or "").strip().lower()
        cap_bid = str(cap.get("boot_id") or "").strip()
        cap_ts = str(cap.get("ts") or "").strip()
        cap_die = str(cap.get("die_id_sha256") or "").strip().lower()
        if int(cap.get("dsov", 0)) != 1 or str(cap.get("card") or "") != label:
            continue
        if not cap_s or cap_s in ret_raws or not cap_die:
            continue
        if not cap_bid or cap_bid in blocked or (ab_ts and not _ts_after(cap_ts, ab_ts)):
            continue
        # The state right after the bind must accept this capture, else the owner types REPLAN for nothing.
        sim = dict(bs)
        _set_replan_list(sim, [
            dict(e, bound_die_id_sha256=cap_die) if _replan_key(e) == rp_key else e
            for e in _extract_replan_list(bs)
        ])
        if _retired_die_stale_refusal(sim, die_id_sha256=cap_die, snapshot_sha256=cap_s, card_label=label):
            continue
        if best is None or _ts_after(cap_ts, str(best.get("ts") or "")):
            best = dict(cap)
    if best is None:
        return dict(rp), None, (
            "REFUSED: no fresh cold capture of card %r on a new boot after its abandon: seat card %s, capture it via "
            "Stage 1 [R] or ./cimp plan --card %s --snap, then run ./cimp burnstate bind-replan --card %s again"
            % (label, label, label, label)
        )
    return dict(rp), best, ""


def bind_legacy_replan(cimp_mod, profile: str, card_label: str, typed_token: str,
                       source: str = "cli", cfg: dict | None = None, *,
                       live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Owner-only: bind a die-less legacy replan_required for card_label to the die of its fresh post-abandon capture.

    Needs exact typed 'REPLAN <card>'. Afterwards the entry is die-scoped (blocks only that die) and is cleared the
    normal way, by a new plan from that fresh capture once any SUSPECT record is acknowledged.
    """
    label = card_label or ""
    if not re.fullmatch(r"[A-Za-z0-9_]+", label):
        return False, "REFUSED: invalid card label %r (letters, digits and _ only)" % card_label
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, label, cfg=cfg, live_macs=eff_live)
        armed_bid = (bs.get("armed_boot_id") or "").strip()
        if armed_bid == "__corrupt__":
            return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
        if armed_bid == "__unsupported_format__":
            return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
        if armed_bid == "__conflict__":
            return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
        if armed_bid:
            return False, "REFUSED: bench is still armed; run ./cimp cycle or Stage 7 [C] first"
        rp, cap, err = find_legacy_replan_bind(bs, label)
        if err:
            return False, err
        if typed_token != "REPLAN %s" % label:
            return False, "REFUSED: confirmation did not match exact 'REPLAN %s'; burnstate unchanged" % label
        stamp = _utc_now_iso()
        bound = dict(rp)
        bound["bound_die_id_sha256"] = str(cap.get("die_id_sha256") or "").strip().lower()
        bound["bound_snapshot_sha256"] = str(cap.get("snapshot_sha256") or "").strip().lower()
        bound["bound_boot_id"] = str(cap.get("boot_id") or "").strip()
        bound["bound_ts"] = stamp
        if not str(rp.get("card") or "").strip():
            bound["bound_card"] = label
        key = _replan_key(rp)
        new_list = [bound if _replan_key(e) == key else e for e in _extract_replan_list(bs)]
        jpath = append_burnstate_journal(cimp_mod, profile, {
            "event": "replan_bound",
            "card": label,
            "source": source,
            "replan": dict(rp),
            "capture": dict(cap),
            "typed": typed_token,
            "ts": stamp,
        })
        data = _strip_runtime_keys(bs)
        _set_replan_list(data, new_list)
        _write_burnstate_synced(cimp_mod, profile, data, card_label=label, cfg=cfg, live_macs=eff_live)
        return True, (
            "replan_required for card %s bound to the die of its fresh capture (journaled to %s); acknowledge any "
            "SUSPECT record, then generate the new plan from that capture" % (label, jpath)
        )


def get_media_functional_owed(cimp_mod, profile: str, card_label: str = "",
                              cfg: dict | None = None, *,
                              die_id_sha256: str = "",
                              snapshot_path: str = "",
                              live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict | None:
    """Return persisted media_functional_owed dict matching die_id_sha256 or card_label (legacy die-less entries fail closed bench-wide), sentinel dict, or None."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return {"corrupt": True, "paths": list(bs.get("_corrupt_paths") or [])}
    if armed == "__unsupported_format__":
        return {
            "corrupt": True,
            "unsupported_format": bs.get("unsupported_format") or "unsupported burnstate_format",
            "paths": list(bs.get("_unsupported_paths") or []),
        }
    if armed == "__conflict__":
        return {"conflict": bs.get("conflict") or "bench identity conflict"}
    mf_list = _extract_media_owed_list(bs)
    if not mf_list:
        return None
    want_card = (card_label or "").strip()
    want_die = (die_id_sha256 or (snapshot_die_id_sha256(snapshot_path) if snapshot_path else "")).strip().lower()
    if not want_card and not want_die:
        return dict(mf_list[0])
    # 1. Exact physical die match (enforces gate even if card label was renamed).
    if want_die:
        for mf in mf_list:
            mf_die = (mf.get("die_id_sha256") or "").strip().lower()
            if mf_die and mf_die == want_die:
                return dict(mf)
    # 2. Exact card label match.
    if want_card:
        for mf in mf_list:
            if (mf.get("card") or "").strip() == want_card:
                return dict(mf)
    # 3. Fail closed bench-wide on any legacy entry lacking die_id_sha256 (or unlabeled entry).
    for mf in mf_list:
        if not (mf.get("die_id_sha256") or "").strip() or not (mf.get("card") or "").strip():
            return dict(mf)
    return None


def check_media_functional_not_owed(cimp_mod, profile: str, card_label: str = "",
                                    cfg: dict | None = None, *,
                                    die_id_sha256: str = "",
                                    snapshot_path: str = "",
                                    live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Return (True, '') when clean; else (False, refusal) if media_functional_owed is active for die/card (or legacy die-less/corrupt/conflict)."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
    if armed == "__unsupported_format__":
        return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
    if armed == "__conflict__":
        return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
    mf = get_media_functional_owed(
        cimp_mod, profile, card_label, cfg=cfg,
        die_id_sha256=die_id_sha256, snapshot_path=snapshot_path, live_macs=eff_live,
    )
    if not mf:
        return True, ""
    card = str(mf.get("card") or card_label or "<card>").strip() or "<card>"
    vrc = mf.get("verify_rc", 7)
    die_tag = (" [die=%s]" % mf["die_id_sha256"][:12]) if mf.get("die_id_sha256") else " [legacy die-less record]"
    src_suffix = _format_source_suffix(bs.get("_matched_sources"))
    return (
        False,
        "REFUSED: card %s%s has unverified media engines from cold verify rc=%s (media_functional_owed): "
        "run functional NVDEC / NVJPG / OFA decode tests on the bench, then acknowledge via Stage 7 [K] or "
        "./cimp burnstate ack-media --card %s (type exact 'MEDIA OK %s')%s"
        % (card, die_tag, vrc, card, card, src_suffix),
    )


def ack_media_functional(cimp_mod, profile: str, card_label: str, typed_token: str,
                         source: str = "cli", cfg: dict | None = None, *,
                         die_id_sha256: str = "",
                         media_receipt: dict | None = None,
                         live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[bool, str]:
    """Owner-only acknowledgment after functional media engine tests pass (requires unarmed, no matching verify_required, exact 'MEDIA OK <card>')."""
    label = (card_label or "").strip()
    if not label or not re.fullmatch(r"[A-Za-z0-9_]+", label):
        return False, "REFUSED: invalid card label %r (letters, digits and _ only)" % card_label
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    want_die = (die_id_sha256 or "").strip().lower()
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, label, cfg=cfg, live_macs=eff_live)
        armed_bid = (bs.get("armed_boot_id") or "").strip()
        if armed_bid == "__corrupt__":
            return False, _format_corrupt_refusal(bs.get("_corrupt_paths"))
        if armed_bid == "__unsupported_format__":
            return False, _format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths"))
        if armed_bid == "__conflict__":
            return False, _format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile)
        if armed_bid:
            pp_cur = _extract_partial_pending_list(bs)
            if pp_cur:
                return False, format_partial_pending_warning(pp_cur[0])
            return False, "REFUSED: bench is still armed; run ./cimp cycle or Stage 7 [C] first"
        mf_list = _extract_media_owed_list(bs)
        if not mf_list:
            return False, "No media_functional_owed record active."

        match_idx = None
        if want_die:
            for idx, mf in enumerate(mf_list):
                if (mf.get("die_id_sha256") or "").strip().lower() == want_die:
                    match_idx = idx
                    break
        if match_idx is None:
            for idx, mf in enumerate(mf_list):
                if (mf.get("card") or "").strip() == label:
                    match_idx = idx
                    break
        if match_idx is None:
            for idx, mf in enumerate(mf_list):
                if not (mf.get("card") or "").strip():
                    match_idx = idx
                    break
        if match_idx is None:
            want_cards = sorted({(m.get("card") or "").strip() for m in mf_list if (m.get("card") or "").strip()})
            return (
                False,
                "REFUSED: --card %r does not match active media_functional_owed card (%s)"
                % (label, ", ".join(want_cards)),
            )

        mf = mf_list[match_idx]
        mf_die = (mf.get("die_id_sha256") or want_die or "").strip().lower()
        mf_card = (mf.get("card") or "").strip()
        vr_list = _extract_vr_list(bs)
        for vr in vr_list:
            vr_c = (vr.get("card") or "").strip()
            vr_d = (vr.get("die_id_sha256") or "").strip().lower()
            if (
                not vr_c
                or vr_c == label
                or (mf_card and vr_c == mf_card)
                or (mf_die and vr_d and vr_d == mf_die)
            ):
                return (
                    False,
                    "REFUSED: verify_required is still active for card %s; run cold verify or "
                    "./cimp burn resolve --card %s first" % (label, label),
                )

        want_tok = "MEDIA OK %s" % label
        if typed_token != want_tok:
            return False, "REFUSED: confirmation did not match exact %r; burnstate unchanged" % want_tok

        remaining_mf = []
        for idx, cand in enumerate(mf_list):
            if idx == match_idx:
                continue
            cand_die = (cand.get("die_id_sha256") or "").strip().lower()
            if mf_die and cand_die and cand_die == mf_die:
                continue
            remaining_mf.append(cand)
        stamp = _utc_now_iso()
        j_entry = {
            "event": "ack_media_functional",
            "card": label,
            "die_id_sha256": mf_die,
            "source": source,
            "media_functional_owed": dict(mf),
            "typed": typed_token,
            "ts": stamp,
        }
        if isinstance(media_receipt, dict) and media_receipt:
            j_entry["media_receipt"] = dict(media_receipt)
        jpath = append_burnstate_journal(cimp_mod, profile, j_entry)
        data = _strip_runtime_keys(bs)
        _set_media_owed_list(data, remaining_mf)
        pp_list = _extract_partial_pending_list(bs)
        _set_partial_pending_list(data, pp_list)
        _set_vr_list(data, vr_list)
        susp_list = _extract_susp_list(bs)
        _set_susp_list(data, susp_list)
        replan_list = _extract_replan_list(bs)
        _set_replan_list(data, replan_list)
        ret_plans = _extract_retired_plan_shas(bs)
        ret_raws = _extract_retired_snap_raw_shas(bs)
        ret_snaps = _extract_retired_snap_canon_shas(bs)
        ret_entries = _extract_retired_entries(bs)
        _set_retired_plan_shas(data, ret_plans)
        _set_retired_snap_raw_shas(data, ret_raws)
        _set_retired_snap_canon_shas(data, ret_snaps)
        _set_retired_entries(data, ret_entries)
        acked_ids = _extract_acked_ids(bs)
        _set_acked_ids(data, acked_ids)
        caps = _extract_fresh_captures(bs)
        _set_fresh_captures(data, caps)
        data["last_media_ack_at"] = stamp
        if (
            not (data.get("armed_boot_id") or "").strip()
            and not (data.get("cycled_boot_id") or "").strip()
            and not vr_list
            and not susp_list
            and not replan_list
            and not remaining_mf
            and not pp_list
            and not acked_ids
            and not ret_plans
            and not ret_raws
            and not ret_snaps
            and not ret_entries
            and not caps
        ):
            ident = _bench_identity(cimp_mod, profile, cfg=cfg)
            eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
            _write_media_owed_sidecar(
                cimp_mod, profile, ident, eq, remaining_mf, pp_list, live_macs=eff_live,
                replace_mf=True, replace_partial=False,
            )
            clear_burnstate(cimp_mod, profile, label, cfg=cfg, live_macs=eff_live)
        else:
            _write_burnstate_synced(
                cimp_mod, profile, data, card_label=label, cfg=cfg, live_macs=eff_live,
                replace_media_sidecar=True, replace_mf=True, replace_partial=False,
            )
        return True, "MEDIA OK acknowledged and cleared for %s (journaled to %s)." % (label, jpath)


def format_partial_pending_warning(pp: dict | None, *, include_force_hint: bool = True) -> str:
    """Format the mandatory do-NOT-cold-boot warning whenever a half-taken / partial row is pending."""
    rec = pp if isinstance(pp, dict) else {}
    row = rec.get("row")
    row_s = ("row %d" % int(row)) if isinstance(row, int) and not isinstance(row, bool) else "partial row"
    card = str(rec.get("card") or "<card>").strip() or "<card>"
    j_s = str(rec.get("journal") or "").strip()
    j_note = (" (%s)" % os.path.basename(j_s)) if j_s else ""
    hint = (
        " Owner override if explicitly decided: Stage 7 [C] or ./cimp cycle requires exact 'FORCE CYCLE PARTIAL %s'."
        % card
    ) if include_force_hint else ""
    return (
        "PARTIAL ROW PENDING (%s, card=%s): do NOT cold-boot on your own; a cold boot applies the half-programmed "
        "record permanently. Keep the window and journal%s and stop for an owner decision.%s"
        % (row_s, card, j_note, hint)
    )


def get_partial_pending(cimp_mod, profile: str, card_label: str = "",
                        cfg: dict | None = None, *,
                        live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> list[dict]:
    """Return active partial_pending entries (or sentinel list on corrupt/conflict)."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return [{"corrupt": True, "paths": list(bs.get("_corrupt_paths") or [])}]
    if armed == "__unsupported_format__":
        return [{
            "corrupt": True,
            "unsupported_format": bs.get("unsupported_format") or "unsupported burnstate_format",
            "paths": list(bs.get("_unsupported_paths") or []),
        }]
    if armed == "__conflict__":
        return [{"conflict": bs.get("conflict") or "bench identity conflict"}]
    return _extract_partial_pending_list(bs)


def record_partial_pending(cimp_mod, profile: str, card_label: str, *,
                           row: int | None = None, plan_sha256: str = "",
                           journal: str = "", die_id_sha256: str = "",
                           burn_boot_id: str = "", rc=None,
                           cfg: dict | None = None,
                           live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> dict:
    """Persist a partial_pending record in burnstate and the dedicated media-owed sidecar."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return dict(bs)
        stamp = _utc_now_iso()
        entry = {
            "row": int(row) if isinstance(row, int) and not isinstance(row, bool) else None,
            "plan_sha256": str(plan_sha256 or "").strip().lower(),
            "journal": str(journal or "").strip(),
            "card": str(card_label or "").strip(),
            "burn_boot_id": str(burn_boot_id or bs.get("armed_boot_id") or "").strip(),
            "ts": stamp,
        }
        if die_id_sha256:
            entry["die_id_sha256"] = str(die_id_sha256).strip().lower()
        if rc is not None:
            entry["rc"] = rc
        data = _strip_runtime_keys(bs) if bs else {"armed_boot_id": entry["burn_boot_id"], "cycled_boot_id": ""}
        pp_next = _union_partial_pending_lists(_extract_partial_pending_list(bs), [entry])
        _set_partial_pending_list(data, pp_next)
        _write_burnstate_synced(cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live)
        return data


def clear_partial_pending(cimp_mod, profile: str, card_label: str = "", *,
                          plan_sha256: str = "", cfg: dict | None = None,
                          live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> bool:
    """Clear partial_pending entries (all or matching plan_sha256) in burnstate and sidecars."""
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    want_p = (plan_sha256 or "").strip().lower()
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=eff_live):
        bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        if (bs.get("armed_boot_id") or "").strip() in _SENTINEL_ARMED:
            return False
        cur_pp = _extract_partial_pending_list(bs)
        if not cur_pp:
            return True
        if want_p:
            rem_pp = [pe for pe in cur_pp if (pe.get("plan_sha256") or "").strip().lower() not in ("", want_p)]
        else:
            rem_pp = []
        data = _strip_runtime_keys(bs)
        _set_partial_pending_list(data, rem_pp)
        mf_cur = _extract_media_owed_list(bs)
        _set_media_owed_list(data, mf_cur)
        vr_list = _extract_vr_list(bs)
        susp_list = _extract_susp_list(bs)
        replan_list = _extract_replan_list(bs)
        acked_ids = _extract_acked_ids(bs)
        ret_plans = _extract_retired_plan_shas(bs)
        ret_raws = _extract_retired_snap_raw_shas(bs)
        ret_snaps = _extract_retired_snap_canon_shas(bs)
        ret_entries = _extract_retired_entries(bs)
        caps = _extract_fresh_captures(bs)
        if (
            not (data.get("armed_boot_id") or "").strip()
            and not (data.get("cycled_boot_id") or "").strip()
            and not vr_list
            and not susp_list
            and not replan_list
            and not mf_cur
            and not rem_pp
            and not acked_ids
            and not ret_plans
            and not ret_raws
            and not ret_snaps
            and not ret_entries
            and not caps
        ):
            ident = _bench_identity(cimp_mod, profile, cfg=cfg)
            eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
            _write_media_owed_sidecar(
                cimp_mod, profile, ident, eq, mf_cur, rem_pp, live_macs=eff_live,
                replace_mf=False, replace_partial=True,
            )
            clear_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
        else:
            _write_burnstate_synced(
                cimp_mod, profile, data, card_label=card_label, cfg=cfg, live_macs=eff_live,
                replace_media_sidecar=True, replace_mf=False, replace_partial=True,
            )
        return True


def clear_burnstate(cimp_mod, profile: str, card_label: str = "", cfg: dict | None = None, *,
                    live_macs: list[str] | set[str] | tuple[str, ...] | None = None) -> None:
    """Remove burnstate files for this bench (NEVER deletes permanent retired or media-owed sidecars)."""
    pd = cimp_mod.profile_dir(profile)
    ident = _bench_identity(cimp_mod, profile, cfg=cfg)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=eff_live)
    paths = [burnstate_path(cimp_mod, profile, card_label)]
    for p in glob.glob(os.path.join(pd, "*-burnstate.json")):
        if _is_profile_sidecar_file(p):
            continue
        if p not in paths:
            paths.append(p)
    sh_paths, _sc, _sf = _bench_shared_paths(
        cimp_mod, profile, ident, include_existing_matches=True, eq=eq, live_macs=eff_live,
    )
    for sp in sh_paths:
        if _is_non_burnstate_shared_file(sp):
            continue
        if sp not in paths:
            paths.append(sp)
    sib_matches, _sibc, _sibp, _sibf = _matching_sibling_burnstate_paths(
        cimp_mod, profile, ident, eq=eq, live_macs=eff_live,
    )
    for _sn, sib in sib_matches:
        if _is_profile_sidecar_file(sib):
            continue
        if sib not in paths:
            paths.append(sib)
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


def restamp_replaced_nics(cimp_mod, profile: str, cfg: dict, live_macs, *, dry_run: bool = False,
                          fitted_usb_macs=()) -> list[str]:
    """Owner-typed REANCHOR / REPLACE NICS only (the caller holds the bench lock): add the live NICs to the NIC stamp
    of every burnstate record of this bench whose stamp shares a NIC with the live set (or with a recorded USB NIC
    still plugged in, fitted_usb_macs) but still names a replaced one, so the next cold cycle can clear it, and add
    them to the record's recorded MAC set, so a bench_mac/wol_mac moved to a NIC fitted now (the configured NIC was
    replaced, or an original NIC is refitted only for the move) still matches the record. Union only: never drops a
    NIC, an owed entry or the armed marker.
    Raises BenchIdentityConflictError when another bench's records claim a live NIC; dry_run only checks."""
    lm = set(_canon_mac_list(live_macs))
    if not lm:
        return []
    match = lm | set(_canon_mac_list(fitted_usb_macs))
    (_path, _cands, parsed, _corrupt, unsupported_msgs, unsupported_paths,
     conflicts, conflict_profiles, conflict_files) = _scan_burnstate_candidates(
        cimp_mod, profile, "", cfg=cfg, live_macs=sorted(match),
    )
    if conflicts:
        raise BenchIdentityConflictError(
            "; ".join(conflicts), profiles=conflict_profiles, files=conflict_files, profile=profile,
        )
    if unsupported_msgs:
        raise SystemExit(_format_unsupported_format_refusal("; ".join(unsupported_msgs), unsupported_paths))
    stamped: list[str] = []
    for _el, fp, d in parsed:
        new = dict(d)
        for k in ("armed_live_macs", "live_macs"):
            old = set(_canon_mac_list(d.get(k)))
            if old and (old & match) and (lm - old):
                new[k] = sorted(old | lm)
        rec_ms = set(_identity_from_dict(d).get("mac_set") or ())
        rec_stamp = rec_ms | set(_extract_live_macs(d))
        if rec_ms and (rec_stamp & lm) and (lm - rec_ms):
            new["mac_set"] = sorted(set(_canon_mac_list(d.get("mac_set"))) | rec_ms | lm)
        if new != d:
            if dry_run:
                stamped.append(os.path.abspath(fp))
                continue
            _write_private_bytes(fp, (json.dumps(new, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
            stamped.append(os.path.abspath(fp))
    return stamped


def record_cold_cycle(cimp_mod, profile: str, cycled_boot_id: str, card_label: str = "",
                      cfg: dict | None = None, *,
                      cycled_live_macs: list[str] | set[str] | tuple[str, ...] | None = None,
                      clear_partial_pending_entries: bool = False) -> str:
    """Persist verified cold-cycle receipt (mode 0600, fsynced + dir-fsynced), preserving all owed/retired/extended/corrupt state.

    Refuses clearing an armed_boot_id whose recorded mac_set or armed_live_macs is disjoint/divergent from cycled_live_macs.
    """
    bid = (cycled_boot_id or "").strip()
    if not bid:
        raise ValueError("record_cold_cycle requires a non-empty cycled_boot_id")
    cyc_macs = set(_canon_mac_list(cycled_live_macs) or _extract_live_macs(cfg))
    with bench_locked(cimp_mod, profile, cfg=cfg, live_macs=sorted(cyc_macs) or None):
        pd = cimp_mod.profile_dir(profile)
        ident = _bench_identity(cimp_mod, profile, cfg=cfg)
        eq = _resolve_bench_equivalence(cimp_mod, profile, ident, live_macs=sorted(cyc_macs) or None)
        (
            path, _candidates, parsed, corrupt_paths,
            unsupported_msgs, unsupported_paths,
            conflicts, conflict_profiles, conflict_files,
        ) = _scan_burnstate_candidates(cimp_mod, profile, card_label, cfg=cfg, live_macs=sorted(cyc_macs) or None)
        if conflicts:
            raise BenchIdentityConflictError(
                "; ".join(conflicts), profiles=conflict_profiles, files=conflict_files, profile=profile,
            )
        sidecar = _load_retired_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=sorted(cyc_macs) or None)
        if unsupported_msgs:
            raise SystemExit(_format_unsupported_format_refusal("; ".join(unsupported_msgs), unsupported_paths))
        media_sc_cyc = _load_media_owed_sidecar(cimp_mod, profile, ident, eq=eq, live_macs=sorted(cyc_macs) or None)
        ret_bad = list(sidecar["corrupt_paths"]) + list(sidecar["unsupported_paths"])
        media_bad = list(media_sc_cyc["corrupt_paths"]) + list(media_sc_cyc["unsupported_paths"])
        own_ret, foreign_ret = _split_quarantinable_sidecars(
            cimp_mod, profile, ident, eq, sorted(cyc_macs) or None, ret_bad, sidecar["target_paths"],
        )
        own_media, foreign_media = _split_quarantinable_sidecars(
            cimp_mod, profile, ident, eq, sorted(cyc_macs) or None, media_bad, media_sc_cyc["target_paths"],
        )
        if foreign_ret or foreign_media:
            raise SystemExit(
                "REFUSED: unreadable or unsupported sidecar(s) %s are not keyed to this bench and may hold another "
                "bench's owed state, so this cold cycle will not quarantine them (burnstate unchanged); run Stage 7 "
                "[C] or ./cimp cycle from the profile of the bench whose NICs or bench_id name them, or stop for an "
                "owner decision (never delete burnstate files by hand)" % ", ".join(foreign_ret + foreign_media)
            )

        # Refuse clearing any armed_boot_id whose recorded mac_set or live_macs is disjoint/divergent from cycled bench.
        cur_macs = set(ident.get("mac_set") or ())
        for _el, fp, d in parsed:
            if (d.get("armed_boot_id") or "").strip() and not cyc_macs:
                raise SystemExit(
                    "REFUSED: cannot clear armed marker %s without the post-boot live physical NIC identity of the "
                    "cycled bench (burnstate unchanged); power the bench on so it answers SSH, then cold-cycle again "
                    "with Stage 7 [C] or ./cimp cycle" % d["armed_boot_id"][:12]
                )
            if (d.get("armed_boot_id") or "").strip():
                d_macs = set(_identity_from_dict(d).get("mac_set") or ())
                d_live = set(_extract_live_macs(d))
                d_all = d_macs | d_live
                if cur_macs and d_macs and not (cur_macs & d_macs):
                    raise BenchIdentityConflictError(
                        "refusing to clear armed_boot_id %s recorded for disjoint NIC MAC(s) %s (profile %r has %s)"
                        % (d["armed_boot_id"][:12], ",".join(sorted(d_macs)), profile, ",".join(sorted(cur_macs))),
                        files=[fp], profile=profile,
                    )
                if cyc_macs and d_all and not (cyc_macs & d_all):
                    raise BenchIdentityConflictError(
                        "refusing to clear armed_boot_id %s recorded for physical NIC MAC(s) %s from cycled bench %s"
                        % (d["armed_boot_id"][:12], ",".join(sorted(d_all)), ",".join(sorted(cyc_macs))),
                        files=[fp], profile=profile,
                    )
                if cyc_macs and d_live and (d_live - cyc_macs) and (cyc_macs - d_live):
                    raise BenchIdentityConflictError(
                        "refusing to clear armed_boot_id %s recorded for diverging physical NIC MAC(s) %s from cycled bench %s"
                        % (d["armed_boot_id"][:12], ",".join(sorted(d_live)), ",".join(sorted(cyc_macs))),
                        files=[fp], profile=profile,
                    )

        stamp = _utc_now_iso()
        quarantined: list[str] = []
        for qp in own_ret:
            _quarantine_sidecar(
                cimp_mod, profile, qp, kind="retired",
                why="unsupported_format" if qp in sidecar["unsupported_paths"] else "corrupt",
                card_label=card_label, cycled_boot_id=bid, stamp=stamp,
            )
            quarantined.append(qp)
        for qp in own_media:
            _quarantine_sidecar(
                cimp_mod, profile, qp, kind="media_owed",
                why="unsupported_format" if qp in media_sc_cyc["unsupported_paths"] else "corrupt",
                card_label=card_label, cycled_boot_id=bid, stamp=stamp,
            )
            quarantined.append(qp)
        salvaged_vrs: list[dict] = []
        salvaged_susps: list[dict] = []
        if own_ret:
            # Lost retired SHAs: treat as an abandon on this card (SUSPECT + die-less replan, fails closed bench-wide).
            salvaged_susps = _union_susp_lists(salvaged_susps, [{
                "reason": "abandoned_verify",
                "burn_rc": "unknown",
                "burn_boot_id": "",
                "card": str(card_label or ""),
                "quarantined_sidecars": list(own_ret),
                "ts": stamp,
            }])
        salvaged_replans: list[dict] = []
        salvaged_acked: list[str] = []
        salvaged_ret_plans: list[str] = list(sidecar["plans"])
        salvaged_ret_raws: list[str] = list(sidecar["raws"])
        salvaged_ret_snaps: list[str] = list(sidecar["canons"])
        salvaged_ret_entries: list[dict] = list(sidecar["entries"])
        salvaged_caps: list[dict] = []
        salvaged_mf: list[dict] = list(media_sc_cyc["media_functional_owed"])
        if own_media:
            # Lost media-owed state: a die-less entry fails closed bench-wide until MEDIA OK.
            salvaged_mf = _union_media_owed_lists(salvaged_mf, [{
                "card": str(card_label or ""),
                "plan_sha256": "",
                "verify_rc": 7,
                "after_boot_id": "",
                "ts": stamp,
            }])
        salvaged_partial: list[dict] = list(media_sc_cyc["partial_pending"])
        armed_burns: list[dict] = []
        for _el, _p, d in parsed:
            salvaged_vrs = _union_vr_lists(salvaged_vrs, _extract_vr_list(d))
            salvaged_susps = _union_susp_lists(salvaged_susps, _extract_susp_list(d))
            salvaged_replans = _union_replan_lists(salvaged_replans, _extract_replan_list(d))
            salvaged_acked = _union_acked_ids(salvaged_acked, _extract_acked_ids(d))
            salvaged_ret_plans = _union_str_list(salvaged_ret_plans, _extract_retired_plan_shas(d), lower=True)
            salvaged_ret_raws = _union_str_list(salvaged_ret_raws, _extract_retired_snap_raw_shas(d), lower=True)
            salvaged_ret_snaps = _union_str_list(salvaged_ret_snaps, _extract_retired_snap_canon_shas(d), lower=True)
            salvaged_ret_entries = _union_replan_lists(salvaged_ret_entries, _extract_retired_entries(d))
            salvaged_caps = _union_fresh_captures(salvaged_caps, _extract_fresh_captures(d))
            salvaged_mf = _union_media_owed_lists(salvaged_mf, _extract_media_owed_list(d))
            salvaged_partial = _union_partial_pending_lists(salvaged_partial, _extract_partial_pending_list(d))
            a_bid = (d.get("armed_boot_id") or "").strip()
            a_reason = (d.get("reason") or "").strip()
            if a_bid and a_reason in ("", "burn"):
                armed_burns.append(d)

        salvaged_replans = _synthesize_migrated_abandoned_replans(salvaged_susps, salvaged_replans)
        salvaged_ret_plans, salvaged_ret_raws, salvaged_ret_snaps, salvaged_ret_entries = _fold_replans_to_retired(
            salvaged_replans, salvaged_ret_plans, salvaged_ret_raws, salvaged_ret_snaps, salvaged_ret_entries,
        )

        next_vrs = list(salvaged_vrs)
        for ab in armed_burns:
            ab_bid = (ab.get("armed_boot_id") or "").strip()
            ab_card = str(ab.get("card") or card_label or "").strip()
            ab_psha = str(ab.get("plan_sha256") or "").strip().lower()
            already_covered = any(
                (vr.get("burn_boot_id") or "").strip() == ab_bid
                and (not ab_card or not (vr.get("card") or "").strip() or (vr.get("card") or "").strip() == ab_card)
                and (not ab_psha or not (vr.get("plan_sha256") or "").strip() or (vr.get("plan_sha256") or "").strip().lower() == ab_psha)
                for vr in next_vrs
            )
            if not already_covered:
                next_vrs = _union_vr_lists(next_vrs, [{
                    "rc": "unknown",
                    "burn_boot_id": ab_bid,
                    "plan_sha256": ab_psha,
                    "snapshot_sha256": str(ab.get("snapshot_sha256") or "").strip().lower(),
                    "snapshot_canonical_sha256": str(ab.get("snapshot_canonical_sha256") or "").strip().lower(),
                    "die_id_sha256": str(ab.get("die_id_sha256") or "").strip().lower(),
                    "plan_path": str(ab.get("plan_path") or ""),
                    "snapshot_path": str(ab.get("snapshot_path") or ""),
                    "card": ab_card,
                    "ts": stamp,
                }])

        all_corrupt = list(corrupt_paths) + list(sidecar["corrupt_paths"]) + quarantined
        if all_corrupt:
            next_vrs = _union_vr_lists(next_vrs, [{
                "rc": "unknown",
                "corrupt": True,
                "burn_boot_id": "",
                "plan_sha256": "",
                "snapshot_sha256": "",
                "plan_path": "",
                "snapshot_path": "",
                "card": str(card_label or ""),
                "ts": stamp,
            }])

        data = {
            "armed_boot_id": "",
            "card": "",
            "cycled_boot_id": bid,
            "reason": "cold-cycle",
            "ts": stamp,
        }
        best_lv_src = None
        best_lv_ts = ""
        best_lbbid = ""
        best_lbc = ""
        best_lbbid_ts = ""
        for _el, _p, d in parsed:
            _preserve_unknown_keys(data, d)
            _cand_ts = str(d.get("last_verified_at") or "").strip()
            if _cand_ts and (_cand_ts >= best_lv_ts):
                best_lv_ts = _cand_ts
                best_lv_src = d
            elif best_lv_src is None and any(
                d.get(k) not in (None, "")
                for k in (
                    "last_verified_burn_boot_id", "last_verified_plan_sha256",
                    "last_verified_card", "last_verified_after_boot_id",
                )
            ):
                best_lv_src = d
            _d_reason = str(d.get("reason") or "").strip()
            _d_armed = str(d.get("armed_boot_id") or "").strip()
            if _d_armed and _d_armed not in _SENTINEL_ARMED and _d_reason in ("", "burn"):
                _d_lbbid = _d_armed
                _d_lbc = str(d.get("card") or d.get("last_burn_card") or "").strip()
            else:
                _d_lbbid = str(d.get("last_burn_boot_id") or "").strip()
                _d_lbc = str(d.get("last_burn_card") or d.get("card") or "").strip()
            _d_ts = str(d.get("ts") or "").strip()
            if _d_lbbid and (_d_ts >= best_lbbid_ts or not best_lbbid):
                best_lbbid = _d_lbbid
                best_lbc = _d_lbc
                best_lbbid_ts = _d_ts
        for _el, _p, _d in parsed:
            if isinstance(_d, dict):
                _d.pop("_maps_merged_from_disk", None)
        _merge_card_binding_maps(data, *[d for _el, _p, d in parsed])
        if isinstance(best_lv_src, dict):
            if best_lv_src.get("last_verified_at") not in (None, ""):
                data["last_verified_at"] = best_lv_src["last_verified_at"]
            _blv_has_map = isinstance(best_lv_src.get("last_verified_by_card"), dict) and bool(best_lv_src.get("last_verified_by_card"))
            _blv_sync = str(best_lv_src.get("last_verified_sync_at") or "").strip()
            _blv_lvat = str(best_lv_src.get("last_verified_at") or "").strip()
            _blv_synced = (bool(_blv_sync) and _blv_sync == _blv_lvat) or (not _blv_has_map and not _blv_sync)
            if _blv_synced:
                for _lvk in (
                    "last_verified_burn_boot_id", "last_verified_plan_sha256",
                    "last_verified_card", "last_verified_after_boot_id",
                ):
                    if best_lv_src.get(_lvk) not in (None, ""):
                        data[_lvk] = best_lv_src[_lvk]
                if _blv_sync:
                    data["last_verified_sync_at"] = _blv_sync
                else:
                    data.pop("last_verified_sync_at", None)
            else:
                for _lvk in (
                    "last_verified_burn_boot_id", "last_verified_plan_sha256",
                    "last_verified_card", "last_verified_after_boot_id", "last_verified_sync_at",
                ):
                    data.pop(_lvk, None)
        if best_lbbid:
            data["last_burn_boot_id"] = best_lbbid
            if best_lbc:
                data["last_burn_card"] = best_lbc
        _set_vr_list(data, next_vrs)
        _set_susp_list(data, salvaged_susps)
        _set_replan_list(data, salvaged_replans)
        _set_acked_ids(data, salvaged_acked)
        _set_retired_plan_shas(data, salvaged_ret_plans)
        _set_retired_snap_raw_shas(data, salvaged_ret_raws)
        _set_retired_snap_canon_shas(data, salvaged_ret_snaps)
        _set_retired_entries(data, salvaged_ret_entries)
        _set_fresh_captures(data, salvaged_caps)
        _set_media_owed_list(data, salvaged_mf)
        if clear_partial_pending_entries:
            _set_partial_pending_list(data, [])
        else:
            _set_partial_pending_list(data, salvaged_partial)
        _write_burnstate_synced(
            cimp_mod, profile, data, card_label=card_label, cfg=cfg,
            live_macs=sorted(cyc_macs) or None,
            replace_media_sidecar=bool(clear_partial_pending_entries),
            replace_mf=False,
            replace_partial=bool(clear_partial_pending_entries),
        )

        legacy_to_remove: list[str] = []
        for p in glob.glob(os.path.join(pd, "*-burnstate.json")):
            if os.path.basename(p) != "bench-burnstate.json" and not _is_profile_sidecar_file(p):
                legacy_to_remove.append(p)
        sib_matches, _sibc, _sibp, _sibf = _matching_sibling_burnstate_paths(
            cimp_mod, profile, ident, eq=eq, live_macs=sorted(cyc_macs) or None,
        )
        for _sn, sib in sib_matches:
            if os.path.basename(sib) != "bench-burnstate.json" and not _is_profile_sidecar_file(sib) and sib not in legacy_to_remove:
                legacy_to_remove.append(sib)
        touched_dirs: set[str] = set()
        for p in legacy_to_remove:
            try:
                os.unlink(p)
                touched_dirs.add(os.path.abspath(os.path.dirname(p)))
            except OSError:
                pass
        for dpath in sorted(touched_dirs):
            try:
                _fsync_dir(dpath)
            except OSError:
                pass
        return path


def read_bench_boot_id(env: dict, batch: list[str]) -> str:
    try:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=6"] + batch + ["cimp-bench", "cat /proc/sys/kernel/random/boot_id"],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12,
        )
    except (subprocess.TimeoutExpired, OSError):
        return ""
    if p.returncode != 0:
        return ""
    lines = (p.stdout or "").strip().splitlines()
    return lines[0].strip() if lines else ""


def _parse_anchor_line(raw: str) -> tuple[str, list[str], str]:
    """Parse '<id> <sorted_comma_nic_macs>' (or legacy '<id>') -> (bench_id, anchor_macs, parse_err)."""
    s = str(raw or "").strip()
    if not s:
        return "", [], ""
    parts = s.split()
    if len(parts) > 2:
        return "", [], "malformed anchor line %r" % s
    bid = _canon_bench_id(parts[0])
    if not bid:
        return "", [], "invalid bench_id %r" % parts[0]
    macs: list[str] = []
    if len(parts) == 2:
        for tok in parts[1].split(","):
            tok_s = tok.strip()
            if not tok_s:
                continue
            m = _canon_mac(tok_s)
            if not m:
                return "", [], "invalid anchor MAC %r" % tok_s
            if identity_mac_problem(m):
                continue
            macs.append(m)
        macs = sorted(set(macs))
    return bid, macs, ""


def _anchor_macs_match_live(anchor_macs: set[str], live_macs: set[str]) -> tuple[bool, str]:
    """Verify anchor bound physical NIC MACs against live physical NIC MAC set L."""
    if not anchor_macs:
        return False, "anchor has no bound physical NIC MACs (ID-only anchor refused)"
    if not live_macs:
        return False, "bench reported no physical NIC MACs"
    if not (anchor_macs & live_macs):
        return (
            False,
            "bound physical NIC MAC(s) %s are disjoint from live physical NIC MAC(s) %s (cloned image or moved drive)"
            % (",".join(sorted(anchor_macs)), ",".join(sorted(live_macs))),
        )
    if (anchor_macs - live_macs) and (live_macs - anchor_macs):
        return (
            False,
            "bound physical NIC MAC(s) %s diverge from live physical NIC MAC(s) %s (NIC swap or cloned bench)"
            % (",".join(sorted(anchor_macs)), ",".join(sorted(live_macs))),
        )
    return True, ""


def _anchor_recovery_hint(profile: str) -> str:
    prof = str(profile or "default")
    return (
        "recover with `./cimp --profile %s config --reanchor-bench-id` (if armed/owing) "
        "or `./cimp --profile %s config --init-bench-id` (if idle)"
        % (prof, prof)
    )


_IDENTITY_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_IDENTITY_NIC_LINE_RE = re.compile(
    r"(phys|usb) (\S+) (\S+)(?: (permaddr)(?: wire=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}))?)?"
)


def _identity_markers(nonce: str) -> tuple[str, str, str, str]:
    return tuple("---CIMP_%s-%s---" % (k, nonce) for k in ("ANCHOR_BEGIN", "ANCHOR_END", "MACS_BEGIN", "MACS_END"))


def _nic_replacement_hint(profile: str) -> str:
    prof = str(profile or "default")
    return (
        "if a NIC of this same bench was replaced, the owner moves the anchor with "
        "`./cimp --profile %s config --reanchor-bench-id` (typed REPLACE NICS %s; needs at least one original NIC "
        "still fitted, see docs/CIMP.md 'NIC replacement')" % (prof, prof)
    )


def _clone_anchor_hint(profile: str, bench_dir: str = "", bench_id: str = "") -> str:
    """Exit for an anchor bound to NICs this bench does not have (a drive cloned or moved from another bench)."""
    prof = str(profile or "default")
    p = os.path.join(str(bench_dir or "/opt/vfi"), "bench_id")
    return (
        "if this is a DIFFERENT physical bench running a drive cloned (or moved) from bench %s: remove %s on THIS "
        "bench only (never on the original bench), then run `./cimp --profile %s config --init-bench-id` with a "
        "profile used only for this bench; if instead every NIC of this same bench was replaced, refit one original "
        "NIC beside the new ones, run `./cimp --profile %s config --reanchor-bench-id`, set bench_mac to a new NIC, "
        "then remove the original NIC, see docs/CIMP.md 'NIC replacement'" % (bench_id or "<id>", p, prof, prof)
    )


def fitted_anchor_macs(live_macs, usb_macs, recorded_macs) -> set[str]:
    """Live non-USB NICs plus every recorded (anchor or cached) USB NIC that is still plugged in."""
    return set(_canon_mac_list(live_macs)) | (set(_canon_mac_list(usb_macs)) & set(_canon_mac_list(recorded_macs)))


def anchor_identity_hint(profile: str, anchor_macs, fitted_macs, bench_dir: str = "", bench_id: str = "") -> str:
    """Clone exit when the anchor shares no NIC with the fitted set, REPLACE NICS exit otherwise."""
    if not (set(_canon_mac_list(anchor_macs)) & set(_canon_mac_list(fitted_macs))):
        return _clone_anchor_hint(profile, bench_dir, bench_id)
    return _nic_replacement_hint(profile)


def usb_anchor_moved_warning(profile: str, anchor_macs, live_macs) -> str:
    prof = str(profile or "default")
    return (
        "WARNING: the bench anchor is bound to USB NIC(s) %s while non-USB NIC(s) %s are now fitted; move the anchor "
        "to the non-USB NICs with `./cimp --profile %s config --reanchor-bench-id` (typed REPLACE NICS %s) while the "
        "USB adapter is still plugged in" % (",".join(_canon_mac_list(anchor_macs)), ",".join(_canon_mac_list(live_macs)),
                                             prof, prof)
    )


def _parse_remote_identity_stdout(stdout: str, nonce: str) -> dict:
    """Parse the remote anchor + physical NIC enumeration output delimited by this call's random nonce markers.

    The anchor file body never knows the nonce, so it cannot forge a delimiter or the NIC block. Each marker must
    appear exactly once and in order, and every NIC line must be exactly 'phys|usb <iface> <mac>'.
    """
    lines = (stdout or "").splitlines()

    def _err(msg: str, live: list[str] | None = None, usb: list[str] | None = None, present: bool = False,
             perm: list[str] | None = None, wire: list[str] | None = None) -> dict:
        return {
            "anchor_present": present, "bench_id": "", "anchor_macs": [],
            "live_macs": list(live or []), "usb_macs": list(usb or []),
            "permaddr_nics": list(perm or []), "wire_macs": list(wire or []), "err": msg,
        }

    if not _IDENTITY_NONCE_RE.fullmatch(str(nonce or "")):
        return _err("internal error: invalid identity nonce")
    a_begin, a_end, m_begin, m_end = _identity_markers(nonce)
    counts = [lines.count(mk) for mk in (a_begin, a_end, m_begin, m_end)]
    if counts == [0, 0, 0, 0]:
        return _err("unrecognized remote bench identity output (no delimiters)")
    if counts != [1, 1, 1, 1]:
        return _err("truncated or duplicated remote bench identity delimiters")
    ia0, ia1, im0, im1 = (lines.index(mk) for mk in (a_begin, a_end, m_begin, m_end))
    if not (ia0 < ia1 < im0 < im1):
        return _err("malformed remote bench identity delimiters")
    a_block = lines[ia0 + 1:ia1]
    m_block = lines[im0 + 1:im1]

    phys_macs: set[str] = set()
    usb_macs: set[str] = set()
    perm_nics: set[str] = set()
    wire_macs: set[str] = set()
    for ln in m_block:
        mm = _IDENTITY_NIC_LINE_RE.fullmatch(ln)
        if not mm:
            return _err("malformed NIC line in remote bench identity output")
        m = _canon_id_mac(mm.group(3))
        if not m:
            continue
        (phys_macs if mm.group(1) == "phys" else usb_macs).add(m)
        if mm.group(4) == "permaddr":
            perm_nics.add("%s=%s" % (mm.group(2), m))
            w = _canon_mac(mm.group(5) or "")
            if w and w != m:
                wire_macs.add(w)
    # Prefer non-USB physical NICs whenever any exist so transient USB NICs never pollute anchors/cache.
    live_macs = sorted(phys_macs) if phys_macs else sorted(usb_macs)
    usb_sorted = sorted(usb_macs)
    perm_sorted = sorted(perm_nics)
    wire_sorted = sorted(wire_macs)

    if not a_block or not a_block[0].startswith("CIMP_ANCHOR_STATE="):
        return _err("malformed remote anchor state", live_macs, usb_sorted, perm=perm_sorted, wire=wire_sorted)
    state = a_block[0].split("=", 1)[1].strip()
    body_lines = a_block[1:]
    if state == "missing" and not body_lines:
        return {
            "anchor_present": False, "bench_id": "", "anchor_macs": [],
            "live_macs": live_macs, "usb_macs": usb_sorted,
            "permaddr_nics": perm_sorted, "wire_macs": wire_sorted, "err": "",
        }
    if state == "unreadable" or any(ln.strip() == "CIMP_ANCHOR_READ_ERR" for ln in body_lines):
        return _err("anchor file unreadable or not a regular file", live_macs, usb_sorted, present=True, perm=perm_sorted, wire=wire_sorted)
    if state != "present":
        return _err("malformed remote anchor state", live_macs, usb_sorted, perm=perm_sorted, wire=wire_sorted)
    non_empty = [ln.strip() for ln in body_lines if ln.strip()]
    if not non_empty:
        return _err("anchor file is empty", live_macs, usb_sorted, present=True, perm=perm_sorted, wire=wire_sorted)
    if len(non_empty) > 1:
        return _err("garbled multiline anchor file (%d lines)" % len(non_empty), live_macs, usb_sorted, present=True, perm=perm_sorted, wire=wire_sorted)
    remote_id, anchor_macs, parse_err = _parse_anchor_line(non_empty[0])
    if parse_err:
        return _err(parse_err, live_macs, usb_sorted, present=True, perm=perm_sorted, wire=wire_sorted)
    return {
        "anchor_present": True, "bench_id": remote_id, "anchor_macs": anchor_macs,
        "live_macs": live_macs, "usb_macs": usb_sorted,
        "permaddr_nics": perm_sorted, "wire_macs": wire_sorted, "err": "",
    }


def _build_remote_identity_probe_cmd(eff: dict, nonce: str) -> tuple[str, str]:
    """Build the read-only remote anchor + permanent physical NIC probe shell command."""
    bench_dir = str((eff or {}).get("bench_dir") or "/opt/vfi").strip()
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", bench_dir):
        return "", "unsafe bench_dir %r" % bench_dir
    remote_p = os.path.join(bench_dir, "bench_id")
    q_remote = "'" + remote_p.replace("'", "'\\''") + "'"
    cmd = (
        "CIMP_N=%s; P=%s; "
        "printf -- '---CIMP_ANCHOR_BEGIN-%%s---\\n' \"$CIMP_N\"; "
        "if [ -e \"$P\" ] || [ -L \"$P\" ]; then "
        "  if [ -f \"$P\" ] && [ -r \"$P\" ]; then "
        "    printf 'CIMP_ANCHOR_STATE=present\\n'; cat \"$P\" || printf '\\nCIMP_ANCHOR_READ_ERR\\n'; printf '\\n'; "
        "  else printf 'CIMP_ANCHOR_STATE=unreadable\\n'; fi; "
        "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
        "printf -- '---CIMP_ANCHOR_END-%%s---\\n' \"$CIMP_N\"; "
        "printf -- '---CIMP_MACS_BEGIN-%%s---\\n' \"$CIMP_N\"; "
        "IP_BIN=\"$(command -v ip 2>/dev/null || ([ -x /usr/sbin/ip ] && echo /usr/sbin/ip) || ([ -x /sbin/ip ] && echo /sbin/ip) || true)\"; "
        "ETH_BIN=\"$(command -v ethtool 2>/dev/null || ([ -x /usr/sbin/ethtool ] && echo /usr/sbin/ethtool) || ([ -x /sbin/ethtool ] && echo /sbin/ethtool) || true)\"; "
        "for d in /sys/class/net/*; do "
        "  [ -d \"$d\" ] || continue; i=\"${d##*/}\"; [ \"$i\" = 'lo' ] && continue; "
        "  case \"$i\" in -*) continue ;; esac; "
        "  [ -e \"$d/device\" ] || continue; "
        "  src=''; "
        "  t=\"$(cat \"$d/addr_assign_type\" 2>/dev/null || true)\"; "
        "  if [ \"$t\" = '0' ]; then m=\"$(cat \"$d/address\" 2>/dev/null || true)\"; "
        "  elif [ -r \"$d/bonding_slave/perm_hwaddr\" ]; then m=\"$(cat \"$d/bonding_slave/perm_hwaddr\" 2>/dev/null || true)\"; "
        "  else "
        "    m=''; "
        "    if [ -n \"$IP_BIN\" ]; then "
        "      m=\"$(\"$IP_BIN\" -o link show dev \"$i\" 2>/dev/null | awk '{for(k=1;k<NF;k++) if($k==\"permaddr\"){v=$(k+1); sub(/\\\\$/, \"\", v); print v; exit}}' || true)\"; "
        "    fi; "
        "    case \"$m\" in ??:??:??:??:??:??) ;; *) m='' ;; esac; "
        "    if [ -z \"$m\" ] || [ \"$m\" = '00:00:00:00:00:00' ]; then "
        "      m=''; "
        "      if [ -n \"$ETH_BIN\" ]; then "
        "        m=\"$(\"$ETH_BIN\" -P \"$i\" 2>/dev/null | awk 'tolower($1)==\"permanent\" && tolower($2)==\"address:\" {print $3; exit}' || true)\"; "
        "      fi; "
        "      case \"$m\" in ??:??:??:??:??:??) ;; *) m='' ;; esac; "
        "    fi; "
        "    if [ -n \"$m\" ] && [ \"$m\" != '00:00:00:00:00:00' ]; then "
        "      w=\"$(cat \"$d/address\" 2>/dev/null || true)\"; "
        "      case \"$w\" in ??:??:??:??:??:??) ;; *) w='' ;; esac; "
        "      if [ -n \"$w\" ] && [ \"$w\" != '00:00:00:00:00:00' ] && [ \"$w\" != \"$m\" ]; then src=\" permaddr wire=$w\"; else src=' permaddr'; fi; "
        "    else continue; fi; "
        "  fi; [ -n \"$m\" ] || continue; "
        "  devp=\"$(readlink -f \"$d/device\" 2>/dev/null || true)\"; "
        "  case \"$devp\" in */usb*|*/USB*) bus=usb ;; *) bus=phys ;; esac; "
        "  printf '%%s %%s %%s%%s\\n' \"$bus\" \"$i\" \"$m\" \"$src\"; "
        "done; "
        "printf -- '---CIMP_MACS_END-%%s---\\n' \"$CIMP_N\""
    ) % (nonce, q_remote)
    return cmd, ""


def read_remote_bench_anchor(env: dict, batch: list[str], eff: dict,
                             timeout: int = 12, *,
                             usb_out: list | None = None,
                             permaddr_out: list | None = None,
                             wire_out: list | None = None) -> tuple[bool, str, list[str], list[str], str]:
    """Read <bench_dir>/bench_id and physical NIC MACs over SSH (read-only; never touches vfi tools or Pico).

    Returns (ok_ssh, remote_id, anchor_macs, live_macs, err). When usb_out is a list, the present USB NIC MACs
    (dropped from live_macs whenever a non-USB NIC exists) are appended to it. When permaddr_out is a list,
    any accepted NICs whose permanent hardware MAC was read via `ip -o link` permaddr or `ethtool -P` are appended.
    When wire_out is a list, any differing OS-set/cloned wire MACs observed on those NICs are appended (ARP hint only).
    """
    nonce = uuid.uuid4().hex
    cmd, cmd_err = _build_remote_identity_probe_cmd(eff, nonce)
    if cmd_err:
        return False, "", [], [], cmd_err
    ct = max(2, min(6, int(timeout)))
    try:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=%d" % ct] + list(batch or []) + ["cimp-bench", cmd],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "", [], [], "SSH timed out after %ds" % int(timeout)
    except OSError as e:
        return False, "", [], [], "SSH error: %s" % (e.strerror or type(e).__name__)
    if p.returncode != 0:
        raw_err = (p.stderr or p.stdout or "").strip().splitlines()
        short_err = (raw_err[-1][:160] if raw_err else ("ssh rc=%d" % p.returncode))
        return False, "", [], [], short_err

    parsed = _parse_remote_identity_stdout(p.stdout or "", nonce)
    if usb_out is not None:
        usb_out.extend(parsed.get("usb_macs") or [])
    if permaddr_out is not None:
        permaddr_out.extend(parsed.get("permaddr_nics") or [])
    if wire_out is not None:
        wire_out.extend(parsed.get("wire_macs") or [])
    if parsed["err"]:
        return True, "", [], parsed["live_macs"], parsed["err"]
    return True, parsed["bench_id"], parsed["anchor_macs"], parsed["live_macs"], ""


def read_remote_bench_identity(env: dict, batch: list[str], eff: dict, *,
                               timeout: int = 12, backend_fn=None) -> dict:
    """Read live physical NIC MACs and optional bench_id anchor via SSH or injectable backend_fn."""
    if backend_fn is not None:
        try:
            raw = backend_fn(env, batch, eff, timeout=timeout)
        except TypeError:
            raw = backend_fn(env, batch, eff)
        if isinstance(raw, dict):
            return {
                "ok_ssh": bool(raw.get("ok_ssh", True)),
                "anchor_present": bool(raw.get("anchor_present", bool(raw.get("bench_id") or raw.get("anchor_macs")))),
                "bench_id": _canon_bench_id(raw.get("bench_id") or ""),
                "anchor_macs": _canon_mac_list(raw.get("anchor_macs")),
                "live_macs": _canon_mac_list(raw.get("live_macs")),
                "usb_macs": _canon_mac_list(raw.get("usb_macs")),
                "permaddr_nics": list(raw.get("permaddr_nics") or ()),
                "wire_macs": sorted({_canon_mac(m) for m in (raw.get("wire_macs") or ()) if isinstance(m, str) and _canon_mac(m)}),
                "err": str(raw.get("err") or ""),
            }
        ok_ssh, remote_id, anchor_macs, live_macs, err = raw
        return {
            "ok_ssh": bool(ok_ssh),
            "anchor_present": bool(remote_id or anchor_macs),
            "bench_id": _canon_bench_id(remote_id),
            "anchor_macs": _canon_mac_list(anchor_macs),
            "live_macs": _canon_mac_list(live_macs),
            "usb_macs": [],
            "permaddr_nics": [],
            "wire_macs": [],
            "err": str(err or ""),
        }

    usb_found: list[str] = []
    permaddr_found: list[str] = []
    wire_found: list[str] = []
    ok_ssh, remote_id, anchor_macs, live_macs, err = read_remote_bench_anchor(
        env, batch, eff, timeout=timeout, usb_out=usb_found, permaddr_out=permaddr_found, wire_out=wire_found,
    )
    return {
        "ok_ssh": bool(ok_ssh),
        "anchor_present": bool(remote_id or anchor_macs or (ok_ssh and err)),
        "bench_id": _canon_bench_id(remote_id),
        "anchor_macs": _canon_mac_list(anchor_macs),
        "live_macs": _canon_mac_list(live_macs),
        "usb_macs": _canon_mac_list(usb_found),
        "permaddr_nics": list(permaddr_found),
        "wire_macs": sorted(set(wire_found)),
        "err": str(err or ""),
    }


def read_remote_bench_id(env: dict, batch: list[str], eff: dict, timeout: int = 12) -> tuple[bool, str]:
    """Read <bench_dir>/bench_id over SSH; returns (True, remote_id_or_empty) or (False, err_detail)."""
    ok_ssh, remote_id, _amacs, _lmacs, err = read_remote_bench_anchor(env, batch, eff, timeout=timeout)
    if not ok_ssh:
        return False, err
    if err:
        return True, err
    return True, remote_id


def sidecar_sync_warning(bs: dict | None) -> str:
    """Owner-facing note when load_burnstate could not rewrite the permanent retired sidecar ('' when it did)."""
    err = str((bs or {}).get("_sidecar_sync_error") or "").strip()
    if not err:
        return ""
    return (
        "the permanent retired-plan sidecar (retired-*.json) was not updated (%s); the merged state still gates this "
        "run, but the retirement is not stored durably yet: let any other cimp session release the bench lock, or fix "
        "the write error (disk space, permissions of the bench-state directory), then rerun; any burnstate load with "
        "the bench lock free (for example `./cimp burnstate show`) writes it" % err
    )


def enforce_bench_gate(cimp_mod, profile: str, eff: dict | None = None, *,
                       allow_cached: bool = False, require_reach: bool = True,
                       action: str = "bench", card_label: str = "",
                       env: dict | None = None, batch: list[str] | None = None,
                       cards: dict | None = None, check_owed: bool = True,
                       check_armed: bool = True, check_verify: bool = True,
                       check_suspect: bool = True, check_replan: bool = True,
                       check_extended: bool = True, check_media_owed: bool = True,
                       plan_sha256: str = "", snapshot_sha256: str = "",
                       snapshot_path: str = "", die_id_sha256: str = "",
                       allow_fresh_replan: bool = False,
                       allow_partial_pending_plan_sha: str = "",
                       backend_fn=None) -> dict:
    """Unified fail-closed physical-NIC identity, anchor, anti-split, extended-state, and owed-state gate.

    Raises BenchIdentityConflictError when another configured profile or owing burnstate splits the same
    physical bench across disjoint NICs or conflicting bench_id/mac_set bindings.
    Returns dict {'ok': bool, 'error': str, 'live_macs': list[str], 'anchor_id': str,
                  'anchor_macs': list[str], 'from_cache': bool, 'eff_live': dict}.
    """
    prof = str(profile or "default")
    if eff is None or cards is None:
        try:
            r_eff, _r_src, r_cards = cimp_mod.resolve(prof)
            if eff is None:
                eff = r_eff
            if cards is None:
                cards = r_cards
        except (SystemExit, Exception):
            eff = eff if isinstance(eff, dict) else {}
            cards = cards if isinstance(cards, dict) else {}

    def _fail(msg: str, *, lmacs: list[str] | None = None, aid: str = "", amacs: list[str] | None = None,
              from_cache: bool = False) -> dict:
        return {
            "ok": False,
            "error": msg,
            "live_macs": list(lmacs or []),
            "anchor_id": aid,
            "anchor_macs": list(amacs or []),
            "from_cache": from_cache,
            "eff_live": dict(eff or {}),
        }

    # Cached physical NICs serve ONLY the offline cold-cycle pre-gate; every other action reads the bench live.
    if allow_cached and action != "cycle":
        return _fail(
            "REFUSED: cached physical NIC identity is only accepted for the offline cold-cycle pre-gate, never for %r; "
            "rerun once the bench answers SSH so its live physical NICs are read" % action
        )

    # 1. Require explicit configured bench identity on this profile.
    ok_id, id_msg = require_bench_identity(cimp_mod, prof, cfg=eff)
    if not ok_id:
        return _fail(id_msg)

    # 2. Refuse all bench actions while any configured profile without identity or legacy file owes state.
    ok_unid, unid_msg = check_unidentified_owed_records(cimp_mod, profile=prof)
    if not ok_unid:
        return _fail(unid_msg)

    ident = _bench_identity(cimp_mod, prof, cfg=eff)
    local_id = ident.get("bench_id") or ""
    local_macs = set(ident.get("mac_set") or ())
    anchored_flag = bool((eff or {}).get("bench_id_anchored"))
    bench_dir = str((eff or {}).get("bench_dir") or "/opt/vfi").strip()

    cache = load_anchor_cache(cimp_mod, prof)
    if cache.get("_corrupt"):
        return _fail("REFUSED: anchor-cache.json is corrupt (%s); inspect before continuing" % cache["_corrupt"])

    if (env is None or batch is None) and backend_fn is None:
        try:
            _g, r_env, r_batch = _bench_env(cimp_mod, prof, eff, cards)
            if env is None:
                env = r_env
            if batch is None:
                batch = r_batch
        except SystemExit as e:
            return _fail("REFUSED: could not prepare bench SSH environment (%s)" % e)

    # 3. Read live physical NIC MAC set L and anchor via SSH (or injectable backend_fn).
    id_res = read_remote_bench_identity(
        env or {}, list(batch or []), eff,
        timeout=12 if require_reach else 4,
        backend_fn=backend_fn,
    )
    from_cache = False
    remote_id = ""
    anchor_macs: list[str] = []
    live_set: set[str] = set()
    # present_set = every present NIC (non-USB physical AND USB); live_set stays the non-USB-preferred set that the
    # anchor and anchor-cache clone checks bind to.
    present_set: set[str] = set()
    usb_warning = ""

    if id_res["ok_ssh"]:
        if id_res["err"]:
            return _fail(
                "REFUSED: invalid remote bench_id in %s/bench_id (%s); %s"
                % (bench_dir, id_res["err"], _anchor_recovery_hint(prof))
            )
        live_set = set(id_res["live_macs"])
        if not live_set:
            return _fail(
                "REFUSED: bench reported no physical NIC MACs (cannot verify physical machine identity for %s)"
                % action
            )
        usb_seen = set(_canon_mac_list(id_res.get("usb_macs")))
        present_set = live_set | usb_seen
        if usb_seen and live_set <= usb_seen:
            usb_warning = usb_only_identity_warning(sorted(live_set))
        remote_id = id_res["bench_id"]
        anchor_macs = list(id_res["anchor_macs"])
        prior_ids = _anchor_cache_prior_ids(cache, prof, live_set, local_macs)

        if id_res["anchor_present"] or remote_id:
            if not remote_id or not anchor_macs:
                return _fail(
                    "REFUSED: remote anchor %s/bench_id (%r) is ID-only (no bound physical NIC MACs); %s"
                    % (bench_dir, remote_id or "invalid", _anchor_recovery_hint(prof)),
                    lmacs=sorted(live_set),
                )
            # A recorded USB NIC that is still plugged in counts as fitted (USB-only bench that gained a non-USB NIC).
            fitted_a = fitted_anchor_macs(live_set, usb_seen, anchor_macs)
            ok_am, why_am = _anchor_macs_match_live(set(anchor_macs), fitted_a)
            if not ok_am:
                return _fail(
                    "REFUSED: remote anchor %s/bench_id (%r) failed physical NIC verification: %s; %s"
                    % (bench_dir, remote_id, why_am,
                       anchor_identity_hint(prof, anchor_macs, fitted_a, bench_dir, remote_id)),
                    lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs,
                )
            if (set(anchor_macs) - live_set) & usb_seen:
                usb_warning = usb_anchor_moved_warning(prof, sorted(set(anchor_macs) & usb_seen), sorted(live_set))
            ok_cl, why_cl = _check_anchor_cache_clone(cache, remote_id, live_set, usb_seen)
            if not ok_cl:
                return _fail("%s; %s" % (why_cl, _nic_replacement_hint(prof)),
                             lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs)
            if not local_id:
                # One profile per physical bench comes first: pinning a duplicate profile's bench_id would only bind it
                # further into a bench another profile already runs.
                one_detail, one_profs = one_profile_per_bench_conflict(cimp_mod, prof, eff, present_set,
                                                                       remote_id=remote_id)
                if one_detail:
                    raise BenchIdentityConflictError(one_detail, profiles=one_profs, profile=prof)
                return _fail(
                    "REFUSED: bench reports anchor bench_id %r (%s/bench_id), but profile %r has no bench_id set; "
                    "if another profile already runs this bench, do NOT pin: use that profile; otherwise pin it with "
                    "`./cimp --profile %s config --set bench_id=%s` (or `--init-bench-id`)"
                    % (remote_id, bench_dir, prof, prof, remote_id),
                    lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs,
                )
            if local_id != remote_id:
                return _fail(
                    "REFUSED: bench_id mismatch: profile %r expects %r but bench reports %r (%s/bench_id)"
                    % (prof, local_id, remote_id, bench_dir),
                    lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs,
                )
        else:
            if local_id:
                return _fail(
                    "REFUSED: profile %r expects bench_id %r, but %s/bench_id is missing on bench; %s"
                    % (prof, local_id, bench_dir, _anchor_recovery_hint(prof)),
                    lmacs=sorted(live_set),
                )
            if anchored_flag or prior_ids:
                return _fail(
                    "REFUSED: bench was previously anchored (bench_id=%r), but %s/bench_id is missing on bench; %s"
                    % (prior_ids[0] if prior_ids else "anchored", bench_dir, _anchor_recovery_hint(prof)),
                    lmacs=sorted(live_set),
                )

        # 4. Verify config MAC expectation intersects the present NIC set (non-USB physical and USB).
        if local_macs and not (local_macs & present_set):
            return _fail(
                "REFUSED: bench live physical NIC MAC(s) (%s) do not match profile %r configured MAC(s) (%s); if "
                "bench_mac is mistyped, fix it with `./cimp --profile %s config --set bench_mac=<mac>` (<mac>: one of "
                "the live physical NICs above) and check it with `./cimp --profile %s config --test`; if a NIC was replaced, "
                "see REPLACE NICS in docs/CIMP.md 'NIC replacement'"
                % (",".join(sorted(present_set)), prof, ",".join(sorted(local_macs)), prof, prof),
                lmacs=sorted(present_set), aid=remote_id, amacs=anchor_macs,
            )
    else:
        if not allow_cached:
            return _fail("REFUSED: could not read remote bench_id over SSH (%s)" % (id_res["err"] or "unreachable"))
        # Cached physical MACs allowed ONLY when allow_cached=True (offline/hung cold IPMI cycle).
        from_cache = True
        prof_rec = (cache.get("profiles") or {}).get(prof)
        cached_live: list[str] = []
        cached_usb: list[str] = []
        cached_id = ""
        cached_amacs: list[str] = []
        if isinstance(prof_rec, dict):
            cl = _canon_mac_list(prof_rec.get("live_macs") or prof_rec.get("nic_macs"))
            cu = _canon_mac_list(prof_rec.get("usb_macs"))
            if cl and (not local_macs or bool((set(cl) | set(cu)) & local_macs)):
                cached_live = cl
                cached_usb = cu
                cached_id = _canon_bench_id(prof_rec.get("bench_id") or "")
                cached_amacs = _canon_mac_list(prof_rec.get("anchor_macs"))
        if not cached_live:
            for m in sorted(local_macs):
                mrec = (cache.get("macs") or {}).get(m)
                if isinstance(mrec, dict) and not mrec.get("superseded"):
                    cl = _canon_mac_list(mrec.get("live_macs") or mrec.get("nic_macs"))
                    if cl and m in cl:
                        cached_live = cl
                        cached_id = _canon_bench_id(mrec.get("bench_id") or "")
                        cached_amacs = _canon_mac_list(mrec.get("anchor_macs"))
                        break
        if cached_live:
            live_set = set(cached_live)
            present_set = live_set | set(cached_usb)
            remote_id = cached_id
            anchor_macs = cached_amacs
        else:
            # Configured MACs are expectations, never a stand-in for the live NICs: without a cached entry, refuse.
            return _fail(
                "REFUSED: could not read remote bench_id over SSH (%s) and no cached physical NIC identity is available "
                "for profile %r; power the bench fully off and on by hand (BMC/IPMI console or the power switch) until "
                "SSH answers, then rerun `./cimp --profile %s cycle` (Stage 7 [C]): a reachable bench is cycled on the "
                "live NIC gate, and the armed marker clears only after that verified cold cycle"
                % (id_res["err"] or "unreachable", prof, prof),
                from_cache=True,
            )
        if local_macs and not (local_macs & present_set):
            return _fail(
                "REFUSED: cached physical NIC MAC(s) (%s) do not match profile %r configured MAC(s) (%s)"
                % (",".join(sorted(present_set)), prof, ",".join(sorted(local_macs))),
                lmacs=sorted(present_set), aid=remote_id, amacs=anchor_macs, from_cache=True,
            )
        if local_id and remote_id and local_id != remote_id:
            return _fail(
                "REFUSED: cached bench_id %r mismatches profile %r bench_id %r" % (remote_id, prof, local_id),
                lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=True,
            )

    # 4b. One profile per physical bench: refuse while any OTHER configured profile (or an env identity override of
    # this profile's configured identity) targets a NIC present on this bench or this bench's anchor bench_id.
    one_detail, one_profs = one_profile_per_bench_conflict(cimp_mod, prof, eff, present_set, remote_id=remote_id)
    if one_detail:
        raise BenchIdentityConflictError(one_detail, profiles=one_profs, profile=prof)
    phys_set = set(live_set)
    # Every owing record whose NIC stamp intersects ANY present NIC (USB included) is unioned from here on.
    live_set = set(present_set)

    # 5. Anti-split multi-NIC check: scan all configured profiles and owing burnstate files against L.
    cfg_profiles = _load_config_profiles(cimp_mod)
    split_conflicts: list[str] = []
    split_profs: list[str] = []
    split_files: list[str] = []
    for other_name, other_cfg in sorted(cfg_profiles.items()):
        if other_name == prof or not isinstance(other_cfg, dict):
            continue
        oi = _identity_from_dict(other_cfg)
        o_macs = set(oi.get("mac_set") or ())
        o_cached_rec = (cache.get("profiles") or {}).get(other_name)
        o_cached_macs = (
            set(_canon_mac_list(o_cached_rec.get("live_macs") or o_cached_rec.get("nic_macs")))
            if isinstance(o_cached_rec, dict) else set()
        )
        if remote_id and oi.get("bench_id") == remote_id:
            if o_macs and not (o_macs & live_set):
                split_conflicts.append(
                    "bench_id %r conflicts with profile %r (bound to disjoint MAC(s) %s vs live physical NICs %s)"
                    % (remote_id, other_name, ",".join(sorted(o_macs)), ",".join(sorted(live_set)))
                )
                split_profs.append(other_name)
                continue
            if not o_macs and o_cached_macs and not (o_cached_macs & live_set):
                split_conflicts.append(
                    "bench_id %r conflicts with profile %r (cached on disjoint MAC(s) %s vs live physical NICs %s)"
                    % (remote_id, other_name, ",".join(sorted(o_cached_macs)), ",".join(sorted(live_set)))
                )
                split_profs.append(other_name)
                continue
        o_any_macs = o_macs | o_cached_macs
        if o_any_macs and (o_any_macs & live_set):
            if local_macs and o_macs and not (local_macs & o_macs):
                split_conflicts.append(
                    "profile %r (MACs %s) and profile %r (MACs %s) target different NICs of the same physical bench "
                    "(live physical NICs: %s); %s"
                    % (prof, ",".join(sorted(local_macs)), other_name, ",".join(sorted(o_macs)), ",".join(sorted(live_set)),
                       split_nic_exit(prof, other_name, local_macs))
                )
                split_profs.append(other_name)
            elif _identity_nonempty(oi) and _compare_identities(ident, oi) != "match":
                split_conflicts.append(
                    "profile %r and profile %r target the same physical bench (live physical NICs: %s) with split config identities"
                    % (prof, other_name, ",".join(sorted(live_set)))
                )
                split_profs.append(other_name)

    # Owing bench-state records whose NIC stamps (mac_set or live_macs) intersect ANY present NIC are unioned by
    # load_burnstate below (one profile per bench is enforced above), never treated as a split.
    eq = _resolve_bench_equivalence(cimp_mod, prof, ident, live_macs=sorted(live_set))
    for c in eq["conflicts"]:
        if c not in split_conflicts:
            split_conflicts.append(c)
    for pn in eq["conflict_profiles"]:
        if pn not in split_profs:
            split_profs.append(pn)
    for fp in eq["conflict_files"]:
        if fp not in split_files:
            split_files.append(fp)

    if split_conflicts:
        raise BenchIdentityConflictError(
            "; ".join(split_conflicts), profiles=split_profs, files=split_files, profile=prof,
        )

    # 6. Persist live physical NICs (+ anchor if present) to anchor-cache.json on live SSH pass.
    if not from_cache:
        try:
            record_anchor_cache(
                cimp_mod, prof, remote_id,
                live_macs=sorted(phys_set), anchor_macs=sorted(anchor_macs), mac_set=sorted(local_macs),
                usb_macs=sorted(present_set - phys_set),
                wire_macs=list((id_res or {}).get("wire_macs") or ()),
            )
        except OSError:
            pass
        # Identity verified live with no split: self-attribute this profile's own owing records that carry no NIC
        # MAC stamp (identity-less or bench_id-only from earlier builds) to the live NICs, journaled.
        stamp_own_unstamped_records(cimp_mod, prof, sorted(live_set))

    eff_live = dict(eff or {})
    eff_live["live_macs"] = sorted(live_set)
    if remote_id:
        eff_live["bench_id"] = remote_id

    # 7. Fail closed on extended-branch state (media_functional_owed / partial_pending / media-owed sidecars).
    if check_extended:
        ok_ext, ext_msg = check_no_extended_state(
            cimp_mod, prof, card_label, cfg=eff_live, live_macs=sorted(live_set),
            for_cycle=action in ("cycle", "cycle-post"),
        )
        if not ok_ext:
            return _fail(ext_msg, lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)

    # 8. Owed-state checks using full live physical NIC union.
    if check_owed:
        bs_r = load_burnstate(cimp_mod, prof, card_label, cfg=eff_live, live_macs=sorted(live_set))
        armed_r = (bs_r.get("armed_boot_id") or "").strip()
        if armed_r == "__corrupt__":
            return _fail(_format_corrupt_refusal(bs_r.get("_corrupt_paths")), lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)
        if armed_r == "__unsupported_format__":
            return _fail(_format_unsupported_format_refusal(bs_r.get("unsupported_format"), bs_r.get("_unsupported_paths")), lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)
        if armed_r == "__conflict__":
            raise BenchIdentityConflictError(
                bs_r.get("conflict") or "conflicting bench profiles",
                profiles=bs_r.get("_conflict_profiles"),
                files=bs_r.get("_conflict_files"),
                profile=prof,
            )
        pp_r = _extract_partial_pending_list(bs_r)
        allow_pp_sha = (allow_partial_pending_plan_sha or "").strip().lower()
        pp_blk = [
            pe for pe in pp_r
            if not allow_pp_sha or (pe.get("plan_sha256") or "").strip().lower() != allow_pp_sha
        ]
        if check_armed and pp_blk:
            return _fail(
                "REFUSED: " + format_partial_pending_warning(pp_blk[0]),
                lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache,
            )
        sc_warn = sidecar_sync_warning(bs_r)
        if sc_warn and action in ("burn", "arm-check", "preburn"):
            armed_note = (
                "; also armed/burned on boot %s: cold-cycle via Stage 7 [C] or ./cimp cycle" % armed_r[:12]
                if (check_armed and armed_r) else ""
            )
            return _fail(
                "REFUSED: %s (%s stays refused until it is written)%s" % (sc_warn, action, armed_note),
                lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache,
            )
        if check_armed and armed_r:
            src_note = _format_source_suffix(bs_r.get("_matched_sources"))
            lbl = remote_id or prof
            return _fail(
                "REFUSED: bench %r was armed/burned on boot %s (%s); cold-cycle via Stage 7 [C] or ./cimp cycle first%s"
                % (lbl, armed_r[:12], bs_r.get("reason") or "session", src_note),
                lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache,
            )
        if check_verify:
            ok_v, msg_v = check_verify_not_owed(cimp_mod, prof, card_label, cfg=eff_live, live_macs=sorted(live_set))
            if not ok_v:
                return _fail(msg_v, lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)
        if check_suspect:
            ok_s, msg_s = check_not_suspect(cimp_mod, prof, card_label, cfg=eff_live, live_macs=sorted(live_set))
            if not ok_s:
                return _fail(msg_s, lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)
        if check_media_owed:
            ok_mf, msg_mf = check_media_functional_not_owed(
                cimp_mod, prof, card_label, cfg=eff_live,
                die_id_sha256=die_id_sha256, snapshot_path=snapshot_path, live_macs=sorted(live_set),
            )
            if not ok_mf:
                return _fail(msg_mf, lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)
        if check_replan:
            ok_rp, msg_rp = check_plan_not_abandoned(
                cimp_mod, prof, plan_sha256=plan_sha256, snapshot_sha256=snapshot_sha256,
                snapshot_path=snapshot_path, card_label=card_label, cfg=eff_live,
                allow_fresh_replan=allow_fresh_replan, live_macs=sorted(live_set),
            )
            if not ok_rp:
                return _fail(msg_rp, lmacs=sorted(live_set), aid=remote_id, amacs=anchor_macs, from_cache=from_cache)

    return {
        "ok": True,
        "error": "",
        "live_macs": sorted(live_set),
        "anchor_id": remote_id,
        "anchor_macs": sorted(anchor_macs),
        "from_cache": from_cache,
        "eff_live": eff_live,
        "warning": usb_warning,
    }


_ENV_IDENTITY_KEYS = ("bench_mac", "wol_mac", "bench_id")


def usb_only_identity_warning(usb_macs) -> str:
    return (
        "WARNING: this bench's only Ethernet NIC(s) are USB (%s): its identity and anchor are bound to a removable "
        "adapter; keep that adapter on this bench (moving it, or a cloned drive with it, moves the identity) or add a "
        "non-USB NIC and re-anchor" % ",".join(_canon_mac_list(usb_macs))
    )


def one_profile_per_bench_conflict(cimp_mod, profile: str, eff: dict | None, present_macs,
                                   *, remote_id: str = "") -> tuple[str, list[str]]:
    """Return a refusal when another configured profile (or an env override) also targets this physical bench.

    One profile per physical bench: any OTHER configured profile whose bench_mac / wol_mac / mac_set names a NIC that is
    present on this bench (non-USB physical or USB), or whose bench_id equals this bench's anchor bench_id, is refused,
    as is a CIMP_BENCH_MAC / CIMP_WOL_MAC / CIMP_BENCH_ID override that replaces this profile's configured identity
    while that configured identity also names this bench. Returns (detail, other_profiles); detail is "" when the
    bench has exactly one profile.
    """
    prof = str(profile or "default")
    present = set(_canon_mac_list(present_macs))
    rid = _canon_bench_id(remote_id)
    if not present and not rid:
        return "", []
    cfg_profiles = _load_config_profiles(cimp_mod)
    others: list[str] = []
    names: list[str] = []
    for name, pcfg in sorted(cfg_profiles.items()):
        if name == prof or not isinstance(pcfg, dict):
            continue
        oi = _identity_from_dict(pcfg)
        o_macs = set(oi.get("mac_set") or ())
        hit_macs = sorted(o_macs & present)
        if hit_macs:
            others.append("profile %r (MAC %s)" % (name, ",".join(hit_macs)))
            names.append(name)
        elif rid and oi.get("bench_id") == rid:
            others.append("profile %r (bench_id %s)" % (name, rid))
            names.append(name)
    env_note = ""
    env_keys = [k for k in _ENV_IDENTITY_KEYS if str(os.environ.get("CIMP_" + k.upper()) or "").strip()]
    own_cfg = cfg_profiles.get(prof) if isinstance(cfg_profiles.get(prof), dict) else {}
    if env_keys and own_cfg:
        fi = _identity_from_dict(own_cfg)
        ei = _identity_from_dict(eff or {})
        if _identity_nonempty(fi) and (
            set(fi.get("mac_set") or ()) != set(ei.get("mac_set") or ()) or fi.get("bench_id") != ei.get("bench_id")
        ):
            f_hit = sorted(set(fi.get("mac_set") or ()) & present)
            if f_hit or (rid and fi.get("bench_id") == rid):
                env_note = (
                    "%s overrides profile %r's configured identity (%s), which also names this bench; "
                    "unset the override or store the identity in the profile"
                    % ("/".join("CIMP_" + k.upper() for k in env_keys), prof,
                       ",".join(f_hit) or fi.get("bench_id") or "")
                )
    if not others and not env_note:
        return "", []
    parts: list[str] = []
    if others:
        first = names[0]
        parts.append(
            "%s also target%s this physical bench (present NICs %s), which profile %r is running; keep one profile "
            "per bench: either run this bench as profile %r and stop using %r, or clear %r's identity with "
            "`./cimp --profile %s config --unset bench_mac --unset wol_mac --unset bench_id` (state it owes stays "
            "enforced here through its NIC stamps; a later refusal naming unstamped records is cleared with owner-only "
            "`./cimp burnstate rebind --profile %s`) and point it at its own bench only once nothing is owed here"
            % (", ".join(others), "s" if len(others) == 1 else "", ",".join(sorted(present)) or "none", prof,
               first, prof, first, first, prof)
        )
    if env_note:
        parts.append(env_note)
    return "%s: %s" % (ONE_PROFILE_PHRASE, "; ".join(parts)), names


def stamp_own_unstamped_records(cimp_mod, profile: str, live_macs) -> list[str]:
    """After a successful live gate, stamp this profile's own owing records that carry no NIC MAC with the live NICs.

    Own records are the profile-dir burnstate files and bench-state files whose source_profile is this profile. The
    write runs under a non-blocking bench lock (skipped, and retried at the next gate, when the lock is busy) and is
    journaled. Returns the stamped paths.
    """
    prof = str(profile or "default")
    lm = _canon_mac_list(live_macs)
    if not lm:
        return []
    try:
        if cimp_mod.config_path() == os.devnull:
            return []
    except Exception:
        pass

    def _unstamped(raw) -> bool:
        return isinstance(raw, dict) and not _identity_from_dict(raw).get("mac_set") and not _extract_live_macs(raw)

    def _collect() -> list[tuple[str, dict]]:
        out: list[tuple[str, dict]] = []
        pdir = cimp_mod.profile_dir(prof)
        cands: list[str] = []
        for fn in ("bench-burnstate.json", "burnstate.json", "burnstate.media-owed.json"):
            fp = os.path.join(pdir, fn)
            if os.path.isfile(fp) and fp not in cands:
                cands.append(fp)
        for fp in sorted(glob.glob(os.path.join(pdir, "*-burnstate.json"))):
            if not _is_profile_sidecar_file(fp) and fp not in cands:
                cands.append(fp)
        bdir = _bench_state_dir(cimp_mod, prof)
        if bdir and os.path.isdir(bdir):
            for fp in sorted(glob.glob(os.path.join(bdir, "*.json"))):
                if not _is_non_burnstate_shared_file(fp):
                    cands.append(fp)
        for fp in cands:
            try:
                with open(fp, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                continue
            if not _unstamped(raw):
                continue
            if os.path.dirname(os.path.abspath(fp)) != os.path.abspath(pdir):
                if str(raw.get("source_profile") or "").strip() != prof:
                    continue
            if os.path.basename(fp) == "burnstate.media-owed.json":
                if not _extended_sidecar_has_data(fp)[0]:
                    continue
            elif not _record_has_owed_state(raw):
                continue
            out.append((fp, raw))
        return out

    if not _collect():
        return []
    stamped: list[str] = []
    try:
        with bench_locked(cimp_mod, prof, non_blocking=True, live_macs=lm):
            for fp, raw in _collect():
                new = dict(raw)
                new["live_macs"] = list(lm)
                _write_private_bytes(fp, (json.dumps(new, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
                stamped.append(os.path.abspath(fp))
            if stamped:
                append_burnstate_journal(cimp_mod, prof, {
                    "event": "stamp_live_macs",
                    "profile": prof,
                    "paths": stamped,
                    "live_macs": list(lm),
                    "ts": _utc_now_iso(),
                })
    except (SystemExit, OSError, BenchIdentityConflictError):
        return stamped
    return stamped


def check_remote_bench_id_gate(cimp_mod, profile: str, card_label: str, env: dict, batch: list[str],
                               eff: dict, *, plan_sha256: str = "", snapshot_sha256: str = "",
                               snapshot_path: str = "", require_reach: bool = True,
                               check_owed: bool = True, allow_cached: bool = False,
                               backend_fn=None) -> tuple[bool, str]:
    """Fail-closed machine-bound physical-NIC + anchor gate (delegates to enforce_bench_gate)."""
    try:
        res = enforce_bench_gate(
            cimp_mod, profile, eff,
            allow_cached=allow_cached, require_reach=require_reach,
            action="bench", card_label=card_label,
            env=env, batch=batch, check_owed=check_owed,
            plan_sha256=plan_sha256, snapshot_sha256=snapshot_sha256,
            snapshot_path=snapshot_path, backend_fn=backend_fn,
        )
    except BenchIdentityConflictError as e:
        return False, str(e)
    if not res["ok"]:
        return False, res["error"]
    return True, res["anchor_id"]


def check_boot_not_consumed(cimp_mod, profile: str, card_label: str, env: dict, batch: list[str],
                            log=print, cfg: dict | None = None, *,
                            live_macs: list[str] | set[str] | tuple[str, ...] | None = None,
                            allow_partial_pending_plan_sha: str = "") -> tuple[bool, str]:
    """Read current bench boot_id and fail closed unless persisted burnstate is clear or explicitly cold-cycled."""
    cur_bid = read_bench_boot_id(env, batch)
    eff_live = _canon_mac_list(live_macs) or _extract_live_macs(cfg)
    bs = load_burnstate(cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live)
    armed_bid = (bs.get("armed_boot_id") or "").strip()
    cycled_bid = (bs.get("cycled_boot_id") or "").strip()
    if armed_bid == "__corrupt__":
        log(_format_corrupt_refusal(bs.get("_corrupt_paths")))
        return False, cur_bid
    if armed_bid == "__unsupported_format__":
        log(_format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths")))
        return False, cur_bid
    if armed_bid == "__conflict__":
        log(_format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile))
        return False, cur_bid
    ok_ext, ext_msg = check_no_extended_state(
        cimp_mod, profile, card_label, cfg=cfg, live_macs=eff_live, bs=bs,
    )
    if not ok_ext:
        log(ext_msg)
        return False, cur_bid
    pp_list = _extract_partial_pending_list(bs)
    allow_pp_sha = (allow_partial_pending_plan_sha or "").strip().lower()
    pp_blk = [
        pe for pe in pp_list
        if not allow_pp_sha or (pe.get("plan_sha256") or "").strip().lower() != allow_pp_sha
    ]
    if pp_blk:
        log("REFUSED: " + format_partial_pending_warning(pp_blk[0]))
        return False, cur_bid
    if armed_bid:
        if cycled_bid and cur_bid and cur_bid == cycled_bid and cur_bid != armed_bid:
            record_cold_cycle(
                cimp_mod, profile, cur_bid, card_label=card_label, cfg=cfg,
                cycled_live_macs=eff_live or None,
            )
            return True, cur_bid
        src_note = _format_source_suffix(bs.get("_matched_sources"))
        if not cur_bid:
            log("REFUSED: persisted burnstate marks boot %s consumed (%s) and bench boot_id could not be read; run Stage 7 [C] or ./cimp cycle to reset it (never delete bench-burnstate.json by hand)%s"
                % (armed_bid[:12], bs.get("reason") or "session", src_note))
        elif cur_bid == armed_bid:
            log("REFUSED: bench boot_id %s already consumed by prior %s; cold-cycle via Stage 7 [C] or ./cimp cycle to reset it (never delete bench-burnstate.json by hand)%s"
                % (cur_bid[:12], bs.get("reason") or "session", src_note))
        else:
            log("REFUSED: bench was armed/burned on boot %s (current %s) without a verified cold power cycle; run Stage 7 [C] or ./cimp cycle to reset it (never delete bench-burnstate.json by hand)%s"
                % (armed_bid[:12], cur_bid[:12], src_note))
        return False, cur_bid
    return True, cur_bid

def _bench_env(cimp_mod, profile: str, eff: dict, cards: dict):
    return cimp_mod.bench_env(profile, eff, cards)


def capture_cold_snapshot(cimp_mod, profile: str, eff: dict, cards: dict, card_label: str = "",
                          bdf: str = "", label: str = "cold", out_path: str = "", outdir: str = ".",
                          ext: bool = False, *, backend_fn=None) -> str:
    """Capture a fresh cold vfi_snap.py --rows [--ext] snapshot on the bench and copy it back with mode 0600 (never overwrites existing files)."""
    card_cfg = cards.get(card_label, {}) if card_label else {}
    bdf_val = (bdf or card_cfg.get("bdf") or "").strip()
    if bdf_val:
        bdf_val = vb.bdf_type(bdf_val)
    if card_label and not re.fullmatch(r"[A-Za-z0-9_]+", card_label):
        raise SystemExit("cimp: invalid card label %r (letters, digits and _ only)" % card_label)
    if out_path:
        target_check = os.path.abspath(os.path.expanduser(out_path))
        if os.path.lexists(target_check):
            raise SystemExit(
                "REFUSED: snapshot output path %s already exists; never overwrite existing snapshot evidence "
                "(omit the path to write a fresh timestamped file, or pass a new path)" % target_check
            )
    bench_dir = eff["bench_dir"]
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", bench_dir or ""):
        raise SystemExit("cimp: unsafe bench_dir %r" % bench_dir)
    bench_py = eff["bench_py"]
    port = eff["pico_port"]
    pico_lock = os.environ.get("VFI_PICO_LOCK") or cardlock.PICO_LOCK_PATH
    remote_snaps = os.path.join(bench_dir, "snaps")
    safe_label = re.sub(r"[^A-Za-z0-9._-]+", "-", label or "cold").strip("-") or "cold"

    import cimp_burn as cb  # lazy import: cimp_burn imports cimp_plan at top level
    pin_msgs: list[str] = []
    if not cb.verify_core_pin(REPO, log=pin_msgs.append):
        raise SystemExit(
            pin_msgs[-1]
            if pin_msgs
            else "REFUSED: the burner core differs from the reviewed build; do not edit tools/burn (see AGENTS.md)"
        )
    ok_id, id_msg = require_bench_identity(cimp_mod, profile, cfg=eff)
    if not ok_id:
        raise SystemExit(id_msg)
    ok_unid, unid_msg = check_unidentified_owed_records(cimp_mod, profile=profile)
    if not ok_unid:
        raise SystemExit(unid_msg)
    cimp_mod.ensure_session_ssh_password(profile, eff)
    try:
        lock_fd = cimp_mod.acquire_controller_lock(profile)
    except BenchIdentityConflictError as e:
        raise SystemExit(str(e))
    try:
        _gen, env, batch = _bench_env(cimp_mod, profile, eff, cards)
        eff_card = card_label or eff.get("card") or ""
        try:
            gate = enforce_bench_gate(
                cimp_mod, profile, eff,
                allow_cached=False, require_reach=True, action="capture",
                card_label=eff_card, env=env, batch=batch, cards=cards,
                check_owed=False, check_extended=True, backend_fn=backend_fn,
            )
        except BenchIdentityConflictError as e:
            raise SystemExit(str(e))
        if not gate["ok"]:
            raise SystemExit(gate["error"])
        eff_live = gate["eff_live"]
        live_macs = gate["live_macs"]

        msgs = []
        ok_bid, cur_bid = check_boot_not_consumed(
            cimp_mod, profile, eff_card, env, batch, log=msgs.append, cfg=eff_live, live_macs=live_macs,
        )
        if not ok_bid:
            raise SystemExit(msgs[-1] if msgs else "REFUSED: bench boot_id already consumed; cold-cycle before continuing")
        target = _capture_cold_snapshot_locked(
            cimp_mod, env, batch, bdf_val, bench_dir, bench_py, port, remote_snaps, safe_label,
            pico_lock, out_path, outdir, ext=bool(ext),
        )
        if cur_bid:
            try:
                snap_obj, _ssha, _sraw = fc.load_json_sha(target)
                snap_loaded = fc.load_snapshot(snap_obj, require_cold=True)
                if snap_loaded["regs"].get("DSOV") == 1:
                    record_fresh_cold_capture(
                        cimp_mod, profile, snap_path=target, boot_id=cur_bid, dsov=1,
                        card_label=eff_card, cfg=eff_live, live_macs=live_macs,
                    )
            except (OSError, ValueError):
                pass
        return target
    finally:
        os.close(lock_fd)


def _capture_cold_snapshot_locked(cimp_mod, env, batch, bdf_val, bench_dir, bench_py, port,
                                  remote_snaps, safe_label, pico_lock, out_path, outdir,
                                  ext: bool = False) -> str:
    import cimp_burn as cb  # lazy import: cimp_burn imports cimp_plan at top level
    q = cimp_mod.shell_q
    stage_root = cb._stage_root(bench_dir)
    staged = [
        ("tools/vfi_snap.py", os.path.join(REPO, "tools", "vfi_snap.py"), os.path.join(stage_root, "vfi_snap.py")),
        ("tools/vfi_common.py", os.path.join(REPO, "tools", "vfi_common.py"), os.path.join(stage_root, "vfi_common.py")),
        ("tools/cardlock.py", os.path.join(REPO, "tools", "cardlock.py"), os.path.join(stage_root, "cardlock.py")),
    ]
    bad_local: list[str] = []
    for rel, lpath, _rpath in staged:
        want = cb.FROZEN_CORE_SHA256.get(rel)
        try:
            got = fc.sha256_file(lpath).lower()
        except OSError:
            bad_local.append("%s (missing)" % rel)
            continue
        if not want or got != want:
            bad_local.append(rel)
    if bad_local:
        raise SystemExit(
            "REFUSED: the burner core differs from the reviewed build; do not edit tools/burn (see AGENTS.md) [%s]"
            % ", ".join(bad_local)
        )
    rc = subprocess.run(["ssh"] + batch + ["cimp-bench", "mkdir -p %s %s" % (q(stage_root), q(remote_snaps))],
                        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if rc.returncode != 0:
        raise SystemExit("cimp: ssh mkdir on bench failed: %s" % (rc.stderr or rc.stdout).strip())
    scp_cmd = ["scp", "-q"] + [lpath for _, lpath, _ in staged] + ["cimp-bench:%s/" % stage_root]
    rc = subprocess.run(scp_cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if rc.returncode != 0:
        raise SystemExit("cimp: scp of vfi_snap tools failed: %s" % (rc.stderr or rc.stdout).strip())

    sha_cmd = "sha256sum %s 2>/dev/null || true" % " ".join(q(rpath) for _, _, rpath in staged)
    p_sha = subprocess.run(["ssh"] + batch + ["cimp-bench", sha_cmd],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if p_sha.returncode != 0:
        raise SystemExit("cimp: ssh sha256sum on bench failed: %s" % (p_sha.stderr or p_sha.stdout).strip())
    remote_shas = cb._parse_sha256sum(p_sha.stdout)
    bad_remote = [rpath for rel, _, rpath in staged if remote_shas.get(rpath) != cb.FROZEN_CORE_SHA256.get(rel)]
    if bad_remote:
        raise SystemExit("REFUSED: bench snapshot tool SHA-256 mismatch after staging: %s" % ", ".join(bad_remote))

    sha_entries = " ".join(q("%s  %s" % (cb.FROZEN_CORE_SHA256[rel], rpath)) for rel, _, rpath in staged)
    sha_guard_line = (
        "{ for _s in %s; do printf '%%s' \"$_s\"; echo; done; } | sha256sum -c --status - "
        "|| { echo 'REFUSED: staged snapshot tool SHA-256 mismatch on bench before exec' >&2; exit 73; }"
        % sha_entries
    )

    remote_script = r"""set -euo pipefail
BDF=%s; D=%s; PY=%s; PORT=%s; LBL=%s; RDIR=%s; PLOCK=%s
MODS=$(lsmod 2>/dev/null || true)
case "$MODS" in
  nvidia\ *|*$'\n'nvidia\ *) echo "REFUSED: nvidia module is loaded on bench"; exit 3 ;;
  nouveau\ *|*$'\n'nouveau\ *) echo "REFUSED: nouveau module is loaded on bench"; exit 3 ;;
esac
if [ -r /proc/modules ]; then
  if grep -q '^nvidia ' /proc/modules; then echo "REFUSED: nvidia module is loaded on bench"; exit 3; fi
  if grep -q '^nouveau ' /proc/modules; then echo "REFUSED: nouveau module is loaded on bench"; exit 3; fi
fi
if [ -z "$BDF" ]; then
  mapfile -t B < <({ lspci -Dn -d 10de:20c2 2>/dev/null; lspci -Dn -d 10de:20b5 2>/dev/null; } | awk '{print $1}' | sort -u)
  [ ${#B[@]} -eq 1 ] || { echo "REFUSED: expected one 10de:20c2 or 10de:20b5 card, found ${#B[@]}"; exit 3; }
  BDF=${B[0]}
fi
[ -e "/sys/bus/pci/devices/$BDF" ] || { echo "REFUSED: no PCI device $BDF"; exit 3; }
ID="$(cat "/sys/bus/pci/devices/$BDF/vendor" 2>/dev/null):$(cat "/sys/bus/pci/devices/$BDF/device" 2>/dev/null)"
case "$ID" in
  0x10de:0x20c2|0x10de:0x20b5) ;;
  *) echo "REFUSED: $BDF is $ID, not 10de:20c2 or 10de:20b5"; exit 3 ;;
esac
_TAINT_F="${CIMP_TEMP_DRIVER_TAINT_FILE:-/run/cimp-temp-driver-tainted.boot_id}"
if [ -L "$_TAINT_F" ]; then
  echo "REFUSED: press [7] then [C] to cold-cycle first (bench boot taint marker is a symlink)."
  exit 3
elif [ -e "$_TAINT_F" ]; then
  _CUR_BID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d "\r\n" || true)"
  _T_BID="$(cat "$_TAINT_F" 2>/dev/null | tr -d "\r\n" || true)"
  if [ -n "$_CUR_BID" ] && [ "$_T_BID" = "$_CUR_BID" ]; then
    echo "REFUSED: press [7] then [C] to cold-cycle first (bench boot tainted by prior --temp-driver nvidia load)."
    exit 3
  fi
fi
DRV=$(basename "$(readlink "/sys/bus/pci/devices/$BDF/driver" 2>/dev/null)" 2>/dev/null || true)
[ -z "$DRV" ] || [ "$DRV" = pci-stub ] || { echo "REFUSED: driver $DRV bound to $BDF"; exit 3; }
if [ -w "/sys/bus/pci/devices/$BDF/power/control" ]; then
  echo on > "/sys/bus/pci/devices/$BDF/power/control" 2>/dev/null || true
fi
if [ -w "/sys/bus/pci/devices/$BDF/enable" ] && [ "$(cat "/sys/bus/pci/devices/$BDF/enable" 2>/dev/null || echo 0)" = "0" ]; then
  echo 1 > "/sys/bus/pci/devices/$BDF/enable" 2>/dev/null || true
fi
if [ $(( 0x$(setpci -s "$BDF" COMMAND) & 2 )) -eq 0 ]; then
  setpci -s "$BDF" COMMAND=0x0002:0x0002
fi
exec 9>>"$PLOCK" || exit 74
flock -n -E 75 9 || exit $?
%s
PRE_OUT=$("$PY" -E -s "$D/vfi_snap.py" --bdf "$BDF" --port "$PORT" --label "${LBL}-precheck" --outdir "$RDIR" 2>&1) || { rc=$?; printf '%%s\n' "$PRE_OUT"; exit $rc; }
PRE_SAVED=$(printf '%%s\n' "$PRE_OUT" | awk '/saved .* \(0600/{print $2}' | tail -1 || true)
DSOV_VAL=$(printf '%%s\n' "$PRE_OUT" | awk '{for(i=1;i<=NF;i++) if ($i ~ /^DSOV=/) {sub(/^DSOV=/,"",$i); sub(/[^0-9a-fA-FxX].*/,"",$i); print $i; exit}}' || true)
if [ -n "$PRE_SAVED" ]; then rm -f "$PRE_SAVED"; fi
if ! printf '%%s' "$DSOV_VAL" | grep -Eq '^(0[xX]0*1|0*1)$'; then
  printf '%%s\n' "$PRE_OUT"
  echo "REFUSED: DSOV=${DSOV_VAL:-unread}, cold-cycle first (cannot run --rows inside a glitch window)"
  exit 1
fi
OUT=$("$PY" -E -s "$D/vfi_snap.py" --bdf "$BDF" --port "$PORT" --rows%s --label "$LBL" --outdir "$RDIR" 2>&1) || { rc=$?; printf '%%s\n' "$OUT"; exit $rc; }
printf '%%s\n' "$OUT"
SAVED=$(printf '%%s\n' "$OUT" | awk '/saved .* \(0600/{print $2}' | tail -1)
[ -n "$SAVED" ] && [ -f "$SAVED" ] || { echo "REFUSED: vfi_snap did not report a saved file"; exit 1; }
echo "CIMP_SNAP_REMOTE=$SAVED"
""" % (q(bdf_val), q(stage_root), q(bench_py), q(port), q(safe_label), q(remote_snaps), q(pico_lock),
       sha_guard_line, " --ext" if ext else "")

    p = subprocess.run(["ssh"] + batch + ["cimp-bench", "bash -s"], input=remote_script,
                       env=env, capture_output=True, text=True, timeout=180)
    if p.returncode != 0:
        if p.returncode == 75:
            raise SystemExit("REFUSED: Pico lock busy (%s is held by another Pico tool or hunt)" % pico_lock)
        if p.returncode == 73:
            raise SystemExit("REFUSED: staged snapshot tool SHA-256 mismatch on bench before exec (rc 73)")
        if p.returncode in range(64, 79) or p.returncode == 127:
            raise SystemExit("REFUSED: bench Pico lock command failed (flock rc=%d on %s)" % (p.returncode, pico_lock))
        msg = (p.stdout + "\n" + p.stderr).strip()
        raise SystemExit("cimp: cold snapshot capture failed (rc %d):\n%s" % (p.returncode, msg))
    remote_path = None
    for ln in p.stdout.splitlines():
        if ln.startswith("CIMP_SNAP_REMOTE="):
            remote_path = ln.split("=", 1)[1].strip()
        else:
            print(ln)
    if not remote_path:
        raise SystemExit("cimp: bench did not report the saved snapshot path")

    base_target = out_path or os.path.join(outdir or ".", os.path.basename(remote_path))
    target = os.path.abspath(os.path.expanduser(base_target))
    if out_path and os.path.lexists(target):
        raise SystemExit(
            "REFUSED: snapshot output path %s already exists; never overwrite existing snapshot evidence "
            "(omit the path to write a fresh timestamped file, or pass a new path)" % target
        )
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(target), prefix=".cimp-snap-", delete=False) as tf:
        tmp_path = tf.name
    try:
        os.chmod(tmp_path, 0o600)
        rc = subprocess.run(["scp", "-q", "cimp-bench:%s" % remote_path, tmp_path],
                            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if rc.returncode != 0:
            raise SystemExit("cimp: scp of snapshot failed: %s" % (rc.stderr or rc.stdout).strip())
        os.chmod(tmp_path, 0o600)
        try:
            with open(tmp_path, "r", encoding="utf-8") as _sf:
                _snap_chk = json.load(_sf)
            _pg = _snap_chk.get("per_gpc") if isinstance(_snap_chk, dict) else None
            _ro = _pg.get("reconfig_override") if isinstance(_pg, dict) else None
            if isinstance(_ro, list):
                _dirty_ro = [str(v) for v in _ro if int(str(v), 0) != 0]
                if _dirty_ro:
                    try:
                        os.replace(tmp_path, target + ".dirty-post-driver")
                    except OSError:
                        pass
                    raise SystemExit(
                        "REFUSED: press [7] then [C] to cold-cycle first (post-nvidia RECONFIG_OVERRIDE=%s shifts SM count)."
                        % _dirty_ro[0]
                    )
        except (OSError, ValueError, TypeError):
            pass
        if out_path:
            try:
                os.link(tmp_path, target)
            except FileExistsError:
                raise SystemExit(
                    "REFUSED: snapshot output path %s already exists; never overwrite existing snapshot evidence "
                    "(omit the path to write a fresh timestamped file, or pass a new path)" % target
                )
            except OSError:
                if os.path.lexists(target):
                    raise SystemExit(
                        "REFUSED: snapshot output path %s already exists; never overwrite existing snapshot evidence "
                        "(omit the path to write a fresh timestamped file, or pass a new path)" % target
                    )
                os.replace(tmp_path, target)
                tmp_path = ""
        else:
            stem, ext = os.path.splitext(target)
            stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
            placed = False
            for attempt in range(100):
                cand = target if attempt == 0 else "%s-%s-%d%s" % (stem, stamp, attempt, ext)
                try:
                    os.link(tmp_path, cand)
                    target = cand
                    placed = True
                    break
                except FileExistsError:
                    continue
                except OSError:
                    if not os.path.lexists(cand):
                        os.replace(tmp_path, cand)
                        target = cand
                        tmp_path = ""
                        placed = True
                        break
            if not placed:
                raise SystemExit("REFUSED: could not allocate a fresh non-existing snapshot path near %s" % target)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            tmp_path = ""
    except BaseException:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    print("cimp: saved cold snapshot to %s (mode 0600; keep it private)" % target)
    return target


def _printed_sm_from_regs(values_hex, status_reg_hex):
    """vfi_snap.py's SM count over the raw snapshot registers (hex strings), same formula as vfi_snap.py."""
    try:
        gst = int(status_reg_hex, 16)
        vals = [int(v, 16) for v in values_hex]
    except (TypeError, ValueError):
        return None
    if len(vals) < fc.TOTAL_GPC:
        return None
    return sum(2 * (8 - bin(vals[i] & 0xFF).count("1"))
               for i in range(fc.TOTAL_GPC) if not (gst >> i) & 1)


def printed_sm_fields(snap_obj):
    """The SM counts vfi_snap.py prints: (sm_status_now, sm_ceiling_nondefective), or (None, None).

    The stored card smc is grepped against the live snapshot line (bootrun.sh), so it must carry the
    printed counts and never the fuse recount (sm_count): the recount counts aliased-zero SMs back
    in and is higher on cards with aliases_zero > 0, which fails the bench identity gate and parks
    the Stage 2 identity dialog. Snapshots that predate the printed keys are recomputed from the
    raw registers with vfi_snap.py's own formula, so the result is what the tool prints.
    """
    def _printed(key, values_key, status_reg_key):
        v = snap_obj.get(key)
        if isinstance(v, int) and not isinstance(v, bool):
            return v
        return _printed_sm_from_regs((snap_obj.get("per_gpc") or {}).get(values_key),
                                     (snap_obj.get("regs") or {}).get(status_reg_key))

    return (_printed("sm_status_now", "tpc_status", "GPC_STATUS"),
            _printed("sm_ceiling_nondefective", "tpc_defective", "GPC_DEFECTIVE"))


def inspect_snapshot(snap_path: str) -> dict:
    """Parse and inspect a cold vfi_snap.py --rows snapshot without ever exposing die IDs or raw rows."""
    snap_obj, snap_sha, snap_raw = fc.load_json_sha(snap_path)
    snap = fc.load_snapshot(snap_obj, require_cold=True)
    rows = snap["rows"]
    blocks, bit5 = fc.replay(rows)
    used = [r for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1) if rows[r]]
    last_used = used[-1] if used else fc.FF_ROW_MIN - 1
    gaps = [r for r in range(fc.FF_ROW_MIN, last_used) if rows[r] == 0] if used else []
    layout_errs = fc.layout_problems(snap)
    fused, defective = fc.card_words(snap)
    current = fc.decode_fields(blocks)

    ceil_fields = dict(current)
    for f in fc.FLOORSWEEP:
        ceil_fields[f.key] = defective[f.defect_key] & ((1 << f.width) - 1)

    sm_now = fc.sm_count(current)
    sm_ceiling = fc.sm_count(ceil_fields)
    per_gpc = []
    for g in range(fc.TOTAL_GPC):
        g_dis = (current["gpc_disable"] >> g) & 1
        g_def = (defective["gpc_defective"] >> g) & 1
        t_dis = current["tpc_gpc%d_disable" % g] & 0xFF
        t_def = defective["tpc_gpc%d_defective" % g] & 0xFF
        now_sm = 0 if g_dis else fc.SM_PER_TPC * (fc.TPC_PER_GPC - bin(t_dis).count("1"))
        ceil_sm = 0 if g_def else fc.SM_PER_TPC * (fc.TPC_PER_GPC - bin(t_def).count("1"))
        per_gpc.append({
            "gpc": g, "disabled_now": bool(g_dis), "defective": bool(g_def),
            "tpc_disable": "%#04x" % t_dis, "tpc_defective": "%#04x" % t_def,
            "sm_now": now_sm, "sm_ceiling": ceil_sm,
        })

    fbp_now = current["fbp_disable"]
    fbp_def = defective["fbp_defective"]
    active_fbp_now = fc.TOTAL_FBP - bin(fbp_now & 0xFFF).count("1")
    active_fbp_ceil = fc.TOTAL_FBP - bin(fbp_def & 0xFFF).count("1")
    gib_now = fc.GIB_PER_FBP * active_fbp_now
    gib_ceil = fc.GIB_PER_FBP * active_fbp_ceil
    pe = fc.pair_expand(fbp_def)
    fbp_pair_ok = all(defective[k] == pe for k in ("fbio_defective", "fbpa_defective", "rop_l2_defective"))
    memory_proven_80g = (active_fbp_ceil == fc.ACTIVE_FBP_PROVEN) and fbp_pair_ok

    pcie_now = {f.key: current[f.key] for f in fc.PCIE}
    compute_changes = any(current[f.key] != (defective[f.defect_key] & ((1 << f.width) - 1))
                          for f in fc.FLOORSWEEP if f.group == "compute")
    memory_changes = any(current[f.key] != (defective[f.defect_key] & ((1 << f.width) - 1))
                         for f in fc.FLOORSWEEP if f.group == "memory")
    pcie_changes = any(v != 0 for v in pcie_now.values())

    replay_mismatches = []
    for f in fc.FLOORSWEEP:
        if fused[f.key] != current[f.key]:
            replay_mismatches.append("%s live=%#x replay=%#x" % (f.name, fused[f.key], current[f.key]))
    for key, (reg, bit) in fc.SNAP_PCIE.items():
        if ((snap["regs"][reg] >> bit) & 1) != current[key]:
            replay_mismatches.append("%s live=%d replay=%d" % (fc.BY_KEY[key].name, (snap["regs"][reg] >> bit) & 1, current[key]))

    snap_sm_now, snap_sm_ceiling = printed_sm_fields(snap_obj)

    return {
        "snap_obj": snap_obj,
        "snap": snap,
        "snap_sha": snap_sha,
        "snap_raw": snap_raw,
        "summary": {
            "sku": "8gb",
            "pci_did": snap.get("pci_did", "0x20c2"),
            "pmc_boot_0": "%#010x" % snap["regs"]["PMC_BOOT_0"],
            "iff_start": snap["regs"]["IFF_RECORD"] & 0x1FF,
            "row_487_blank": rows[fc.FF_ROW_MAX + 1] == 0,
            "bit5_row": bit5,
            "layout_problems": layout_errs,
            "replay_mismatches": replay_mismatches,
            "gpc_disable": "%#010x" % snap["regs"]["GPC_DISABLE"],
            "gpc_defective": "%#010x" % snap["regs"]["GPC_DEFECTIVE"],
            "sm_now": sm_now,
            "sm_ceiling": sm_ceiling,
            "sm_delta": sm_ceiling - sm_now,
            "snap_sm_now": snap_sm_now,
            "snap_sm_ceiling": snap_sm_ceiling,
            "aliases_zero": snap_obj.get("aliases_zero"),
            "per_gpc": per_gpc,
            "fbp_disable": "%#05x" % fbp_now,
            "fbp_defective": "%#05x" % fbp_def,
            "active_fbp_now": active_fbp_now,
            "active_fbp_ceiling": active_fbp_ceil,
            "gib_now": gib_now,
            "gib_ceiling": gib_ceil,
            "fbp_pair_expansion_ok": fbp_pair_ok,
            "memory_proven_80g": memory_proven_80g,
            "pcie_now": pcie_now,
            "ff_used": len(used),
            "ff_last_used": last_used if used else None,
            "ff_next_row": last_used + 1,
            "ff_rows_free": fc.FF_ROW_MAX - last_used,
            "ff_gaps": len(gaps),
            "group_has_changes": {
                "compute": compute_changes,
                "memory": memory_changes,
                "pcie": pcie_changes,
            },
        },
    }


_EXT_REREAD_NOTE = "re-read card with --ext ([E] Stage 1 or vfi_snap.py --rows --ext) to capture live MIG/media/NVLink registers"


def _snapshot_extended_regs_ok(info: dict, group: str) -> tuple[bool, list[str]]:
    """Verify info['snap']['regs'] and row_read_watch include every required live register for an extended group."""
    req = list(_extended_regs().get(group, ()))
    if group in ("sys_pipe", "nvjpg_ofa"):
        for r in _nvlink_regs():
            if r not in req:
                req.append(r)
    if not req:
        return True, []
    snap = info.get("snap") or {}
    regs = snap.get("regs") or {}
    raw_obj = info.get("snap_obj")
    if not isinstance(raw_obj, dict):
        raw_obj = info.get("raw") if isinstance(info.get("raw"), dict) else {}
    watch = raw_obj.get("row_read_watch")
    if not isinstance(watch, (list, tuple, set, frozenset)):
        watch = snap.get("row_read_watch")
    watch_set = set(watch) if isinstance(watch, (list, tuple, set, frozenset)) else set()
    missing = []
    for r in req:
        if r not in regs:
            missing.append(r)
        elif r not in watch_set:
            missing.append("%s (unwatched)" % r)
    return (len(missing) == 0), missing


def inspect_red_fuses(info: dict) -> list[dict]:
    """Decode all 8 Red opt-in groups (FF + one-shot column) from a cold snapshot (read-only, zero die IDs)."""
    s = info["summary"]
    rows = info["snap"]["rows"]
    regs = info["snap"]["regs"]
    blocks, bit5_row = fc.replay(rows)
    b23 = blocks.get((1, 23))
    b37 = blocks.get((2, 37))
    b38 = blocks.get((2, 38))
    b39 = blocks.get((2, 39))
    b78 = blocks.get((2, 78))
    b79 = blocks.get((2, 79))

    def _trunc(desc, raw):
        return {"current": "truncated (bit 5 terminator at row %d)" % bit5_row, "target": desc,
                "has_change": None, "raw_replay": raw, "live_regs_ok": False, "live_regs_note": ""}

    # speed_select (C2/O78 + C2/O79)
    if bit5_row is not None:
        ss_live = _trunc("C2/O78=0x0000 O79&=0xFF00", "bit5@%d" % bit5_row)
    elif b78 is None or b79 is None:
        ss_live = {"current": "no FF record in C2/O78-79", "target": "C2/O78=0x0000 O79&=0xFF00",
                   "has_change": None, "raw_replay": "c2 b78=%s b79=%s" % (b78, b79),
                   "live_regs_ok": False, "live_regs_note": "missing C2/O78 or C2/O79 replay block"}
    else:
        o79_hi = b79 & 0xFF00
        o79_lo = b79 & 0xFF
        already_clr = (b78 == 0 and o79_lo == 0)
        stock_ok = (b78 == 0xDB6D and o79_lo == 0xB6)
        if already_clr:
            cur_s = "CLEARED (O78=0x0000 O79=%#06x)" % b79
            note = ""
        elif stock_ok:
            cur_s = "O78=%#06x O79=%#06x -> 0x0000 / %#06x" % (b78, b79, o79_hi)
            note = ""
        else:
            cur_s = "UNEXPECTED O78=%#06x O79=%#06x" % (b78, b79)
            note = "refused unless O78==0xDB6D and (O79&0xFF)==0xB6"
        ss_live = {
            "current": cur_s,
            "target": "O78=0x0000 O79=%#06x (preserves die upper byte)" % o79_hi,
            "has_change": not already_clr,
            "raw_replay": "c2 b78=%#06x b79=%#06x" % (b78, b79),
            "live_regs_ok": already_clr or stock_ok,
            "live_regs_note": note,
        }

    # reconfig (C1/O24..O28)
    if bit5_row is not None:
        rc_live = _trunc("all C1/O24..28 -> 0x0000", "bit5@%d" % bit5_row)
    else:
        nz = [(blk, blocks.get((1, blk), 0)) for blk in range(24, 29) if blocks.get((1, blk), 0) != 0]
        raw_rc = " ".join("b%d=%#06x" % (blk, blocks.get((1, blk), 0)) for blk in range(24, 29))
        if not nz:
            cur_s = "CLEARED (all C1/O24..28 == 0x0000)"
        else:
            cur_s = "non-zero: " + ", ".join("c1/b%d=%#06x" % (blk, val) for blk, val in nz)
        rc_live = {
            "current": cur_s,
            "target": "%d FF record(s) -> 0x0000" % len(nz),
            "has_change": bool(nz),
            "raw_replay": raw_rc,
            "live_regs_ok": True,
            "live_regs_note": "",
        }

    # nvlink (C1/O23[2:0])
    nvl_ok, _nvl_miss = _snapshot_extended_regs_ok(info, "sys_pipe")
    if bit5_row is not None:
        nvl_live = _trunc("NVLINK_DIS -> 0x0 (bridge+U11)", "bit5@%d" % bit5_row)
    elif b23 is None:
        nvl_live = {"current": "missing C1/O23 block", "target": "NVLINK_DIS -> 0x0",
                    "has_change": None, "raw_replay": "missing c1 b23",
                    "live_regs_ok": False, "live_regs_note": _EXT_REREAD_NOTE}
    else:
        nvl_dis = b23 & 0x7
        nvl_live = {
            "current": "NVLINK_DIS=%#x (%d/3 disabled)" % (nvl_dis, bin(nvl_dis).count("1")),
            "target": "0x0 (preserves SYS_PIPE/OFA in blk 23)",
            "has_change": nvl_dis != 0,
            "raw_replay": "c1 b23=%#06x (bits 0-2)" % b23,
            "live_regs_ok": nvl_ok,
            "live_regs_note": "" if nvl_ok else _EXT_REREAD_NOTE,
        }

    # a100_devid (C2/O37..39)
    if bit5_row is not None:
        dv_live = _trunc("0x20B5 / 0x20F5 (or rollback 0x20C2)", "bit5@%d" % bit5_row)
    elif b37 is None or b38 is None or b39 is None:
        dv_live = {"current": "missing C2/O37..39 blocks", "target": "0x20B5 / 0x20F5",
                   "has_change": None, "raw_replay": "missing c2 b37..39",
                   "live_regs_ok": False, "live_regs_note": "missing DEVID replay blocks"}
    else:
        devida = ((b37 >> 1) & 0x7FFF) | ((b38 & 1) << 15)
        devidb = ((b38 >> 1) & 0x7FFF) | ((b39 & 1) << 15)
        free_rows = s["ff_rows_free"]
        if devida == 0x20B5:
            tgt_s = "0x20C2 rollback (currently 0x20B5; %d free rows)" % free_rows
            has_chg = True
        else:
            tgt_s = "0x20B5 / 0x20F5 (requires A100 preflight; %d free rows, min 12)" % free_rows
            has_chg = devida != 0x20B5
        dv_live = {
            "current": "DEVIDA=%#06x  DEVIDB=%#06x" % (devida, devidb),
            "target": tgt_s,
            "has_change": has_chg,
            "raw_replay": "c2 b37=%#06x b38=%#06x b39=%#06x" % (b37, b38, b39),
            "live_regs_ok": free_rows >= fc.DEVID_MIN_BLANK_ROWS,
            "live_regs_note": "" if free_rows >= fc.DEVID_MIN_BLANK_ROWS else (
                "need >=%d blank FF rows for rollback runway (have %d)" % (fc.DEVID_MIN_BLANK_ROWS, free_rows)
            ),
        }

    # Column fuses (r6/7 and r48/49)
    r6 = rows[6] if len(rows) > 6 else 0
    r7 = rows[7] if len(rows) > 7 else 0
    r48 = rows[48] if len(rows) > 48 else 0
    r49 = rows[49] if len(rows) > 49 else 0

    # col_fp64: r6/7 b26=1 and b27=0
    b26_both = ((r6 & r7) >> 26) & 1
    b27_r6, b27_r7 = (r6 >> 27) & 1, (r7 >> 27) & 1
    if b27_r6 and b27_r7:
        fp64_cur, fp64_ok, fp64_chg, fp64_note = "ALREADY SET (r6/7 b27=1/1)", True, False, ""
    elif not b26_both:
        fp64_cur, fp64_ok, fp64_chg, fp64_note = "INELIGIBLE (r6/7 b26=%d/%d)" % ((r6 >> 26) & 1, (r7 >> 26) & 1), False, False, "requires r6/7 bit 26 == 1"
    elif b27_r6 or b27_r7:
        fp64_cur, fp64_ok, fp64_chg, fp64_note = "ASYMMETRIC b27=%d/%d (refused)" % (b27_r6, b27_r7), False, False, "r6/7 bit 27 already partially set"
    else:
        fp64_cur, fp64_ok, fp64_chg, fp64_note = "r6/7 b26=1 b27=0/0 -> set b27 (delta 0x08000000)", True, True, ""
    fp64_live = {
        "current": fp64_cur, "target": "r6/7 bit 27 = 1 (delta 0x08000000)",
        "has_change": fp64_chg, "raw_replay": "r6=%#010x r7=%#010x" % (r6, r7),
        "live_regs_ok": fp64_ok, "live_regs_note": fp64_note,
    }

    # col_ecc: r6/7 b28, refuse if b29 set
    b28_r6, b28_r7 = (r6 >> 28) & 1, (r7 >> 28) & 1
    b29_any = ((r6 | r7) >> 29) & 1
    if b29_any:
        ecc_cur, ecc_ok, ecc_chg, ecc_note = "REFUSED: b29 OPT_ECC_EN_CONTROL=1 (permanent ECC kill)", False, False, "b29 kill bit set on r6/r7"
    elif b28_r6 and b28_r7:
        ecc_cur, ecc_ok, ecc_chg, ecc_note = "ALREADY SET (r6/7 b28=1/1)", True, False, ""
    else:
        ecc_cur, ecc_ok, ecc_chg, ecc_note = "r6/7 b28=%d/%d b29=0 -> set b28 (delta 0x10000000)" % (b28_r6, b28_r7), True, True, ""
    ecc_live = {
        "current": ecc_cur, "target": "r6/7 bit 28 = 1 (delta 0x10000000)",
        "has_change": ecc_chg, "raw_replay": "r6=%#010x r7=%#010x" % (r6, r7),
        "live_regs_ok": ecc_ok, "live_regs_note": ecc_note,
    }

    # col_row_remap: r48/49 b5 (refuse on b29 ECC-locked dies; require OPT_ECC_EN before/with burn)
    b5_48, b5_49 = (r48 >> 5) & 1, (r49 >> 5) & 1
    if b5_48 and b5_49:
        rr_cur = "ALREADY SET (r48/49 b5=1/1; r6/7 b29=1 ECC locked out)" if b29_any else "ALREADY SET (r48/49 b5=1/1)"
        rr_ok, rr_chg, rr_note = True, False, ""
    elif b29_any:
        rr_cur = "REFUSED: r6/7 b29 OPT_ECC_EN_CONTROL=1 (breaks runtime ECC: GSP Booter error 0x57)"
        rr_ok, rr_chg, rr_note = False, False, "r6/7 b29 kill bit set; fusing row remapper triggers GSP Booter error 0x57 on runtime ECC"
    else:
        ecc_req = "" if (b28_r6 and b28_r7) else " [requires col_ecc]"
        rr_cur = "r48/49 b5=%d/%d -> set b5 per row (delta 0x00000020)%s" % (b5_48, b5_49, ecc_req)
        rr_ok, rr_chg, rr_note = True, True, ""
    rr_live = {
        "current": rr_cur, "target": "r48/49 bit 5 = 1 (independent delta writes; requires OPT_ECC_EN)",
        "has_change": rr_chg, "raw_replay": "r48=%#010x r49=%#010x" % (r48, r49),
        "live_regs_ok": rr_ok, "live_regs_note": rr_note,
    }

    # col_opengl: r6/7 b18, refuse if b19 set
    b18_r6, b18_r7 = (r6 >> 18) & 1, (r7 >> 18) & 1
    b19_any = ((r6 | r7) >> 19) & 1
    if b19_any:
        ogl_cur, ogl_ok, ogl_chg, ogl_note = "REFUSED: b19 OPT_OPENGL_EN_CONTROL=1", False, False, "b19 control bit set on r6/r7"
    elif b18_r6 and b18_r7:
        ogl_cur, ogl_ok, ogl_chg, ogl_note = "ALREADY SET (r6/7 b18=1/1)", True, False, ""
    else:
        ogl_cur, ogl_ok, ogl_chg, ogl_note = "r6/7 b18=%d/%d -> set b18 (delta 0x00040000)" % (b18_r6, b18_r7), True, True, ""
    ogl_live = {
        "current": ogl_cur, "target": "r6/7 bit 18 = 1 (delta 0x00040000)",
        "has_change": ogl_chg, "raw_replay": "r6=%#010x r7=%#010x" % (r6, r7),
        "live_regs_ok": ogl_ok, "live_regs_note": ogl_note,
    }

    live_map = {
        "speed_select": ss_live,
        "reconfig": rc_live,
        "nvlink": nvl_live,
        "a100_devid": dv_live,
        "col_fp64": fp64_live,
        "col_ecc": ecc_live,
        "col_row_remap": rr_live,
        "col_opengl": ogl_live,
    }
    out = []
    for item in RED_FUSE_CATALOG:
        entry = dict(item)
        entry.update(live_map[item["key"]])
        out.append(entry)
    return out


def inspect_extended_fuses(info: dict, include_red: bool = False) -> list[dict]:
    """Decode catalog fuse groups from the cold snapshot 512-row replay (read-only, zero die IDs).
    With include_red=False (default), returns the exact 9-item Green + locked Red catalog.
    With include_red=True, replaces locked NVLink/DevID with the full 8-item burnable Red opt-in tier
    plus the permanently locked a100_magic row."""
    s = info["summary"]
    regs = info["snap"]["regs"]
    blocks, bit5_row = fc.replay(info["snap"]["rows"])
    b8 = blocks.get((1, 8))
    b9 = blocks.get((1, 9))
    b23 = blocks.get((1, 23))
    b37 = blocks.get((2, 37))
    b38 = blocks.get((2, 38))
    b39 = blocks.get((2, 39))
    b45 = blocks.get((2, 45))
    b46 = blocks.get((2, 46))
    b47 = blocks.get((2, 47))

    pcie_set = sum(1 for v in s["pcie_now"].values() if v)
    magic_d_reg = regs.get("OPT_PCIE_MAGIC_BITS_D")
    devida_reg = regs.get("DEVIDA")

    def _missing(desc, live_ok=True, note=""):
        return {"current": "no FF record: not decodable from replay", "target": desc,
                "has_change": None, "raw_replay": "missing FF block",
                "live_regs_ok": live_ok, "live_regs_note": note}

    def _trunc(desc, raw, live_ok=False, note=""):
        return {"current": "truncated (bit 5 terminator at row %d)" % bit5_row, "target": desc,
                "has_change": None, "raw_replay": raw,
                "live_regs_ok": live_ok, "live_regs_note": note}

    # MIG / SYS_PIPE (chain 1 blk 23 bits 4-11)
    sp_ok, _sp_missing = _snapshot_extended_regs_ok(info, "sys_pipe")
    sp_note = "" if sp_ok else _EXT_REREAD_NOTE
    if bit5_row is not None:
        sys_pipe_live = _trunc("defective word (0x8203AC)", "bit5@%d" % bit5_row, live_ok=False, note=sp_note)
    elif b23 is None:
        sys_pipe_live = _missing("defective word (0x8203AC)", live_ok=sp_ok, note=sp_note)
    else:
        sys_pipe_dis = (b23 >> 4) & 0xFF
        active_pipes = 8 - bin(sys_pipe_dis).count("1")
        if "OPT_SYS_PIPE_DEFECTIVE" in regs:
            sp_def = regs["OPT_SYS_PIPE_DEFECTIVE"] & 0xFF
            def_cnt = bin(sp_def).count("1")
            ceil_pipes = 8 - def_cnt
            def_suffix = (" (%d defective)" % def_cnt) if def_cnt else ""
            if sp_ok:
                cur_s = "%d -> %d pipes%s (DIS=%#04x)" % (active_pipes, ceil_pipes, def_suffix, sys_pipe_dis)
                tgt_s = "SYS_PIPE_TGT=%#04x (%d/8 pipes%s)" % (sp_def, ceil_pipes, def_suffix)
            else:
                cur_s = "%d -> %d pipes%s (regs incomplete)" % (active_pipes, ceil_pipes, def_suffix)
                tgt_s = "SYS_PIPE_TGT=%#04x; %s" % (sp_def, _EXT_REREAD_NOTE)
            has_chg = sys_pipe_dis != sp_def
        else:
            cur_s = "SYS_PIPE_DIS=%#04x (%d/8 pipes; regs missing)" % (sys_pipe_dis, active_pipes)
            tgt_s = "defective word (0x8203AC); %s" % _EXT_REREAD_NOTE
            has_chg = sys_pipe_dis != 0
        sys_pipe_live = {
            "current": cur_s,
            "target": tgt_s,
            "has_change": has_chg,
            "raw_replay": "c1 b23=%#06x (bits 4-11)" % b23,
            "live_regs_ok": sp_ok,
            "live_regs_note": sp_note,
        }

    # NVDEC (chain 1 blk 8 bits 11-15)
    nd_ok, _nd_missing = _snapshot_extended_regs_ok(info, "nvdec")
    nd_note = "" if nd_ok else _EXT_REREAD_NOTE
    if bit5_row is not None:
        nvdec_live = _trunc("0x00 (5 engines; shares blk 8)", "bit5@%d" % bit5_row, live_ok=False, note=nd_note)
    elif b8 is None:
        nvdec_live = _missing("0x00 (5 engines; shares blk 8)", live_ok=nd_ok, note=nd_note)
    else:
        nvdec_dis = (b8 >> 11) & 0x1F
        active_nvdec = 5 - bin(nvdec_dis).count("1")
        if nd_ok:
            cur_s = "DIS=%#04x (%d/5 active; defect state unreadable before burn)" % (nvdec_dis, active_nvdec)
            tgt_s = "media_keep_off.nvdec (0..31 from sweep; shares blk 8)"
        else:
            cur_s = "NVDEC_DIS=%#04x (%d/5 active; --ext regs missing)" % (nvdec_dis, active_nvdec)
            tgt_s = "media_keep_off.nvdec (0..31); %s" % _EXT_REREAD_NOTE
        nvdec_live = {
            "current": cur_s,
            "target": tgt_s,
            "has_change": nvdec_dis != 0,
            "raw_replay": "c1 b8=%#06x (bits 11-15)" % b8,
            "live_regs_ok": nd_ok,
            "live_regs_note": nd_note,
        }

    # NVJPG / OFA pair (chain 1 blk 9 bit 2 + blk 23 bit 3)
    no_ok, _no_missing = _snapshot_extended_regs_ok(info, "nvjpg_ofa")
    no_note = "" if no_ok else _EXT_REREAD_NOTE
    if bit5_row is not None:
        nvjpg_live = _trunc("0, 0 (NVJPG + OFA pair)", "bit5@%d" % bit5_row, live_ok=False, note=no_note)
    elif b23 is None:
        nvjpg_live = _missing("0, 0 (NVJPG + OFA pair)", live_ok=no_ok, note=no_note)
    else:
        nvjpg_b9 = ((b9 >> 2) & 1) if b9 is not None else 0
        ofa_b23 = (b23 >> 3) & 1
        b9_raw = "%#06x" % b9 if b9 is not None else "unset"
        if no_ok:
            cur_s = "NVJPG=%s OFA=%s (b9:2=%d b23:3=%d; defect state unreadable)" % (
                "off" if nvjpg_b9 else "on", "off" if ofa_b23 else "on", nvjpg_b9, ofa_b23)
            tgt_s = "media_keep_off.nvjpg_ofa (0=enable, 1=keep off)"
        else:
            cur_s = "blk9:b2=%d  blk23:b3=%d (--ext regs missing)" % (nvjpg_b9, ofa_b23)
            tgt_s = "media_keep_off.nvjpg_ofa (0/1); %s" % _EXT_REREAD_NOTE
        nvjpg_live = {
            "current": cur_s,
            "target": tgt_s,
            "has_change": bool(nvjpg_b9 or ofa_b23),
            "raw_replay": "c1 b9=%s b23=%#06x" % (b9_raw, b23),
            "live_regs_ok": no_ok,
            "live_regs_note": no_note,
        }

    # NVLink (chain 1 blk 23 bits 0-2)
    if bit5_row is not None:
        nvlink_live = _trunc("not offered (no hardware NVLink)", "bit5@%d" % bit5_row, live_ok=False)
    elif b23 is None:
        nvlink_live = _missing("not offered (no hardware NVLink)", live_ok=False)
    else:
        nvlink_dis = b23 & 0x7
        nvlink_live = {
            "current": "NVLINK_DIS=%#x (%d/3 disabled)" % (nvlink_dis, bin(nvlink_dis).count("1")),
            "target": "not offered (no hardware NVLink)",
            "has_change": nvlink_dis != 0,
            "raw_replay": "c1 b23=%#06x (bits 0-2)" % b23,
            "live_regs_ok": False,
            "live_regs_note": "",
        }

    # A100 MAGIC_D (chain 2 bits 730-761: blk 45 bits 10-15, blk 46, blk 47 bits 0-9)
    if bit5_row is not None:
        magic_live = _trunc("not offered (A100 full 0x00200000)", "bit5@%d" % bit5_row, live_ok=False)
    elif b46 is None or b47 is None:
        magic_live = _missing("not offered (A100 full 0x00200000)", live_ok=False)
    else:
        replay_magic = fc.magic_from_blocks(blocks)
        mismatch = (magic_d_reg is not None) and (((replay_magic ^ magic_d_reg) & ~0x3F) != 0)
        cur_s = "MAGIC_D=%s replay=%#010x%s" % (
            "%#010x" % magic_d_reg if magic_d_reg is not None else "unread",
            replay_magic,
            " MISMATCH" if mismatch else "",
        )
        magic_live = {
            "current": cur_s,
            "target": "not offered (A100 full 0x00200000)",
            "has_change": (magic_d_reg != 0x00200000) if magic_d_reg is not None else None,
            "raw_replay": "c2 b45=%s b46=%#06x b47=%#06x" % (
                "%#06x" % b45 if b45 is not None else "unset", b46, b47),
            "live_regs_ok": False,
            "live_regs_note": "",
        }

    # A100 DevID (chain 2 blk 37-39)
    if bit5_row is not None:
        devid_live = _trunc("not offered (0x20b5 NO-POST on CMP VBIOS)", "bit5@%d" % bit5_row, live_ok=False)
    elif b37 is None or b38 is None or b39 is None:
        devid_live = _missing("not offered (0x20b5 NO-POST on CMP VBIOS)", live_ok=False)
    else:
        devida = ((b37 >> 1) & 0x7FFF) | ((b38 & 1) << 15)
        devidb = ((b38 >> 1) & 0x7FFF) | ((b39 & 1) << 15)
        reg_mismatch = (devida_reg is not None) and ((devida_reg & 0xFFFF) != devida)
        devid_live = {
            "current": "DEVIDA=%#06x  DEVIDB=%#06x%s" % (devida, devidb, " MISMATCH" if reg_mismatch else ""),
            "target": "not offered (0x20b5 NO-POST on CMP VBIOS)",
            "has_change": devida != 0x20B5,
            "raw_replay": "c2 b37=%#06x b38=%#06x b39=%#06x" % (b37, b38, b39),
            "live_regs_ok": False,
            "live_regs_note": "",
        }

    live_map = {
        "compute": {
            "current": "SM %d -> %d (%+d SMs)" % (s["sm_now"], s["sm_ceiling"], s["sm_delta"]),
            "target": "GPC_DEF=%s" % s["gpc_defective"],
            "has_change": s["group_has_changes"]["compute"],
            "raw_replay": "blk8=%s" % ("%#06x" % b8 if b8 is not None else "unset"),
            "live_regs_ok": True,
            "live_regs_note": "",
        },
        "memory": {
            "current": "FBP %d/12 (%d GB) -> %d/12 (%d GB)" % (
                s["active_fbp_now"], s["gib_now"], s["active_fbp_ceiling"], s["gib_ceiling"]
            ),
            "target": "FBP_DEF=%s (%s)" % (s["fbp_defective"], "80GB proven" if s["memory_proven_80g"] else "check"),
            "has_change": s["group_has_changes"]["memory"],
            "raw_replay": "pair=%s" % ("OK" if s["fbp_pair_expansion_ok"] else "MISMATCH"),
            "live_regs_ok": True,
            "live_regs_note": "",
        },
        "pcie": {
            "current": "%d/4 disable bits set" % pcie_set,
            "target": "all 4 bits -> 0 (Gen4)",
            "has_change": s["group_has_changes"]["pcie"],
            "raw_replay": "blk39=%s blk47=%s" % (
                "%#06x" % b39 if b39 is not None else "unset",
                "%#06x" % b47 if b47 is not None else "unset"),
            "live_regs_ok": True,
            "live_regs_note": "",
        },
        "sys_pipe": sys_pipe_live,
        "nvdec": nvdec_live,
        "nvjpg_ofa": nvjpg_live,
        "nvlink": nvlink_live,
        "a100_magic": magic_live,
        "a100_devid": devid_live,
    }

    rows_out = []
    if not include_red:
        for item in FUSE_CATALOG:
            entry = dict(item)
            entry.update(live_map[item["key"]])
            rows_out.append(entry)
        return rows_out
    for item in FUSE_CATALOG:
        if item["tier"] == "green":
            entry = dict(item)
            entry.update(live_map[item["key"]])
            rows_out.append(entry)
    rows_out.extend(inspect_red_fuses(info))
    magic_item = dict(FUSE_BY_KEY["a100_magic"])
    magic_item.update(live_map["a100_magic"])
    rows_out.append(magic_item)
    return rows_out


def check_green_complete_for_ext(info: dict | None, selected_groups=None) -> tuple[bool, list[str]]:
    """Return (True, []) iff every core Green field (compute/memory/pcie) is already at its Green target
    on silicon OR its core group is selected in selected_groups (single-pass Green+Yellow+Red plan)."""
    if not isinstance(info, dict) or not isinstance(info.get("snap"), dict):
        return False, ["no cold snapshot loaded"]
    if isinstance(selected_groups, dict):
        sel_set = {k for k, v in selected_groups.items() if v}
    elif selected_groups is not None:
        sel_set = set(selected_groups)
    else:
        sel_set = set()
    snap = info["snap"]
    blocks, bit5 = fc.replay(snap["rows"])
    if bit5 is not None:
        return False, ["bit 5 already set at row %d" % bit5]
    _fused, defective = fc.card_words(snap)
    cur = fc.decode_fields(blocks, fc.FIELDS)
    pending: list[str] = []
    for f in fc.FIELDS:
        if f.group not in fc.CORE_GROUPS:
            continue
        if f.group == "pcie":
            green_target = 0
        else:
            dval = defective.get(f.defect_key)
            if dval is None:
                return False, ["missing defect word %s" % f.defect_key]
            mask = (1 << f.width) - 1
            if dval > mask:
                return False, ["%s reads %#x (wider than %d-bit %s)" % (f.defect_key, dval, f.width, f.name)]
            green_target = dval & mask
        if cur[f.key] != green_target and f.group not in sel_set:
            pending.append("%s=%#x (Green target %#x)" % (f.key, cur[f.key], green_target))
    return (not pending), pending


def build_plan_from_snapshot(info: dict, groups: dict, media_keep_off: dict | None = None,
                             media_sweep_path: str | None = None,
                             node: str | None = None, html: str = FUSEPLAN_HTML,
                             allow_red_groups=None, devid_target: int | None = None,
                             include_devidb: bool = True) -> dict:
    """Compute and ffcheck-validate an in-memory plan for selected green (and explicitly allowed Red) groups."""
    allow_red_set = {g for g in (allow_red_groups or ()) if g in RED_GROUPS}
    clean_groups = {g: bool(groups.get(g, False)) for g in ALL_BURNABLE_GROUPS}
    if allow_red_set:
        for g in RED_GROUPS:
            if g in allow_red_set and groups.get(g, False):
                clean_groups[g] = True
    if not any(clean_groups.values()):
        return {"state": "empty", "groups": clean_groups, "plan": None, "check": None, "plan_bytes": None,
                "detail": "Select at least one unlock group to compute a burn plan."}
    ext_selected = sorted(g for g in EXTENDED_GROUPS if clean_groups.get(g))
    red_selected = sorted(g for g in RED_GROUPS if clean_groups.get(g))
    for g in ext_selected:
        ok_regs, _missing = _snapshot_extended_regs_ok(info, g)
        if not ok_regs:
            return {
                "state": "refused",
                "groups": clean_groups,
                "plan": None,
                "check": None,
                "plan_bytes": None,
                "detail": "Snapshot lacks live %s registers (re-read card with Stage 1 [E] or vfi_snap.py --rows --ext first)" % g,
            }
    if "nvlink" in red_selected:
        ok_regs, _missing = _snapshot_extended_regs_ok(info, "sys_pipe")
        if not ok_regs:
            return {
                "state": "refused",
                "groups": clean_groups,
                "plan": None,
                "check": None,
                "plan_bytes": None,
                "detail": "Snapshot lacks live NVLink/SYS_PIPE registers (re-read card with Stage 1 [E] or vfi_snap.py --rows --ext first)",
            }
    if ext_selected or red_selected:
        ok_green, pending_green = check_green_complete_for_ext(info, selected_groups=clean_groups)
        if not ok_green:
            non_core = ext_selected + red_selected
            return {
                "state": "refused",
                "groups": clean_groups,
                "plan": None,
                "check": None,
                "plan_bytes": None,
                "detail": "Extended/Red groups (%s) require Green (compute/memory/pcie) already complete on card or selected in the same plan: %s" % (
                    ", ".join(non_core), "; ".join(pending_green[:3])
                ),
            }
    selected_list = [g for g, on in clean_groups.items() if on]
    need_media = any(g in MEDIA_GROUPS for g in selected_list)
    exp_snap_sha = str(info.get("snap_sha") or "").strip().lower() or None
    try:
        exp_die_id = fc.snap_die_id(info["snap"]) if (need_media and isinstance(info.get("snap"), dict)) else None
        mko_clean = normalize_media_keep_off(media_keep_off, selected_list)
        ms_abs, _ms_info = validate_media_sweep_file(
            media_sweep_path, selected_list, media_keep_off=mko_clean,
            expected_die_id=exp_die_id, expected_snap_sha256=exp_snap_sha,
            expected_snap_utc=info.get("snap"),
        )
    except (ValueError, fc.PlanError) as e:
        return {
            "state": "refused",
            "groups": clean_groups,
            "plan": None,
            "check": None,
            "plan_bytes": None,
            "detail": str(e),
        }
    state, plan_bytes, detail = run_fuseplan_export(
        info["snap_raw"], clean_groups, node=node, html=html,
        media_keep_off=mko_clean, media_sweep_path=ms_abs,
        allow_red_groups=red_selected or None,
        devid_target=devid_target,
        include_devidb=include_devidb,
    )
    if state != "ok" or plan_bytes is None:
        return {"state": state, "groups": clean_groups, "plan": None, "check": None, "plan_bytes": None,
                "detail": detail}
    try:
        plan_obj = fc.parse_json(plan_bytes)
        plan = fc.load_plan(plan_obj)
        check_res = fc.check_plan(info["snap"], plan, allowed_groups=set(ext_selected) | set(red_selected))
    except ValueError as e:
        return {"state": "error", "groups": clean_groups, "plan": None, "check": None, "plan_bytes": None,
                "detail": str(e)}
    if check_res["errors"]:
        return {"state": "error", "groups": clean_groups, "plan": plan, "check": check_res, "plan_bytes": None,
                "detail": "; ".join(check_res["errors"])}
    return {"state": "ok", "groups": clean_groups, "plan": plan, "check": check_res, "plan_bytes": plan_bytes,
            "detail": ""}


def preview_plan_for_groups(info: dict, groups: dict, media_keep_off: dict | None = None,
                            media_sweep_path: str | None = None,
                            allow_red_groups=None, devid_target: int | None = None,
                            include_devidb: bool = True) -> dict:
    """Compute and ffcheck-validate a live in-memory preview for selected groups without writing files."""
    return build_plan_from_snapshot(
        info, groups, media_keep_off=media_keep_off, media_sweep_path=media_sweep_path,
        allow_red_groups=allow_red_groups, devid_target=devid_target, include_devidb=include_devidb,
    )


def print_inspection(info: dict, snap_path: str) -> None:
    s = info["summary"]
    print("Cold snapshot: %s (sha256 %s)" % (snap_path, info["snap_sha"][:16] + "..."))
    print("  Chip:     GA100 8 GB (%s, PMC_BOOT_0=%s)  IFF start=row %d  row 487=%s"
          % (s.get("pci_did", "0x20c2"), s["pmc_boot_0"], s["iff_start"], "blank" if s["row_487_blank"] else "NON-BLANK"))
    # Two SM counts live side by side and must not be confused: the printed counts are what vfi_snap.py
    # prints and what the bench identity gate greps for; the fuse recount replays the fuse-disable bits
    # and counts aliased-zero SMs back in, so it runs higher on those cards. Label each.
    snap_now, snap_ceil = s.get("snap_sm_now"), s.get("snap_sm_ceiling")
    snap_az = s.get("aliases_zero")
    if isinstance(snap_now, int) and isinstance(snap_ceil, int):
        sm_printed = "identity(printed) now=%d ceiling=%d%s" % (
            snap_now, snap_ceil,
            " aliases_zero=%d/17" % snap_az if isinstance(snap_az, int) else "")
    else:
        sm_printed = "identity(printed)=unknown (snapshot carries no printed SM counts)"
    print("  Compute:  GPC_DISABLE=%s  GPC_DEFECTIVE=%s  %s | fuse recount now=%d -> ceiling=%d (%+d SMs)"
          % (s["gpc_disable"], s["gpc_defective"], sm_printed, s["sm_now"], s["sm_ceiling"], s["sm_delta"]))
    gpc_bits = " ".join("G%d:%d->%d%s" % (g["gpc"], g["sm_now"], g["sm_ceiling"], "(def)" if g["defective"] else "")
                        for g in s["per_gpc"])
    print("  Per-GPC:  %s" % gpc_bits)
    print("  Memory:   FBP_DISABLE=%s (%d/12, %d GB) -> FBP_DEFECTIVE=%s (%d/12, %d GB)  pair-expand=%s  80GB-proven=%s"
          % (s["fbp_disable"], s["active_fbp_now"], s["gib_now"], s["fbp_defective"],
             s["active_fbp_ceiling"], s["gib_ceiling"],
             "OK" if s["fbp_pair_expansion_ok"] else "MISMATCH",
             "yes" if s["memory_proven_80g"] else "no"))
    pcie_s = ", ".join("%s=%d" % (k, v) for k, v in s["pcie_now"].items())
    print("  PCIe:     %s (target: all 0)" % pcie_s)
    print("  FF rows:  %d used (last row %s), next row %d, %d free rows left (reserve %d)%s"
          % (s["ff_used"], s["ff_last_used"] if s["ff_last_used"] is not None else "none",
             s["ff_next_row"], s["ff_rows_free"], fc.RESERVE_ROWS,
             ", %d blank gap(s) before last used" % s["ff_gaps"] if s["ff_gaps"] else ""))
    if s["layout_problems"]:
        for p in s["layout_problems"]:
            print("  WARN:     layout: %s" % p)
    if s["replay_mismatches"]:
        for m in s["replay_mismatches"]:
            print("  WARN:     replay mismatch: %s" % m)
    if s["bit5_row"] is not None:
        print("  WARN:     bit 5 terminator set at row %d" % s["bit5_row"])


ECC_COLUMN_ROWS = (6, 7, 48, 49)


def _ecc_row_word(rows, r: int) -> int | None:
    try:
        v = rows[r]
    except (IndexError, KeyError, TypeError):
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    if isinstance(v, str):
        try:
            return int(v, 16) & 0xFFFFFFFF
        except ValueError:
            return None
    return None


def decode_ecc_column_fuses(rows) -> dict:
    """Read-only decode of the ECC column fuse bits from a 512-row snapshot (never selectable, never in a plan).

    Positions are contested (docs/FUSES.md, Column fuses): rows 6/7 bit 28 is OPT_ECC_EN per the Allspark guide and
    ECC_EN per another reading, bit 29 is ECC_EN_CONTROL per that reading, rows 48/49 bit 5 is OPT_ROW_REMAPPER_EN.
    The raw words of these four rows are shown alongside the bits so the owner reads them, not this decode. Pure:
    takes the row list, mutates nothing, touches no state, file or device.
    """
    words = {r: _ecc_row_word(rows, r) for r in ECC_COLUMN_ROWS}

    def _bits(ra: int, rb: int, bit: int) -> tuple[int | None, int | None]:
        wa, wb = words[ra], words[rb]
        return (None if wa is None else (wa >> bit) & 1, None if wb is None else (wb >> bit) & 1)

    fields = {
        "opt_ecc_en": _bits(6, 7, 28),
        "ecc_en_control": _bits(6, 7, 29),
        "row_remapper_en": _bits(48, 49, 5),
    }
    complete = all(w is not None for w in words.values())
    pairs_agree = complete and all(a == b for a, b in fields.values())

    def _b(pair):
        return "/".join("?" if x is None else str(x) for x in pair)

    def _w(r):
        return "unread" if words[r] is None else "%#010x" % words[r]

    lines = [
        "ECC column fuses (READ-ONLY, LOCKED: contested positions, never selectable or planned; see docs/FUSES.md):",
        "  rows 6/7   = %s / %s: bit 28 OPT_ECC_EN (Allspark; ECC_EN per other reading) = %s, "
        "bit 29 ECC_EN_CONTROL (other reading) = %s" % (_w(6), _w(7), _b(fields["opt_ecc_en"]),
                                                        _b(fields["ecc_en_control"])),
        "  rows 48/49 = %s / %s: bit 5 OPT_ROW_REMAPPER_EN = %s" % (_w(48), _w(49), _b(fields["row_remapper_en"])),
    ]
    if not complete:
        lines.append("  some rows were not readable: no decode, read the raw words")
    elif not pairs_agree:
        lines.append("  the redundant row pairs disagree: the decode is ambiguous, read the raw words")
    summary = "ECC cols (read-only) r6/7 b28=%s b29=%s r48/49 b5=%s%s" % (
        _b(fields["opt_ecc_en"]), _b(fields["ecc_en_control"]), _b(fields["row_remapper_en"]),
        "" if pairs_agree else " (rows differ: see raw)",
    )
    return {
        "row_words": {r: words[r] for r in ECC_COLUMN_ROWS},
        "fields": fields,
        "pairs_agree": pairs_agree,
        "lines": lines,
        "summary": summary,
    }


def print_extended_fuse_table(info: dict) -> None:
    ext = inspect_extended_fuses(info)
    print("\nAll card fuses (replayed from 512-row snapshot; green = burnable [core ON, opt-in OFF by default]):")
    for item in ext:
        tier = item["tier"].upper()
        if item["burnable"]:
            mode = "OPT-IN" if item.get("opt_in") else "CORE"
        else:
            mode = "LOCKED"
        print("  [%-6s %-6s] %-32s %s" % (tier, mode, item["label"], item["current"]))
        print("                  coords: %s  (%s)" % (item["coords"], item["raw_replay"]))
        if item.get("live_regs_note"):
            print("                  note:   %s" % item["live_regs_note"])
    print("")
    for ln in decode_ecc_column_fuses(info["snap"]["rows"])["lines"]:
        print(ln)


def select_groups(a, info: dict) -> dict:
    """Resolve core, opt-in extended, and explicit Red unlock booleans from flags or interactive prompts."""
    allow_set = set(getattr(a, "allow_group", None) or ()) | set(getattr(a, "allow_red_group", None) or ())
    explicit_core = any(getattr(a, g, None) is not None for g in PROVEN_GROUPS)
    explicit_ext = bool(allow_set & set(EXTENDED_GROUPS)) or any(bool(getattr(a, g, False)) for g in EXTENDED_GROUPS)
    explicit_red = bool(allow_set & set(RED_GROUPS)) or any(bool(getattr(a, g, False)) for g in RED_GROUPS)
    explicit = explicit_core or explicit_ext or explicit_red
    want_interactive = bool(a.interactive) or (
        not explicit and not a.yes and not a.brief and not a.json and not a.inspect_only
        and sys.stdin.isatty() and sys.stdout.isatty()
    )
    s = info["summary"]
    if not want_interactive:
        # When extended/Red flags are passed on CLI without explicit core flags, default core OFF (pass --compute --memory --pcie for a 1-shot plan).
        core_default = False if ((explicit_ext or explicit_red) and not explicit_core) else True
        chosen = {g: (core_default if getattr(a, g, None) is None else bool(getattr(a, g))) for g in PROVEN_GROUPS}
        for g in EXTENDED_GROUPS:
            chosen[g] = bool(getattr(a, g, False)) or (g in allow_set)
        if explicit_red:
            for g in RED_GROUPS:
                if bool(getattr(a, g, False)) or (g in allow_set):
                    chosen[g] = True
        return chosen

    ext_by_key = {x["key"]: x for x in inspect_extended_fuses(info)}
    print("\nSelect unlock feature groups (core default Y; opt-in MIG/media default OFF; NVLink/A100 IDs locked):")
    core_prompts = [
        ("compute", "Compute unlock (SM %d -> %d, %+d SMs)%s"
         % (s["sm_now"], s["sm_ceiling"], s["sm_delta"],
            "" if s["group_has_changes"]["compute"] else " [already at ceiling]")),
        ("memory", "Memory unlock (FBP %d -> %d, %d GB -> %d GB)%s"
         % (s["active_fbp_now"], s["active_fbp_ceiling"], s["gib_now"], s["gib_ceiling"],
            "" if s["group_has_changes"]["memory"] else " [already at target]")),
        ("pcie", "PCIe Gen4 unlock (4 disable bits -> 0)%s"
         % ("" if s["group_has_changes"]["pcie"] else " [already at 0]")),
    ]
    ext_prompts = []
    for key in EXTENDED_GROUPS:
        item = ext_by_key.get(key) or {}
        lbl = item.get("label") or key
        cur = item.get("current") or ""
        if not item.get("live_regs_ok", False):
            note = " [requires fresh vfi_snap --rows --ext cold read]"
        elif item.get("has_change") is False:
            note = " [already at target]"
        else:
            note = ""
        ext_prompts.append((key, "Opt-in %s (%s)%s" % (lbl, cur, note)))

    def _ask(desc: str, default: bool) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            try:
                ans = input("  %s [%s]: " % (desc, hint)).strip().lower()
            except EOFError:
                ans = ""
            if ans == "":
                return default
            if ans in ("y", "yes"):
                return True
            if ans in ("n", "no"):
                return False
            print("    enter y or n")

    def _ask_extended(key: str, desc: str) -> bool:
        want_tok = key.upper()
        try:
            ans = input("  %s [type %s to enable; Enter/n keeps OFF]: " % (desc, want_tok)).strip()
        except EOFError:
            return False
        if not ans or ans.lower() in ("n", "no"):
            return False
        if ans == want_tok:
            return True
        print("    refused: bare %r is not accepted for opt-in group %s; type exact %s (keeping OFF)"
              % (ans, key, want_tok))
        return False

    chosen = {}
    for key, desc in core_prompts:
        default = True if getattr(a, key, None) is None else bool(getattr(a, key))
        chosen[key] = _ask(desc, default)
    print("\nOpt-in extended green groups (OFF by default; separate post-Green pass; require exact uppercase token):")
    for key, desc in ext_prompts:
        chosen[key] = _ask_extended(key, desc)
    return chosen


def run_fuseplan_export(snap_raw: bytes, groups: dict, node: str | None = None,
                        html: str = FUSEPLAN_HTML, media_keep_off: dict | None = None,
                        media_sweep_path: str | None = None,
                        allow_postburn_snap_sha: bool = False,
                        allow_red_groups=None,
                        devid_target: int | None = None,
                        include_devidb: bool = True) -> tuple[str, bytes | None, str]:
    """Run fuseplan_export.js on exact snapshot bytes. Returns (state, json_bytes_or_None, detail).
    state is 'ok', 'noop', or 'error'."""
    node_bin = node or shutil.which("node")
    if not node_bin:
        return "error", None, "Node is required to run fuseplan_export.js (install node)"
    if not os.path.exists(html):
        return "error", None, "fuseplan.html not found at %s" % html
    allow_red_set = {g for g in (allow_red_groups or ()) if g in RED_GROUPS}
    g_arg = {g: bool(groups.get(g, False)) for g in ALL_BURNABLE_GROUPS}
    g_arg["nvlink"] = bool(groups.get("nvlink", False)) if ("nvlink" in allow_red_set) else False
    red_flags = []
    if allow_red_set:
        for g in RED_GROUPS:
            if g in allow_red_set and groups.get(g, False):
                g_arg[g] = True
                red_flags.extend(["--allow-red-group", g])
    cmd = [node_bin, FUSEPLAN_EXPORT, html, "-", json.dumps(g_arg)]
    if red_flags:
        cmd += red_flags
    if g_arg.get("a100_devid"):
        if devid_target is not None:
            cmd += ["--devid-target", "0x%04x" % int(devid_target)]
        if not include_devidb:
            cmd += ["--no-devidb"]
    if isinstance(media_keep_off, dict):
        if media_keep_off.get("nvdec") is not None:
            cmd += ["--media-keep-off-nvdec", str(media_keep_off["nvdec"])]
        if media_keep_off.get("nvjpg_ofa") is not None:
            cmd += ["--media-keep-off-nvjpg-ofa", str(media_keep_off["nvjpg_ofa"])]
    if media_sweep_path:
        cmd += ["--media-sweep", str(media_sweep_path)]
    if allow_postburn_snap_sha:
        cmd += ["--allow-postburn-snap-sha"]
    p = subprocess.run(cmd, input=snap_raw, capture_output=True, timeout=60)
    out_text = p.stdout.decode("utf-8", "replace").strip()
    err_text = p.stderr.decode("utf-8", "replace").strip()
    if p.returncode != 0:
        if out_text.startswith("planState noop"):
            return "noop", None, out_text
        return "error", None, (out_text or err_text or "fuseplan_export.js exited %d" % p.returncode)
    return "ok", p.stdout, ""


_BRIEF_GENERIC_LITERALS = frozenset({"root", "admin", "localhost", "default"})
_BRIEF_FILE_EXTS = frozenset({
    "json", "txt", "py", "sh", "js", "html", "htm", "log", "out", "md", "conf", "cfg",
    "lock", "bin", "raw", "rom", "hex", "csv", "yml", "yaml", "ini", "toml", "xml",
    "bak", "tmp", "pid", "sock", "pem", "pub", "key", "tar", "gz", "zip", "err",
})
_BRIEF_HOST_STOPWORDS = frozenset({
    "key", "keys", "is", "was", "are", "were", "has", "have", "had", "can", "cannot",
    "could", "did", "does", "not", "no", "unreachable", "down", "up", "offline", "online",
    "check", "checks", "checking", "fingerprint", "fingerprints", "alias", "aliases",
    "name", "names", "guard", "side", "os", "id", "ip", "port", "user", "file", "config",
    "entry", "entries", "verification", "verified", "mismatch", "changed", "unknown",
    "known", "timeout", "timed", "failed", "error", "or", "and", "to", "of", "for",
    "in", "on", "at", "by", "with", "from", "as", "the", "a", "an", "that", "this",
    "it", "its", "be", "been", "will", "would", "should", "must", "may", "might",
})


def _extract_host_tokens(val: str) -> list[str]:
    out = []
    raw = (val or "").strip()
    if not raw:
        return out
    for hop in raw.split(","):
        h = hop.strip()
        if not h:
            continue
        if h.startswith("ssh://"):
            h = h[6:]
        if "@" in h:
            u, h = h.split("@", 1)
            if u:
                out.append(u)
        if h.startswith("[") and "]" in h:
            inner = h[1:h.index("]")]
            if inner:
                out.append(inner)
        else:
            if h.count(":") == 1:
                h = h.split(":", 1)[0]
            if h:
                out.append(h)
    return out


def collect_brief_literals(eff: dict | None = None) -> list[str]:
    """Collect configured bench/jump/IPMI/local host and user literals to scrub from shareable briefs."""
    raw = []
    if isinstance(eff, dict):
        for k in ("bench_host", "bench_addr", "bench_host_key_alias", "jump_host",
                  "bench_user", "ipmi_host", "ipmi_user"):
            v = (eff.get(k) or "").strip()
            if not v:
                continue
            if k in ("jump_host", "bench_host_key_alias"):
                raw.extend(_extract_host_tokens(v))
            else:
                raw.append(v)
    try:
        hn = socket.gethostname()
        if hn:
            raw.append(hn)
            if "." in hn:
                raw.append(hn.split(".", 1)[0])
    except Exception:
        pass
    try:
        un = getpass.getuser()
        if un:
            raw.append(un)
    except Exception:
        pass
    seen = set()
    out = []
    for tok in sorted(raw, key=len, reverse=True):
        t = tok.strip()
        if len(t) < 3 or t.lower() in _BRIEF_GENERIC_LITERALS:
            continue
        tl = t.lower()
        if tl in seen:
            continue
        seen.add(tl)
        out.append(t)
    return out


def scrub_brief_text(text: str, literals: list[str] | tuple[str, ...] | None = None) -> str:
    """Remove user@host, IPv4/IPv6 addresses, local/remote home paths, DNS/SSH hostnames and configured literals."""
    s = str(text or "")
    s = re.sub(r"(?<![A-Za-z0-9._-])[A-Za-z0-9._-]+@(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?", "<user>@<host>", s)
    home = os.path.expanduser("~")
    if home and home != "/":
        s = s.replace(home, "~")
    s = re.sub(r"/(?:home|Users)/[A-Za-z0-9._-]+", "~", s)
    s = re.sub(r"/root(?=/|\b)", "~", s)
    s = re.sub(
        r"(?<![0-9a-fA-F:])(?:"
        r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?"
        r"|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})"
        r")(?::\d{1,3}(?:\.\d{1,3}){3})?(?:%[A-Za-z0-9._-]+)?(?![0-9a-fA-F:])",
        "<bench-ipv6>", s,
    )
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<bench-ip>", s)

    def _sub_dns(m):
        tok = m.group(0)
        tld = tok.rsplit(".", 1)[-1].lower()
        if tld in _BRIEF_FILE_EXTS:
            return tok
        return "<host>"

    s = re.sub(
        r"(?<![A-Za-z0-9_.-])[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![A-Za-z0-9_.-])",
        _sub_dns, s,
    )

    def _sub_host_kw(m):
        prefix, tok = m.group(1), m.group(2)
        if not tok or tok.lower() in _BRIEF_HOST_STOPWORDS:
            return m.group(0)
        return "%s<host>" % prefix

    s = re.sub(
        r"(?i)(\b(?:hostname|host)\s+['\"]?)([A-Za-z0-9._-]+)(?=$|[\s:'\",;)\]])",
        _sub_host_kw, s,
    )

    if literals:
        seen = set()
        ordered = []
        for raw_lit in sorted((str(x).strip() for x in literals if x), key=len, reverse=True):
            if len(raw_lit) < 3 or raw_lit.lower() in _BRIEF_GENERIC_LITERALS:
                continue
            rl = raw_lit.lower()
            if rl in seen:
                continue
            seen.add(rl)
            ordered.append(raw_lit)
        for lit in ordered:
            s = re.sub(
                r"(?<![A-Za-z0-9_-])" + re.escape(lit) + r"(?![A-Za-z0-9_-])",
                "<host>", s, flags=re.IGNORECASE,
            )
    return s


def build_brief_dict(status: str, info: dict, snap_path: str, plan_path: str | None,
                     plan: dict | None, check_res: dict | None, plan_sha: str | None,
                     groups: dict, crosscheck_ok: bool, registered: dict | None = None,
                     card: str = "", eff: dict | None = None,
                     media_sweep_path: str | None = None) -> dict:
    s = info["summary"]
    # Always derive groups from the actual plan when present so brief never diverges from plan JSON
    if plan and "groups" in plan:
        selected = list(plan["groups"])
    else:
        selected = [g for g in ALL_SELECTABLE_GROUPS if groups.get(g)]
    ext_selected = sorted(g for g in selected if g in EXTENDED_GROUPS)
    red_selected = sorted(g for g in selected if g in RED_GROUPS)
    cs = (check_res or {}).get("summary") or {}
    recs = []
    if plan:
        for r in plan["records"]:
            recs.append({
                "row": r["row"], "chain": r["chain"], "block": r["block"],
                "old": "%#06x" % r["old"], "new": "%#06x" % r["new"],
                "record": "%#010x" % r["word"], "fields": list(r["fields"]),
            })
    lits = collect_brief_literals(eff)
    warnings = [scrub_brief_text(w, literals=lits) for w in list((plan or {}).get("warnings", [])) + list((check_res or {}).get("warnings", []))]
    burnable_only = set(selected) <= set(ALL_BURNABLE_GROUPS)
    invariants = {
        "cold_snapshot": True,
        "stock_iff_layout": s["iff_start"] == fc.IFF_START_STOCK,
        "row_487_blank": s["row_487_blank"],
        "bit5_clear": s["bit5_row"] is None,
        "replay_matches_live_regs": not s["replay_mismatches"],
        "proven_groups_only": (True if set(selected) <= set(PROVEN_GROUPS) else (None if burnable_only else False)),
        "burnable_groups_only": burnable_only,
        "defects_preserved": (
            True if (status in ("ok", "noop") or (status == "hold-check" and bool(plan) and bool(check_res) and not check_res.get("errors")))
            else (None if status == "hold-check" else False)
        ),
        "fbp_pair_expansion_ok": s["fbp_pair_expansion_ok"],
        "pcie_magic_only_bit25": (
            True if (status in ("ok", "noop") or (status == "hold-check" and bool(plan) and bool(check_res) and not check_res.get("errors")))
            else (None if status == "hold-check" else False)
        ),
        "lab_record_order": (
            True if (status == "ok" or (status == "hold-check" and bool(plan) and bool(check_res) and not check_res.get("errors")))
            else None
        ),
        "reserve_rows_ok": (cs.get("rows_left", s["ff_rows_free"]) >= fc.RESERVE_ROWS),
        "node_crosscheck_ok": crosscheck_ok,
        "die_id_omitted": True,
    }
    reg_clean = None
    card_name = card or (registered.get("card", "") if registered else "")
    if registered:
        reg_clean = {
            "card": registered.get("card", card_name),
            "plan_files": registered.get("plan_files", ""),
            "die_dump": registered.get("die_dump", ""),
            "synced_bench": bool(registered.get("synced_bench", False)),
        }
    out = {
        "status": status,
        "card": card_name,
        "sku": "8gb",
        "groups": selected,
        "snapshot_path": os.path.basename(snap_path) if snap_path else "",
        "snapshot_sha256": info["snap_sha"],
        "plan_path": os.path.basename(plan_path) if plan_path else None,
        "plan_sha256": plan_sha,
        "crosscheck_passed": crosscheck_ok,
        "card_summary": {
            "gpc_disable": s["gpc_disable"],
            "gpc_defective": s["gpc_defective"],
            "sm_before": cs.get("sm_ceiling_before", s["sm_now"]),
            "sm_after": cs.get("sm_ceiling_after", s["sm_now"]),
            "sm_ceiling": s["sm_ceiling"],
            "fbp_before": "%#05x" % cs["fbp_before"] if "fbp_before" in cs else s["fbp_disable"],
            "fbp_after": "%#05x" % cs["fbp_after"] if "fbp_after" in cs else s["fbp_disable"],
            "fbp_defective": s["fbp_defective"],
            "gib_before": cs.get("gib_before", s["gib_now"]),
            "gib_after": cs.get("gib_after", s["gib_now"]),
            "pcie_before": cs.get("pcie_before", s["pcie_now"]),
            "pcie_after": cs.get("pcie_after", s["pcie_now"]),
            "ff_used": s["ff_used"],
            "ff_last_used": s["ff_last_used"],
            "ff_next_row": s["ff_next_row"],
            "ff_records_planned": len(recs),
            "ff_rows_left_after": cs.get("rows_left", s["ff_rows_free"]),
            "ff_gaps": s["ff_gaps"],
        },
        "records": recs,
        "invariants": invariants,
        "warnings": warnings,
        "registered": reg_clean,
    }
    if ext_selected:
        out["allow_extended_groups"] = ext_selected
    if plan and isinstance(plan.get("media_keep_off"), dict) and plan["media_keep_off"]:
        out["media_keep_off"] = dict(plan["media_keep_off"])
    if plan and isinstance(plan.get("media_sweep"), dict) and plan["media_sweep"]:
        ms_brief = {k: v for k, v in plan["media_sweep"].items() if k != "die_id"}
        raw_did = plan["media_sweep"].get("die_id")
        if isinstance(raw_did, str) and raw_did.strip():
            ms_brief["die_id_sha256"] = hashlib.sha256(raw_did.strip().encode("ascii")).hexdigest()[:16]
        out["media_sweep"] = ms_brief
        if media_sweep_path:
            out["media_sweep_file"] = os.path.basename(media_sweep_path)
    if red_selected:
        out["allow_red_groups"] = red_selected
    if plan and plan.get("column_writes"):
        out["column_writes"] = [
            {
                "row": cw["row"],
                "bit": cw["bit"],
                "delta_mask": "%#010x" % cw["delta_mask"],
                "before": "%#010x" % cw["before"],
                "after": "%#010x" % cw["after"],
                "field": cw.get("name") or cw.get("field") or cw["group"],
                "group": cw["group"],
            }
            for cw in plan["column_writes"]
        ]
    return out


def format_brief_text(b: dict, title: str = "CIMP PLAN VERIFICATION BRIEF", eff: dict | None = None) -> str:
    lits = collect_brief_literals(eff)
    cs = b["card_summary"]
    inv = b["invariants"]
    L = [
        "=== %s ===" % title,
        "status:           %s" % b["status"],
    ]
    if b.get("card"):
        L.append("card:             %s" % b["card"])
    L.extend([
        "groups:           %s" % (", ".join(b["groups"]) or "none"),
    ])
    if b.get("allow_extended_groups"):
        L.append("allow-groups:     %s" % ", ".join(b["allow_extended_groups"]))
    if b.get("allow_red_groups"):
        L.append("allow-red-groups: %s" % ", ".join(b["allow_red_groups"]))
    if b.get("media_keep_off"):
        ms_sha_short = str((b.get("media_sweep") or {}).get("sha256") or "")[:12]
        mko_keys = ", ".join(sorted(b["media_keep_off"]))
        L.append(
            "media-keep-off:   set (%s; bound to sweep sha256=%s; values not shown, but the record words encode them)"
            % (mko_keys, ms_sha_short or "none")
        )
    if b.get("media_sweep"):
        ms = b["media_sweep"]
        ms_mode = str(ms.get("mode") or "unknown")
        ms_sha = str(ms.get("sha256") or "")
        ms_utc = str(ms.get("utc") or "")
        mode_note = (
            " (owner attestation, NOT a parsed probe log)" if ms_mode == "owner_attestation"
            else (" (parsed probe log)" if ms_mode == "log" else "")
        )
        card_note = (" attested_card=%s" % ms["attested_card"]) if ms.get("attested_card") else ""
        L.append("media-sweep:      mode=%s%s%s sha256=%s utc=%s" % (ms_mode, mode_note, card_note, ms_sha, ms_utc))
    L.extend([
        "snapshot:         %s" % b["snapshot_path"],
        "snapshot-sha256:  %s" % b["snapshot_sha256"],
    ])
    if b.get("plan_path"):
        L.append("plan:             %s" % b["plan_path"])
        L.append("plan-sha256:      %s" % b["plan_sha256"])
    if b.get("repo_head"):
        L.append("repo-git-head:    %s" % b["repo_head"])
    L.extend([
        "compute:          SM %d -> %d (ceiling %d)" % (cs["sm_before"], cs["sm_after"], cs["sm_ceiling"]),
        "memory:           FBP %s -> %s (%d GB -> %d GB)" % (
            cs["fbp_before"], cs["fbp_after"], cs["gib_before"], cs["gib_after"]),
        "pcie:             %s" % ", ".join("%s %d->%d" % (k, cs["pcie_before"][k], cs["pcie_after"][k])
                                            for k in cs["pcie_before"]),
        "ff rows:          %d planned, %d free rows left after (reserve %d)" % (
            cs["ff_records_planned"], cs["ff_rows_left_after"], fc.RESERVE_ROWS),
        "invariants:",
    ])
    for k, v in inv.items():
        if v is None:
            continue
        L.append("  %-26s %s" % (k, "PASS" if v else "FAIL"))
    if b.get("column_writes"):
        L.append("column writes (%d, one-shot delta-only):" % len(b["column_writes"]))
        for i, cw in enumerate(b["column_writes"]):
            L.append("  %2d. row %3d  bit %2d  wdata=%s  %s -> %s  %s (%s)" % (
                i + 1, cw["row"], cw["bit"], cw["delta_mask"], cw["before"], cw["after"],
                cw["field"], cw["group"]))
    if b.get("records"):
        L.append("records (%d):" % len(b["records"]))
        for i, r in enumerate(b["records"]):
            tag = "  <- test row" if i == 0 else ""
            L.append("  %2d. row %3d  %s  c%d b%2d  %s -> %s  %s%s" % (
                i + 1, r["row"], r["record"], r["chain"], r["block"],
                r["old"], r["new"], ",".join(r["fields"]), tag))
    if b.get("controller_status"):
        L.append("live controller status:")
        for ln in scrub_brief_text(b["controller_status"], literals=lits).splitlines():
            L.append("  " + ln)
    if b.get("tool_sha256"):
        L.append("bench burner tools sha256:")
        for rel, sha in sorted(b["tool_sha256"].items()):
            L.append("  %s  %s" % (sha, rel))
    for w in b.get("warnings", []):
        w_clean = re.sub(
            r"(media_keep_off\.(?:nvdec|nvjpg_ofa)\s*\()(?:0x[0-9a-fA-F]+|[0-9]+)(\))",
            r"\1set; value not shown\2",
            scrub_brief_text(w, literals=lits),
        )
        L.append("WARN: %s" % w_clean)
    if b.get("registered"):
        r = b["registered"]
        L.append("registered card:  %s (files=%s, synced=%s)" % (
            r["card"], r["plan_files"], "yes" if r.get("synced_bench") else "no"))
    return "\n".join(L) + "\n"


def print_brief_text(b: dict, eff: dict | None = None) -> None:
    sys.stdout.write(format_brief_text(b, eff=eff))


def write_verification_brief(b: dict, out_dir: str, stage: str = "prehunt", card: str = "",
                             eff: dict | None = None) -> tuple[str, str]:
    """Write mode-0600 JSON and text verification briefs (zero die IDs, no local home/IP leaks)."""
    safe_stage = re.sub(r"[^A-Za-z0-9._-]+", "-", stage or "prehunt").strip("-") or "prehunt"
    safe_card = re.sub(r"[^A-Za-z0-9_]+", "", card or b.get("card") or "")
    prefix = "verify-brief-%s-%s" % (safe_card, safe_stage) if safe_card else "verify-brief-%s" % safe_stage
    base = os.path.abspath(os.path.expanduser(out_dir or "."))
    json_path = os.path.join(base, prefix + ".json")
    txt_path = os.path.join(base, prefix + ".txt")
    title = "CIMP %s%s VERIFICATION BRIEF" % ((safe_card.upper() + " ") if safe_card else "", safe_stage.upper())
    _write_private_bytes(json_path, (json.dumps(b, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    _write_private_bytes(txt_path, format_brief_text(b, title=title, eff=eff).encode("utf-8"), mode=0o600)
    return json_path, txt_path


def backup_existing_plan(plan_path: str) -> str:
    """If plan_path already exists as a regular file (not a symlink), copy it to a mode-0600 backup
    <plan_path>.bak-<YYYYMMDDTHHMMSS> without following symlinks and return the backup path, else ''."""
    if not plan_path:
        return ""
    try:
        st = os.lstat(plan_path)
    except OSError:
        return ""
    if not stat.S_ISREG(st.st_mode):
        return ""
    rfd = os.open(plan_path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st2 = os.fstat(rfd)
        if not stat.S_ISREG(st2.st_mode):
            return ""
        fd_in, rfd = rfd, -1
        with os.fdopen(fd_in, "rb") as rf:
            data = rf.read()
    finally:
        if rfd >= 0:
            os.close(rfd)

    parent = os.path.abspath(os.path.dirname(plan_path) or ".")
    stamp = time.strftime("%Y%m%dT%H%M%S")
    base = "%s.bak-%s" % (plan_path, stamp)
    old = os.umask(0o077)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        wfd = -1
        dst = ""
        for attempt in range(100):
            cand = base if attempt == 0 else "%s.%d" % (base, attempt)
            try:
                wfd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                dst = cand
                break
            except FileExistsError:
                if attempt == 99:
                    raise
        try:
            os.fchmod(wfd, 0o600)
            fd_out, wfd = wfd, -1
            with os.fdopen(fd_out, "wb") as wf:
                wf.write(data)
                wf.flush()
                os.fsync(wf.fileno())
        except BaseException:
            if wfd >= 0:
                os.close(wfd)
            if dst:
                try:
                    os.unlink(dst)
                except OSError:
                    pass
            raise
        _fsync_dir(parent)
    finally:
        os.umask(old)
    return dst


def diff_card_identity(card_cfg: dict, info: dict, snap_path: str = "") -> list[str]:
    """Compare existing card_cfg (gpc, smc, die_dump) against info['summary'] and snap_path basename.
    Returns plain-English change descriptions; empty list if nothing was set yet or nothing changes."""
    if not isinstance(card_cfg, dict) or not isinstance(info, dict):
        return []
    s = info.get("summary") or {}
    diffs: list[str] = []

    old_gpc = (card_cfg.get("gpc") or "").strip()
    new_gpc = (s.get("gpc_disable") or "").strip()
    if old_gpc and new_gpc and old_gpc.lower() != new_gpc.lower():
        diffs.append("gpc: %s -> %s" % (old_gpc, new_gpc))

    old_smc = (card_cfg.get("smc") or "").strip()
    # Only the printed counts can propose an smc: the bench gate greps the live vfi_snap line, and
    # the fuse recount is a different number on cards with aliased-zero SMs.
    snap_sm_now, snap_sm_ceiling = s.get("snap_sm_now"), s.get("snap_sm_ceiling")
    new_smc = ""
    if isinstance(snap_sm_now, int) and isinstance(snap_sm_ceiling, int):
        new_smc = "SM now=%d ceiling=%d" % (snap_sm_now, snap_sm_ceiling)
    if old_smc and new_smc and old_smc != new_smc:
        diffs.append("smc: %s -> %s" % (old_smc, new_smc))

    old_dump = (card_cfg.get("die_dump") or "").strip()
    new_dump = os.path.basename(snap_path) if snap_path else ""
    if old_dump and new_dump and old_dump != new_dump:
        diffs.append("die_dump: %s -> %s" % (old_dump, new_dump))

    return diffs


def register_card_plan(cimp_mod, profile: str, eff: dict, card_label: str, info: dict,
                       snap_path: str, plan_path: str, plan_sha: str,
                       bdf: str = "", plan_remote: str = "", sync_bench: bool = False,
                       media_sweep_path: str = "") -> dict:
    if not card_label:
        raise SystemExit("cimp plan --register: pass --card <label> or set a default card in `cimp config`")
    if not re.fullmatch(r"[A-Za-z0-9_]+", card_label):
        raise SystemExit("card label %r: letters, digits and _ only" % card_label)
    plan_abs = os.path.abspath(plan_path)
    snap_abs = os.path.abspath(snap_path)
    plan_local = os.path.dirname(plan_abs)
    plan_name = os.path.basename(plan_abs)
    snap_name = os.path.basename(snap_abs)
    if plan_name == snap_name:
        raise SystemExit("cimp plan --register: plan and snapshot have the same filename (%s)" % plan_name)
    ms_abs = ""
    ms_name = ""
    ms_sha = ""
    if media_sweep_path:
        ms_abs = os.path.abspath(os.path.expanduser(media_sweep_path))
        ms_name = os.path.basename(ms_abs)
        if ms_name in (plan_name, snap_name):
            raise SystemExit("cimp plan --register: media sweep filename (%s) collides with plan or snapshot" % ms_name)
        ms_sha = fc.sha256_file(ms_abs).lower()
    snap_in_local = os.path.join(plan_local, snap_name)
    if os.path.abspath(snap_in_local) != snap_abs:
        _write_private_bytes(snap_in_local, info["snap_raw"], mode=0o600)
        if fc.sha256_file(snap_in_local) != info["snap_sha"]:
            raise SystemExit("cimp plan --register: copied snapshot checksum mismatch")

    data = cimp_mod.load_file() or {"version": cimp_mod.VERSION, "default_profile": profile, "profiles": {}}
    prof = dict(data["profiles"].get(profile, {}))
    cards = dict(prof.get("cards", {}) or {})
    c = dict(cards.get(card_label, {}))
    s = info["summary"]
    c.setdefault("tag", "card %s" % card_label)
    c["gpc"] = s["gpc_disable"]
    snap_sm_now, snap_sm_ceiling = s.get("snap_sm_now"), s.get("snap_sm_ceiling")
    if not isinstance(snap_sm_now, int) or not isinstance(snap_sm_ceiling, int):
        # Lead with the remedy: the TUI logs only the first line, so the action has to be at the front
        # to survive the width of the Stage 2 log (the CLI prints the whole message either way).
        raise SystemExit(
            "cimp plan --register: re-read the card with the current vfi_snap.py "
            "(./cimp plan --snap, or Stage 1 [R] in ./cimp start) and register again: the snapshot "
            "carries no printed SM counts (sm_status_now / sm_ceiling_nondefective, and no registers "
            "to recompute them), so no smc can be stored that would match vfi_snap.py output on the bench"
        )
    c["smc"] = "SM now=%d ceiling=%d" % (snap_sm_now, snap_sm_ceiling)
    if bdf:
        c["bdf"] = vb.bdf_type(bdf)
    rdir = plan_remote or c.get("plan_remote") or os.path.join(eff["bench_dir"], "plans", card_label)
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", rdir or ""):
        raise SystemExit("cimp plan --register: unsafe plan_remote path %r" % rdir)
    c["plan_local"] = plan_local
    c["plan_remote"] = rdir
    c["plan_files"] = "%s %s" % (plan_name, snap_name)
    c["die_dump"] = snap_name
    c["plan_sha256"] = plan_sha
    c["snapshot_sha256"] = info["snap_sha"]
    die_sha = str(info.get("die_id_sha256") or s.get("die_id_sha256") or "").strip().lower()
    if not die_sha and snap_abs:
        try:
            die_sha = str(snapshot_die_id_sha256(snap_abs) or "").strip().lower()
        except Exception:
            die_sha = ""
    if die_sha:
        c["die_id_sha256"] = die_sha
    if ms_abs:
        c["media_sweep"] = ms_abs
    else:
        c.pop("media_sweep", None)
    cards[card_label] = c
    prof["cards"] = cards
    prof.setdefault("card", card_label)
    data["profiles"][profile] = prof
    data.setdefault("default_profile", profile)
    data["version"] = cimp_mod.VERSION
    cfg_saved = cimp_mod.save_file(data)
    eff2, _src, cards2 = cimp_mod.resolve(profile)
    cimp_mod.generate(profile, eff2, cards2)

    synced = False
    if sync_bench:
        q = cimp_mod.shell_q
        cimp_mod.ensure_session_ssh_password(profile, eff2)
        _gen, env, batch = _bench_env(cimp_mod, profile, eff2, cards2)
        rc = subprocess.run(["ssh"] + batch + ["cimp-bench", "mkdir -p -m 700 %s" % q(rdir)],
                            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if rc.returncode != 0:
            raise SystemExit("cimp plan --sync-bench: mkdir %s failed: %s" % (rdir, (rc.stderr or rc.stdout).strip()))
        scp_files = [plan_abs, snap_in_local]
        if ms_abs:
            scp_files.append(ms_abs)
        rc = subprocess.run(["scp", "-q"] + scp_files + ["cimp-bench:%s/" % rdir],
                            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if rc.returncode != 0:
            raise SystemExit("cimp plan --sync-bench: scp failed: %s" % (rc.stderr or rc.stdout).strip())
        verify_cmd = "chmod 600 %s %s && cd %s && sha256sum %s %s" % (
            q(os.path.join(rdir, plan_name)), q(os.path.join(rdir, snap_name)),
            q(rdir), q(plan_name), q(snap_name))
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", verify_cmd],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp plan --sync-bench: remote sha256sum failed: %s" % (p.stderr or p.stdout).strip())
        got = {}
        for ln in p.stdout.splitlines():
            parts = ln.strip().split(None, 1)
            if len(parts) == 2:
                got[parts[1].lstrip("*")] = parts[0].lower()
        if got.get(plan_name) != plan_sha or got.get(snap_name) != info["snap_sha"]:
            raise SystemExit("cimp plan --sync-bench: remote SHA-256 mismatch after copy")
        if ms_abs:
            rmsweep = os.path.join(rdir, ms_name)
            p_cm = subprocess.run(["ssh"] + batch + ["cimp-bench", "chmod 600 %s" % q(rmsweep)],
                                  env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            if p_cm.returncode != 0:
                raise SystemExit("cimp plan --sync-bench: chmod 600 media sweep failed: %s"
                                 % (p_cm.stderr or p_cm.stdout).strip())
            p_ms = subprocess.run(["ssh"] + batch + ["cimp-bench", "sha256sum %s" % q(rmsweep)],
                                  env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            if p_ms.returncode != 0:
                raise SystemExit("cimp plan --sync-bench: remote media sweep sha256sum failed: %s"
                                 % (p_ms.stderr or p_ms.stdout).strip())
            got_ms = {}
            for ln in p_ms.stdout.splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2:
                    got_ms[parts[1].lstrip("*")] = parts[0].lower()
            if got_ms.get(rmsweep) != ms_sha:
                raise SystemExit("cimp plan --sync-bench: remote media sweep SHA-256 mismatch after copy")
        synced = True

    snap_canon = canonical_snapshot_sha256(info.get("snap_obj") or snap_path)
    snap_die = snapshot_die_id_sha256(info.get("snap_obj") or snap_path)
    clear_replan_required_for_new_plan(
        cimp_mod, profile, new_plan_sha256=plan_sha, new_snapshot_sha256=info["snap_sha"],
        card_label=card_label, cfg=eff2,
        new_snapshot_canonical_sha256=snap_canon, new_snapshot_path=snap_path,
        die_id_sha256=snap_die,
    )
    return {
        "card": card_label,
        "config_file": cfg_saved,
        "plan_local": plan_local,
        "plan_remote": rdir,
        "plan_files": c["plan_files"],
        "die_dump": snap_name,
        "media_sweep": ms_abs,
        "synced_bench": synced,
    }


def build_parser():
    sp = argparse.ArgumentParser(
        prog="cimp plan",
        description="Inspect a cold vfi_snap.py --rows snapshot, select unlock groups, compute and cross-check a fuse plan.",
    )
    sp.add_argument("snapshot_pos", nargs="?", metavar="SNAPSHOT",
                    help="cold vfi_snap.py --rows snapshot JSON (or use --snap to capture one on the bench)")
    sp.add_argument("--snapshot", dest="snapshot_opt", metavar="PATH", help="cold snapshot JSON path")
    sp.add_argument("--snap", action="store_true",
                    help="capture a fresh cold vfi_snap.py --rows snapshot from the bench first")
    sp.add_argument("--ext", action="store_true",
                    help="with --snap: pass --ext to vfi_snap.py to capture the 12 extended MIG/Media/NVLink registers")
    sp.add_argument("--card", default=None, help="card label in the CiMP profile (default: profile card)")
    sp.add_argument("--bdf", default="", help="PCI address on the bench (for --snap or --register)")
    sp.add_argument("--label", default="cold", help="snapshot label when using --snap (default: cold)")
    sp.add_argument("--outdir", default="",
                    help="directory for generated plan (and captured snapshot); default <profile_dir>/plans (mode 0700); "
                         "refused inside a git checkout unless that directory is gitignored")
    sp.add_argument("--out", default="", help="output plan JSON path (mode 0600)")
    sp.add_argument("--inspect-only", action="store_true", help="inspect the snapshot only; do not write a plan")
    sp.add_argument("--all-fuses", action="store_true",
                    help="also print all 9 catalog fuse groups (green core/opt-in and red locked) decoded from replay")
    sp.add_argument("--compute", dest="compute", action="store_true", default=None, help="include compute unlock (default)")
    sp.add_argument("--no-compute", dest="compute", action="store_false", help="exclude compute unlock")
    sp.add_argument("--memory", dest="memory", action="store_true", default=None, help="include 80 GB memory unlock (default)")
    sp.add_argument("--no-memory", dest="memory", action="store_false", help="exclude memory unlock")
    sp.add_argument("--pcie", dest="pcie", action="store_true", default=None, help="include PCIe Gen4 unlock (default)")
    sp.add_argument("--no-pcie", dest="pcie", action="store_false", help="exclude PCIe unlock")
    sp.add_argument("--allow-group", action="append", default=[], choices=list(EXTENDED_GROUPS) + list(RED_GROUPS),
                    help="opt-in extended or Red unlock group (repeatable; OFF by default)")
    sp.add_argument("--allow-red-group", action="append", default=[], choices=list(RED_GROUPS),
                    help="opt-in Red unlock group (repeatable; OFF by default)")
    sp.add_argument("--mig", "--sys-pipe", dest="sys_pipe", action="store_true", default=False,
                    help="opt-in MIG / SYS_PIPE unlock (OFF by default; alias for --allow-group sys_pipe)")
    sp.add_argument("--nvdec", dest="nvdec", action="store_true", default=False,
                    help="opt-in NVDEC 5x video decode unlock (OFF by default; alias for --allow-group nvdec)")
    sp.add_argument("--nvjpg-ofa", dest="nvjpg_ofa", action="store_true", default=False,
                    help="opt-in NVJPG + OFA media pair unlock (OFF by default; alias for --allow-group nvjpg_ofa)")
    sp.add_argument("--speed-select", dest="speed_select", action="store_true", default=False,
                    help="Red FF opt-in: clear CMP compute speed selects (C2/O78-79)")
    sp.add_argument("--reconfig", dest="reconfig", action="store_true", default=False,
                    help="Red FF opt-in: clear non-zero RECONFIG blocks (C1/O24..O28)")
    sp.add_argument("--nvlink", dest="nvlink", action="store_true", default=False,
                    help="Red FF opt-in: clear OPT_NVLINK_DISABLE (needs NVLink bridge + U11 mod on 8 GB cards)")
    sp.add_argument("--a100-devid", dest="a100_devid", action="store_true", default=False,
                    help="Red FF opt-in: rebrand DEVIDA/DEVIDB to A100 0x20B5/0x20F5 (or --devid-target 0x20c2)")
    sp.add_argument("--devid-target", dest="devid_target", default=None,
                    help="with --a100-devid: target DEVIDA hex (0x20b5 default, or 0x20c2 rollback)")
    sp.add_argument("--no-devidb", dest="no_devidb", action="store_true", default=False,
                    help="with --a100-devid: write only C2/O37 DEVIDA and leave C2/O38 DEVIDB unchanged")
    sp.add_argument("--col-ecc", dest="col_ecc", action="store_true", default=False,
                    help="Red column opt-in: set OPT_ECC_EN (rows 6/7 bit 28, delta-only)")
    sp.add_argument("--col-row-remap", dest="col_row_remap", action="store_true", default=False,
                    help="Red column opt-in: set OPT_ROW_REMAPPER_EN (rows 48/49 bit 5, delta-only)")
    sp.add_argument("--col-fp64", dest="col_fp64", action="store_true", default=False,
                    help="Red column opt-in: set FP64 speed-select control undo (rows 6/7 bit 27, delta-only)")
    sp.add_argument("--col-opengl", dest="col_opengl", action="store_true", default=False,
                    help="Red column opt-in: set OPT_OPENGL_EN (rows 6/7 bit 18, delta-only)")
    sp.add_argument("--media-keep-off-nvdec", type=vb.nvdec_keep_off_type, default=None,
                    help="5-bit NVDEC keep-off mask from volatile functional sweep (0..31 or 0x00..0x1f; required with --nvdec)")
    sp.add_argument("--media-keep-off-nvjpg-ofa", type=vb.nvjpg_ofa_keep_off_type, default=None,
                    help="NVJPG/OFA keep-off bit from volatile functional sweep (0 or 1; required with --nvjpg-ofa)")
    sp.add_argument("--media-sweep", default=None,
                    help="path to ga100-media-sweep-v1 JSON sweep artifact (required with --nvdec or --nvjpg-ofa)")
    sp.add_argument("--interactive", action="store_true", help="prompt for each feature group")
    sp.add_argument("--yes", action="store_true", help="no prompts: use flags (default: compute + memory + pcie)")
    sp.add_argument("--register", action="store_true",
                    help="register card.<label> (gpc, smc, plan_local, plan_remote, plan_files, die_dump, sha256s) in CiMP config")
    sp.add_argument("--plan-remote", default="", help="bench dir for plan_remote when using --register")
    sp.add_argument("--sync-bench", action="store_true",
                    help="with --register: copy plan and snapshot to plan_remote on the bench and verify sha256sum")
    sp.add_argument("--brief", action="store_true", help="print a concise verification brief for pre-burn cross-check")
    sp.add_argument("--json", action="store_true", help="print the verification summary as JSON")
    return sp


def _is_git_marker(marker: str) -> bool:
    """True when git itself would stop at this .git: a gitdir file or link (counted, fails closed) or a directory
    with HEAD. A stray .git directory without HEAD is not a repository; git walks past it and so do we."""
    if os.path.islink(marker) or os.path.isfile(marker):
        return True
    return os.path.isdir(marker) and os.path.lexists(os.path.join(marker, "HEAD"))


def _git_checkout_root(path: str) -> str:
    d = os.path.abspath(os.path.expanduser(path or "."))
    while True:
        if _is_git_marker(os.path.join(d, ".git")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            return ""
        d = nd


def untracked_output_refusal(path: str, *, is_dir: bool, what: str) -> str:
    """'' when path (a file, or a directory when is_dir) is outside any git checkout or gitignored there; else REFUSED.

    Snapshots carry die-ID fuse rows and plans name the card: they must never land where `git add` would pick them up.
    Fails closed when git cannot answer.
    """
    target = os.path.abspath(os.path.expanduser(path or "."))
    root = _git_checkout_root(target)
    if not root:
        return ""
    probe = os.path.join(target, ".cimp-outdir-probe") if is_dir else target
    try:
        r = subprocess.run(["git", "-C", root, "check-ignore", "--no-index", "--", probe],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        ignored = r.returncode == 0 and bool(r.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        ignored = False
    if ignored:
        return ""
    return (
        "REFUSED: %s %s is inside the git checkout %s and not gitignored; snapshots and plans hold card-identifying "
        "data and must never be committed: omit it to use the profile plans dir (<profile_dir>/plans, mode 0700) or "
        "pass a path outside the checkout" % (what, target, root)
    )


def default_plans_dir(cimp_mod, profile: str) -> str:
    """<profile_dir>/plans, the same directory the TUI and `cimp burn verify --capture` use, created mode 0700."""
    pbase = ""
    if hasattr(cimp_mod, "profile_dir"):
        pbase = cimp_mod.profile_dir(profile) or ""
    if not pbase and hasattr(cimp_mod, "work_dir"):
        pbase = cimp_mod.work_dir(profile) or ""
    if not pbase:
        pbase = os.path.dirname(cimp_mod.config_path())
    d = os.path.join(pbase, "plans")
    if not os.path.isdir(d):
        old = os.umask(0o077)
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        finally:
            os.umask(old)
        os.chmod(d, 0o700)
    return d


def run_plan(cimp_mod, a) -> int:
    eff, _src, cards = cimp_mod.resolve(a.profile)
    card_label = a.card or eff.get("card") or ""
    snap_path = a.snapshot_opt or a.snapshot_pos or ""
    raw_outdir = (getattr(a, "outdir", "") or "").strip()
    for chk_path, chk_dir, chk_what in (
        (raw_outdir, True, "--outdir"),
        ((getattr(a, "out", "") or "").strip(), False, "--out"),
        (snap_path if a.snap else "", False, "snapshot output path"),
    ):
        why_out = untracked_output_refusal(chk_path, is_dir=chk_dir, what=chk_what) if chk_path else ""
        if why_out:
            print(why_out)
            return 1
    a.outdir = raw_outdir

    if a.snap:
        if snap_path:
            snap_target_check = os.path.abspath(os.path.expanduser(snap_path))
            if os.path.lexists(snap_target_check):
                print(
                    "REFUSED: snapshot output path %s already exists; never overwrite existing snapshot evidence "
                    "(omit the path to write a fresh timestamped file, or pass a new path)" % snap_target_check
                )
                return 1
        want_ext = bool(
            getattr(a, "ext", False)
            or getattr(a, "allow_group", None)
            or getattr(a, "sys_pipe", False)
            or getattr(a, "nvdec", False)
            or getattr(a, "nvjpg_ofa", False)
        )
        snap_path = capture_cold_snapshot(
            cimp_mod, a.profile, eff, cards, card_label=card_label,
            bdf=a.bdf, label=a.label, out_path=snap_path, outdir=a.outdir or default_plans_dir(cimp_mod, a.profile),
            ext=want_ext,
        )
    elif not snap_path:
        cc = cards.get(card_label, {}) if card_label else {}
        if cc.get("plan_local") and cc.get("die_dump"):
            snap_path = os.path.join(cc["plan_local"], cc["die_dump"])
        else:
            raise SystemExit("cimp plan: pass a cold vfi_snap.py --rows snapshot JSON, or --snap to capture one")

    try:
        info = inspect_snapshot(snap_path)
    except (OSError, ValueError) as e:
        print("REFUSED: %s" % e)
        return 1

    if a.inspect_only:
        b = build_brief_dict("inspect", info, snap_path, None, None, None, None,
                             {g: (g in PROVEN_GROUPS) for g in ALL_BURNABLE_GROUPS}, crosscheck_ok=False, eff=eff)
        if a.json:
            print(json.dumps(b, indent=1, sort_keys=True))
        else:
            print_inspection(info, snap_path)
            if getattr(a, "all_fuses", False):
                print_extended_fuse_table(info)
        return 0

    try:
        ok_unid, unid_msg = check_unidentified_owed_records(cimp_mod, profile=a.profile)
        if not ok_unid:
            print(unid_msg)
            return 1
        ok_ext, ext_msg = check_no_extended_state(cimp_mod, a.profile, cfg=eff)
        if not ok_ext:
            print(ext_msg)
            return 1
        pp_plan = get_partial_pending(cimp_mod, a.profile, card_label, cfg=eff)
        if pp_plan and isinstance(pp_plan[0], dict) and not pp_plan[0].get("corrupt") and not pp_plan[0].get("conflict"):
            print("REFUSED: " + format_partial_pending_warning(pp_plan[0]))
            return 1
        ok_verify, verify_msg = check_verify_not_owed(cimp_mod, a.profile, card_label, cfg=eff)
        if not ok_verify:
            print(verify_msg)
            return 1
        snap_canon = canonical_snapshot_sha256(info.get("snap_obj") or snap_path)
        snap_die = snapshot_die_id_sha256(info.get("snap_obj") or snap_path)
        ok_media, media_msg = check_media_functional_not_owed(
            cimp_mod, a.profile, card_label, cfg=eff,
            die_id_sha256=snap_die, snapshot_path=snap_path,
        )
        if not ok_media:
            print(media_msg)
            return 1
        ok_replan, replan_msg = check_plan_not_abandoned(
            cimp_mod, a.profile, snapshot_sha256=info["snap_sha"],
            snapshot_canonical_sha256=snap_canon, snapshot_path=snap_path,
            card_label=card_label, die_id_sha256=snap_die,
            cfg=eff, allow_fresh_replan=True,
        )
        if not ok_replan:
            print(replan_msg)
            return 1
    except BenchIdentityConflictError as e:
        print(str(e))
        return 1

    if not a.json and not a.brief:
        if (
            not (eff.get("bench_id") or "").strip()
            and not (eff.get("bench_mac") or eff.get("wol_mac") or "").strip()
        ):
            print(
                "NOTE: profile %r has no bench_id or bench_mac/wol_mac configured; "
                "set `./cimp --profile %s config --set bench_mac=<mac>` (or run `./cimp --profile %s config --init-bench-id`) "
                "before running hunt, burn, or cycle commands."
                % (a.profile, a.profile, a.profile)
            )
        print_inspection(info, snap_path)

    groups = select_groups(a, info)
    if not any(groups.values()):
        print("REFUSED: no feature groups selected (choose at least one of %s)" % ", ".join(ALL_BURNABLE_GROUPS))
        return 1

    ext_selected = sorted(g for g in EXTENDED_GROUPS if groups.get(g))
    red_selected = sorted(g for g in RED_GROUPS if groups.get(g))
    for g in ext_selected:
        ok_regs, _missing = _snapshot_extended_regs_ok(info, g)
        if not ok_regs:
            print("REFUSED: Snapshot lacks live %s registers (re-read card with Stage 1 [E] or vfi_snap.py --rows --ext first)" % g)
            return 1
    if "nvlink" in red_selected:
        ok_regs, _missing = _snapshot_extended_regs_ok(info, "sys_pipe")
        if not ok_regs:
            print("REFUSED: Snapshot lacks live NVLink/SYS_PIPE registers (re-read card with Stage 1 [E] or vfi_snap.py --rows --ext first)")
            return 1
    if ext_selected or red_selected:
        ok_green_cli, pending_green_cli = check_green_complete_for_ext(info, selected_groups=groups)
        if not ok_green_cli:
            print("REFUSED: extended/Red groups (%s) require Green (compute/memory/pcie) already complete on card "
                  "or selected in the same plan (pass --compute --memory --pcie on CLI for a 1-shot plan, "
                  "or use Stage 2 [R] -> ALL in the TUI): %s"
                  % (", ".join(ext_selected + red_selected), "; ".join(pending_green_cli[:3])))
            return 1
    devid_target_val = None
    raw_dt = getattr(a, "devid_target", None)
    if raw_dt is not None and str(raw_dt).strip():
        try:
            devid_target_val = int(str(raw_dt).strip(), 0)
        except ValueError:
            print("REFUSED: invalid --devid-target %r (expected 0x20b5 or 0x20c2)" % raw_dt)
            return 1
        if devid_target_val not in (0x20B5, 0x20C2):
            print("REFUSED: unsupported --devid-target %#06x (allowed: 0x20b5, 0x20c2)" % devid_target_val)
            return 1

    selected_list = [g for g, on in groups.items() if on]
    media_selected = [g for g in MEDIA_GROUPS if groups.get(g)]
    raw_mko = {}
    if getattr(a, "media_keep_off_nvdec", None) is not None:
        raw_mko["nvdec"] = a.media_keep_off_nvdec
    if getattr(a, "media_keep_off_nvjpg_ofa", None) is not None:
        raw_mko["nvjpg_ofa"] = a.media_keep_off_nvjpg_ofa
    raw_ms = (getattr(a, "media_sweep", None) or "").strip()
    can_prompt_media = bool(a.interactive) or (
        not a.yes and not a.brief and not a.json and sys.stdin.isatty() and sys.stdout.isatty()
    )
    if can_prompt_media and media_selected:
        if not raw_ms:
            try:
                ans_ms = input("  Path to ga100-media-sweep-v1 JSON sweep artifact (empty aborts): ").strip()
            except EOFError:
                ans_ms = ""
            if not ans_ms:
                print("REFUSED: %s requires --media-sweep <file> (ga100-media-sweep-v1 JSON)" % ", ".join(media_selected))
                return 1
            raw_ms = ans_ms
        exp_snap_sha = str(info.get("snap_sha") or "").strip().lower() or None
        try:
            exp_die_id = fc.snap_die_id(info["snap"]) if isinstance(info.get("snap"), dict) else None
            raw_ms, _ms_preview = validate_media_sweep_file(
                raw_ms, selected_list, expected_die_id=exp_die_id, expected_snap_sha256=exp_snap_sha,
                expected_snap_utc=info.get("snap"),
            )
        except (ValueError, fc.PlanError) as e:
            print("REFUSED: %s" % e)
            return 1
        for mg in MEDIA_GROUPS:
            if groups.get(mg) and mg not in raw_mko:
                if mg == "nvdec":
                    prompt_s = "  NVDEC media_keep_off mask from volatile functional sweep (0..31 or 0x00..0x1f; empty aborts): "
                else:
                    prompt_s = "  NVJPG/OFA media_keep_off from volatile functional sweep (0=enable pair, 1=keep off; empty aborts): "
                try:
                    ans = input(prompt_s).strip()
                except EOFError:
                    ans = ""
                if not ans:
                    print("REFUSED: %s requires an explicit media_keep_off value from a volatile functional sweep" % mg)
                    return 1
                try:
                    raw_mko[mg] = parse_media_keep_off_value(mg, ans)
                except ValueError as e:
                    print("REFUSED: %s" % e)
                    return 1
    exp_snap_sha = str(info.get("snap_sha") or "").strip().lower() or None
    try:
        exp_die_id = fc.snap_die_id(info["snap"]) if (media_selected and isinstance(info.get("snap"), dict)) else None
        mko_clean = normalize_media_keep_off(raw_mko, selected_list)
        ms_abs, _ms_info = validate_media_sweep_file(
            raw_ms, selected_list, media_keep_off=mko_clean,
            expected_die_id=exp_die_id, expected_snap_sha256=exp_snap_sha,
            expected_snap_utc=info.get("snap"),
        )
    except (ValueError, fc.PlanError) as e:
        print("REFUSED: %s" % e)
        return 1

    built = build_plan_from_snapshot(
        info, groups, media_keep_off=mko_clean, media_sweep_path=ms_abs,
        allow_red_groups=red_selected or None,
        devid_target=devid_target_val,
        include_devidb=not bool(getattr(a, "no_devidb", False)),
    )
    state = built["state"]
    plan_bytes = built["plan_bytes"]
    detail = built["detail"]
    if state == "noop":
        b = build_brief_dict("noop", info, snap_path, None, None, None, None, groups, crosscheck_ok=True, eff=eff,
                             media_sweep_path=ms_abs)
        if a.json:
            print(json.dumps(b, indent=1, sort_keys=True))
        elif a.brief:
            print_brief_text(b, eff=eff)
        else:
            print("NO-OP: the card already matches all selected targets (%s); nothing to burn."
                  % ", ".join(g for g in ALL_SELECTABLE_GROUPS if groups.get(g)))
        return 0
    if state != "ok" or plan_bytes is None:
        print("REFUSED: planner failed: %s" % detail)
        return 1

    plan = built["plan"]
    check_res = built["check"]

    if a.out:
        out_path = os.path.abspath(os.path.expanduser(a.out))
    else:
        stem = card_label or re.sub(r"\.json$", "", os.path.basename(snap_path))
        out_path = os.path.abspath(os.path.join(
            os.path.expanduser(a.outdir or default_plans_dir(cimp_mod, a.profile)), "%s-plan.json" % stem))
    if os.path.abspath(out_path) == os.path.abspath(snap_path):
        print("REFUSED: --out must not overwrite the snapshot file")
        return 1
    _write_private_bytes(out_path, plan_bytes, mode=0o600)

    check_lines = []
    check_rc = vb.cmd_check(
        argparse.Namespace(
            plan=out_path,
            snapshot=snap_path,
            allow_group=list(ext_selected) + list(red_selected),
            media_keep_off_nvdec=(mko_clean or {}).get("nvdec"),
            media_keep_off_nvjpg_ofa=(mko_clean or {}).get("nvjpg_ofa"),
            media_sweep=ms_abs,
        ),
        log=check_lines.append,
    )
    if check_rc != 0:
        try:
            os.unlink(out_path)
        except OSError:
            pass
        for ln in check_lines:
            print(ln)
        return check_rc

    plan_sha = fc.sha256_file(out_path)
    ok_rp_plan, rp_plan_msg = check_plan_not_abandoned(
        cimp_mod, a.profile, plan_sha256=plan_sha, snapshot_sha256=info["snap_sha"],
        snapshot_canonical_sha256=snap_canon, snapshot_path=snap_path,
        card_label=card_label, die_id_sha256=snap_die,
        cfg=eff, allow_fresh_replan=True,
    )
    if not ok_rp_plan:
        try:
            os.unlink(out_path)
        except OSError:
            pass
        print(rp_plan_msg)
        return 1
    reg = None
    if a.register:
        reg = register_card_plan(
            cimp_mod, a.profile, eff, card_label, info, snap_path, out_path, plan_sha,
            bdf=a.bdf, plan_remote=a.plan_remote, sync_bench=a.sync_bench,
            media_sweep_path=ms_abs or "",
        )
    else:
        clear_replan_required_for_new_plan(
            cimp_mod, a.profile, new_plan_sha256=plan_sha, new_snapshot_sha256=info["snap_sha"],
            card_label=card_label, cfg=eff,
            new_snapshot_canonical_sha256=snap_canon, new_snapshot_path=snap_path,
            die_id_sha256=snap_die,
        )

    b = build_brief_dict("ok", info, snap_path, out_path, plan, check_res, plan_sha,
                         groups, crosscheck_ok=True, registered=reg, eff=eff,
                         media_sweep_path=ms_abs)
    if a.json:
        print(json.dumps(b, indent=1, sort_keys=True))
    elif a.brief:
        print_brief_text(b, eff=eff)
    else:
        print("")
        for ln in check_lines:
            print(ln)
        print("saved plan: %s (mode 0600)" % out_path)
        if reg:
            print("registered card.%s in %s (plan_local=%s, plan_remote=%s, die_dump=%s%s)"
                  % (reg["card"], reg["config_file"], reg["plan_local"], reg["plan_remote"], reg["die_dump"],
                     ", synced to bench" if reg["synced_bench"] else ""))
            if not reg["synced_bench"]:
                print("note: copy %s to %s on the bench (or re-run with --sync-bench) before hunting or burning"
                      % (reg["plan_files"], reg["plan_remote"]))
    return 0


def main(cimp_mod, profile: str, argv: list[str]) -> int:
    sp = build_parser()
    a = sp.parse_args(argv)
    a.profile = profile
    return run_plan(cimp_mod, a)
