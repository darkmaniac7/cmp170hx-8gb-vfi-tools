#!/usr/bin/env python3
"""Read-only HBM bad-block triage, physical-address mapper, and per-card retirement kit generator.

Parses memtest_vulkan logs (and cuda_memtest logs or explicit hex offsets), checks whether errors are
fixed-address / single-bit or scattered, maps Vulkan/CUDA logical buffer offsets to physical HBM
frames using open-kernel-module HBM_DIAG traces, computes page-aligned retirement ranges at 64 KiB,
256 KiB and 2 MiB granularity, and optionally exports a private per-card GA100 open-kernel-module
page-retirement kit behind fail-closed safety gates.

Read-only on GPU, driver, and kernel state. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
from collections import Counter

GRANULARITIES = (
    ("64k", 64 * 1024, 16, "64 KiB"),
    ("256k", 256 * 1024, 18, "256 KiB"),
    ("2m", 2 * 1024 * 1024, 21, "2 MiB"),
)
GRAN_MAP = {k: (sz, sh, lbl) for k, sz, sh, lbl in GRANULARITIES}

PAGE_SIZE_64K = 64 * 1024
FENCEABLE_VERDICTS = frozenset({"FIXED_SINGLE_BIT", "FIXED_CLUSTERED"})
# GA100 open kernel module hard cap: kmemsysGetMaximumBlacklistPages_GA100() returns
# NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES (512). Returning > 512 triggers NV_ERR_BUFFER_TOO_SMALL
# and causes memmgrGetBlackListPagesForHeap_GM107() to silently drop the entire blacklist.
GA100_DRIVER_MAX_BLACKLIST_PAGES = 512
MAX_SAFE_RETIRE_PAGES_64K = 256
MAX_VRAM_GIB = 1024.0

# Regexes covering memtest_vulkan (v0.5/v0.6) and cuda_memtest error formats.
R_HEX_U64 = re.compile(r"(?:0[xX])?[0-9a-fA-F]{1,16}")
R_RANGE = re.compile(r"(0x[0-9a-fA-F]+)\s*(?:\.\.=|\.\.|-)\s*(0x[0-9a-fA-F]+)")
R_RANGE_ARG = re.compile(
    r"((?:0[xX])?[0-9a-fA-F]{1,16})\s*(?:\.\.=|\.\.|-)\s*((?:0[xX])?[0-9a-fA-F]{1,16})"
)
R_ADDR_LABELED = re.compile(
    r"(?:buffer\s+offset|offset|address|addr|at)\s*[:=@]?\s*(0x[0-9a-fA-F]{4,16})\b", re.I
)
R_EXP_ACT = re.compile(
    r"expected\s*[:=]?\s*(0x[0-9a-fA-F]+).*?(?:actual|got|read)\s*[:=]?\s*(0x[0-9a-fA-F]+)", re.I
)
R_BIT_TOG = re.compile(r"\b(\d+)\s+bits?\s+(?:toggled|flipped|err(?:or)?s?)\b", re.I)
R_ITER = re.compile(
    r"(?:\b(?:iteration|iter)\s*[:=#]?\s*(\d+)\b|\b(\d+)\s+iteration\.?\b)",
    re.I,
)
R_VALUES_RANGE = re.compile(r"^\s*values?\s+range\s*:", re.I)
R_STATS_ROW = re.compile(r"^(\s*(?:SinglIdx|TogglCnt|1sInValu|0x1\?))\s*(.*)$")
R_MODE = re.compile(r"\b(INITIAL_READ|NEXT_RE_READ)\b")
R_PLAIN_HEX = re.compile(r"^\s*(0x[0-9a-fA-F]{4,16})\s*$")
R_SINGLE_BIT_TAG = re.compile(r"\bSINGLE[_\s-]?BIT\b", re.I)
R_MULTI_BIT_TAG = re.compile(r"\bMULTI[_\s-]?BIT\b", re.I)
R_PASS_LINE = re.compile(
    r"(?:Standard\s+5-minute\s+test\s+PASSed\b|\bpassed\s+with\s+0\s+errors?\b)",
    re.I,
)
R_ZERO_ERROR_PHRASE = re.compile(r"\b0\s+errors?\b|\berrors?\s*[:=]\s*0\b|\bno\s+(?:any\s+)?errors?\b", re.I)
R_FAIL_LINE = re.compile(r"\bFAIL(?:ed|ED)?\b|ERROR|Errors address range|SINGLE_BIT", re.I)
R_DIE_ID = re.compile(r"^[0-9a-fA-F]{16,64}$")
R_DRIVER_LOAD = re.compile(r"loading\s+NVIDIA\s+UNIX\b.*?Kernel\s+Module\s+(?:for\s+\S+\s+)?([0-9]+\.[0-9]+(?:\.[0-9]+)*)", re.I)
R_DRIVER_VER_LINE = re.compile(r"(?:Driver\s+Version|driver_version)\s*[:=]\s*([0-9]+\.[0-9]+(?:\.[0-9]+)*)", re.I)
R_ECC_MODE_LINE = re.compile(r"(?:ecc\.mode\.current|ECC\s+Mode(?:\s*\(Current\))?)\s*[:=]\s*\[?\s*(Enabled|Disabled|ON|OFF|N/A)\s*\]?", re.I)
R_HBM_BLACKLIST_LINE = re.compile(r"\bHBM_BLACKLIST\b(?P<mid>.*?)\bretired\s+(?P<cnt>\d+)\s+64\s*KiB\s+page", re.I)
R_INLINE_BDF = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{4,8}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]\b")
R_INLINE_UUID = re.compile(
    r"\bGPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    re.I,
)
R_INLINE_GPU_IDX = re.compile(r"\bGPU(\d+)\b")
R_GPU_SECTION_HDR = re.compile(
    r"^\s*GPU\s+(?:(\d+)\s*:|([0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]))\b",
    re.I,
)
R_HW_REMAP_CORR = re.compile(
    r"\b(?:remapped_rows\.correctable|Correctable\s+Error\s+Remapped\s+Rows?)\s*[:=]\s*(\d+)\b",
    re.I,
)
R_HW_REMAP_UNCORR = re.compile(
    r"\b(?:remapped_rows\.uncorrectable|Uncorrectable\s+Error\s+Remapped\s+Rows?)\s*[:=]\s*(\d+)\b",
    re.I,
)
R_HW_REMAP_PEND = re.compile(
    r"\b(?:remapped_rows\.pending|Remapping\s+Pending)\s*[:=]\s*(Yes|No|true|false|1|0)\b",
    re.I,
)
R_HW_REMAP_FAIL = re.compile(
    r"\b(?:remapped_rows\.failure|Remapping\s+Failure\s+Occurred)\s*[:=]\s*(Yes|No|true|false|1|0)\b",
    re.I,
)
R_NSMI_UUID_LINE = re.compile(r"^\s*GPU\s+UUID\s*:\s*(GPU-[0-9a-fA-F-]+)\s*$", re.I)
R_NSMI_CURRENT_ECC = re.compile(r"^\s*Current\s*:\s*\[?\s*(Enabled|Disabled|ON|OFF|N/A)\s*\]?\s*$", re.I)
R_NSMI_REMAP_CORR_SUB = re.compile(r"^\s*Correctable\s+Error\s*:\s*(\d+)\s*$", re.I)
R_NSMI_REMAP_UNCORR_SUB = re.compile(r"^\s*Uncorrectable\s+Error\s*:\s*(\d+)\s*$", re.I)
R_NSMI_REMAP_PEND_SUB = re.compile(r"^\s*Pending\s*:\s*(Yes|No|true|false|1|0)\s*$", re.I)
R_NSMI_ECC_ERRORS_HDR = re.compile(r"^\s*ECC\s+Errors\s*$", re.I)
MEM_RECEIPT_SCHEMA = "cimp.mem.receipt.v1"
KNOWN_VERDICTS = frozenset({
    "CLEAN",
    "INSUFFICIENT_EVIDENCE",
    "NO_ADDRESSES_PARSED",
    "FIXED_SINGLE_BIT",
    "FIXED_CLUSTERED",
    "FIXED_MULTI_BIT",
    "WIDESPREAD_OR_SCATTERED",
    "OUT_OF_VRAM_BOUNDS",
})
KNOWN_ADDRESS_SPACES = frozenset({
    "vulkan_buffer_offset",
    "physical",
    "physical_mapped",
    "mapping_failed",
})

# HBM_DIAG trace lines emitted by instrumented memdescFillPages().
R_HBM_DIAG = re.compile(r"\bHBM_DIAG\s+(map|break)\b(.*)$")
R_KV_TOKEN = re.compile(r"\b([a-zA-Z_]+)=([^\s,;]+)")

# Strict PCI BDF patterns: DDDD:BB:DD.F or BB:DD.F (device 0x00..0x1f, func 0..7).
R_BDF_FULL = re.compile(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$")
R_BDF_NVIDIA8 = re.compile(r"^0000([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$")
R_BDF_SHORT = re.compile(r"^([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$")
R_GPU_UUID = re.compile(
    r"^(?:GPU-)?([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{12})$",
    re.I,
)


def parse_u64(s: str) -> int:
    if not isinstance(s, str):
        raise ValueError("hex address must be a string: %r" % (s,))
    tok = s.strip()
    if not R_HEX_U64.fullmatch(tok):
        raise ValueError(
            "invalid 64-bit hex address %r (expected 1-16 hex digits with optional 0x prefix)" % (s,)
        )
    return int(tok, 16)


def parse_range_arg(s: str) -> tuple[int, int]:
    if not isinstance(s, str):
        raise argparse.ArgumentTypeError("expected hex START..END or START..=END, got %r" % (s,))
    m = R_RANGE_ARG.fullmatch(s.strip())
    if not m:
        raise argparse.ArgumentTypeError(
            "expected 64-bit hex START..END or START..=END (optional 0x prefix), got %r" % (s,)
        )
    lo, hi = parse_u64(m.group(1)), parse_u64(m.group(2))
    if hi < lo:
        raise argparse.ArgumentTypeError("range end %#x precedes start %#x" % (hi, lo))
    return lo, hi


def validate_vram_gib(value) -> float:
    """Validate VRAM size in GiB: finite float strictly within (0, MAX_VRAM_GIB]."""
    if isinstance(value, bool):
        raise ValueError("vram_gib must be a finite number in (0, %.0f], got %r" % (MAX_VRAM_GIB, value))
    try:
        v = float(value)
    except (TypeError, ValueError):
        raise ValueError("vram_gib must be a finite number in (0, %.0f], got %r" % (MAX_VRAM_GIB, value))
    if not math.isfinite(v) or v <= 0.0 or v > MAX_VRAM_GIB:
        raise ValueError(
            "vram_gib must be finite and within 0 < vram_gib <= %.0f, got %r" % (MAX_VRAM_GIB, value)
        )
    return v


def _parse_vram_gib_arg(raw: str) -> float:
    try:
        return validate_vram_gib(raw)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def parse_bdf(raw: str) -> dict:
    """Strictly validate and normalize a PCI BDF (DDDD:BB:DD.F, 0000DDDD:BB:DD.F, or BB:DD.F)."""
    if not isinstance(raw, str):
        raise ValueError("PCI BDF must be a string")
    s = raw.strip()
    mf = R_BDF_FULL.fullmatch(s) or R_BDF_NVIDIA8.fullmatch(s)
    if mf:
        dom = int(mf.group(1), 16)
        bus = int(mf.group(2), 16)
        dev = int(mf.group(3), 16)
        fn = int(mf.group(4), 10)
    else:
        ms = R_BDF_SHORT.fullmatch(s)
        if not ms:
            raise ValueError(
                "invalid PCI BDF %r (expected DDDD:BB:DD.F, 0000DDDD:BB:DD.F, or BB:DD.F, e.g. 0000:41:00.0)" % raw
            )
        dom = 0
        bus = int(ms.group(1), 16)
        dev = int(ms.group(2), 16)
        fn = int(ms.group(3), 10)
    if dev > 0x1F:
        raise ValueError("invalid PCI device number 0x%02x in BDF %r (must be 0x00..0x1f)" % (dev, raw))
    if fn > 7:
        raise ValueError("invalid PCI function %d in BDF %r (must be 0..7)" % (fn, raw))
    return {
        "raw": raw,
        "canonical": "%04x:%02x:%02x.%d" % (dom, bus, dev, fn),
        "slug": "%04x-%02x-%02x-%d" % (dom, bus, dev, fn),
        "domain": dom,
        "bus": bus,
        "device": dev,
        "function": fn,
    }


def parse_gpu_uuid(raw: str) -> dict:
    """Strictly validate and normalize an NVIDIA GPU UUID (GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."""
    if not isinstance(raw, str):
        raise ValueError("GPU UUID must be a string, got %r" % (raw,))
    tok = raw.strip()
    m = R_GPU_UUID.fullmatch(tok)
    if not m:
        raise ValueError(
            "invalid GPU UUID %r (expected GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx from "
            "`nvidia-smi --query-gpu=uuid --format=csv,noheader`)"
            % (raw,)
        )
    parts = [g.lower() for g in m.groups()]
    hex32 = "".join(parts)
    if hex32 == "0" * 32:
        raise ValueError("invalid all-zero GPU UUID %r" % (raw,))
    canonical = "GPU-" + "-".join(parts)
    raw_bytes = [int(hex32[i:i + 2], 16) for i in range(0, 32, 2)]
    return {
        "canonical": canonical,
        "hex32": hex32,
        "bytes": raw_bytes,
        "slug": "uuid-%s" % hex32[:12],
    }


def parse_die_id(raw: str) -> str:
    """Validate and normalize a CiMP canonical die_id_sha256 hex digest (16-64 hex chars)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("die ID must be a 16-64 character hex string")
    tok = raw.strip().lower()
    if not R_DIE_ID.fullmatch(tok):
        raise ValueError("invalid die ID %r (expected 16-64 hex chars)" % (raw,))
    return tok


def normalize_ecc_mode(raw: str | None) -> str | None:
    if raw is None:
        return None
    tok = str(raw).strip().upper()
    if not tok:
        return None
    if tok in ("ON", "ENABLED", "1", "TRUE"):
        return "ON"
    if tok in ("OFF", "DISABLED", "0", "FALSE"):
        return "OFF"
    if tok in ("N/A", "NA", "[N/A]"):
        return "N/A"
    if tok == "UNKNOWN":
        return "UNKNOWN"
    raise ValueError("invalid ECC mode %r (expected ON, OFF, N/A, or UNKNOWN)" % (raw,))


def _parse_bool_flag(raw: str | bool | None) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    tok = str(raw).strip().lower()
    if tok in ("yes", "true", "1", "on"):
        return True
    if tok in ("no", "false", "0", "off"):
        return False
    raise ValueError("invalid boolean value %r (expected yes/no)" % (raw,))


def _parse_inline_bdf_canonical(raw_b: str) -> str | None:
    try:
        return parse_bdf(raw_b.strip())["canonical"]
    except ValueError:
        return None


def _line_gpu_identity(ln: str) -> tuple[str | None, str | None, str | None]:
    line_bdf = None
    m_b = R_INLINE_BDF.search(ln)
    if m_b:
        line_bdf = _parse_inline_bdf_canonical(m_b.group(0))
    line_uuid = None
    m_u = R_INLINE_UUID.search(ln)
    if m_u:
        try:
            line_uuid = parse_gpu_uuid(m_u.group(0))["canonical"]
        except ValueError:
            line_uuid = None
    m_gi = R_INLINE_GPU_IDX.search(ln)
    gidx = ("GPU" + m_gi.group(1)) if m_gi else None
    return line_bdf, line_uuid, gidx


def _select_target_entry(
    entries: list[dict],
    *,
    want_uuid: str | None,
    want_bdf: str | None,
    multi_gpu_present: bool,
):
    """Select the latest card-specific entry for the target GPU, excluding conflicting hardware IDs."""
    if not entries:
        return None

    # Rule 1: NEVER attribute a record that explicitly names a different hardware ID (UUID or PCI BDF).
    compatible: list[dict] = []
    for e in entries:
        if want_uuid and e["uuid"] and e["uuid"] != want_uuid:
            continue
        if want_bdf and e["bdf"] and e["bdf"] != want_bdf:
            continue
        compatible.append(e)

    if not compatible:
        return None

    distinct_all: set[str] = set()
    for e in entries:
        k = e["uuid"] or e["bdf"] or e["gpu_idx"]
        if k is not None:
            distinct_all.add(k)
    is_multi = multi_gpu_present or (len(distinct_all) > 1)

    if want_uuid:
        uuid_hits = [e for e in compatible if e["uuid"] == want_uuid]
        if uuid_hits:
            return uuid_hits[-1]["value"]
        if want_bdf:
            bdf_hits = [e for e in compatible if e["bdf"] == want_bdf]
            if bdf_hits:
                return bdf_hits[-1]["value"]
        if (not is_multi) and all(e["uuid"] is None and e["bdf"] is None for e in compatible):
            return compatible[-1]["value"]
        return None

    if want_bdf:
        bdf_hits = [e for e in compatible if e["bdf"] == want_bdf]
        if bdf_hits:
            return bdf_hits[-1]["value"]
        if (not is_multi) and all(e["bdf"] is None for e in compatible):
            return compatible[-1]["value"]
        return None

    if is_multi:
        return None
    return compatible[-1]["value"]


def extract_runtime_context(
    lines: list[str],
    *,
    target_bdf: str | None = None,
    target_gpu_uuid: str | None = None,
) -> dict:
    """Extract host driver build plus target-attributed ECC mode, HBM_BLACKLIST count, and HW remapper counters."""
    want_bdf = parse_bdf(target_bdf)["canonical"] if target_bdf else None
    want_uuid = parse_gpu_uuid(target_gpu_uuid)["canonical"] if target_gpu_uuid else None

    driver_build = None
    ecc_entries: list[dict] = []
    bl_entries: list[dict] = []
    corr_entries: list[dict] = []
    uncorr_entries: list[dict] = []
    pend_entries: list[dict] = []
    fail_entries: list[dict] = []

    seen_gpu_idxs: set[str] = set()
    seen_gpu_bdfs: set[str] = set()
    seen_gpu_uuids: set[str] = set()

    sec_bdf: str | None = None
    sec_uuid: str | None = None
    sec_idx: str | None = None
    sec_sub: str = ""
    sec_sub_indent: int = -1

    for raw in lines:
        ln = raw.strip()
        if not ln:
            sec_bdf = sec_uuid = sec_idx = None
            sec_sub = ""
            sec_sub_indent = -1
            continue

        indent = len(raw) - len(raw.lstrip(" \t"))
        # Track multi-line `nvidia-smi -q` GPU section headers (e.g. `GPU 00000000:0C:00.0` or `GPU 0: ...`)
        m_hdr = R_GPU_SECTION_HDR.match(raw)
        if m_hdr:
            sec_idx = ("GPU" + m_hdr.group(1)) if m_hdr.group(1) else None
            sec_bdf = _parse_inline_bdf_canonical(m_hdr.group(2)) if m_hdr.group(2) else None
            _, hdr_u, _ = _line_gpu_identity(ln)
            sec_uuid = hdr_u
            sec_sub = ""
            sec_sub_indent = -1
        elif indent == 0:
            sec_bdf = sec_uuid = sec_idx = None
            sec_sub = ""
            sec_sub_indent = -1
        else:
            if sec_sub_indent >= 0 and indent <= sec_sub_indent:
                sec_sub = ""
                sec_sub_indent = -1
            if ":" not in ln and (sec_bdf or sec_uuid or sec_idx):
                sec_sub = ln.lower()
                sec_sub_indent = indent

        line_bdf, line_uuid, line_idx = _line_gpu_identity(ln)
        if indent > 0 and (sec_bdf or sec_idx):
            m_su = R_NSMI_UUID_LINE.match(raw)
            if m_su:
                try:
                    sec_uuid = parse_gpu_uuid(m_su.group(1))["canonical"]
                except ValueError:
                    pass
        if line_idx:
            seen_gpu_idxs.add(line_idx)
        if line_bdf:
            seen_gpu_bdfs.add(line_bdf)
        if line_uuid:
            seen_gpu_uuids.add(line_uuid)

        # Line-local identity overrides section header; fall back to section header only when line is indented
        is_indented = indent > 0
        eff_bdf = line_bdf or (sec_bdf if is_indented else None)
        eff_uuid = line_uuid or (sec_uuid if is_indented else None)
        eff_idx = line_idx or (sec_idx if is_indented else None)

        m_drv = R_DRIVER_LOAD.search(ln) or R_DRIVER_VER_LINE.search(ln)
        if m_drv:
            driver_build = m_drv.group(1)
        m_ecc = R_ECC_MODE_LINE.search(ln)
        if m_ecc:
            try:
                ecc_entries.append({
                    "value": normalize_ecc_mode(m_ecc.group(1)),
                    "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                })
            except ValueError:
                pass
        elif sec_sub == "ecc mode" and indent > sec_sub_indent:
            m_ce = R_NSMI_CURRENT_ECC.match(raw)
            if m_ce:
                try:
                    ecc_entries.append({
                        "value": normalize_ecc_mode(m_ce.group(1)),
                        "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                    })
                except ValueError:
                    pass
        elif sec_sub == "remapped rows" and indent > sec_sub_indent:
            m_rc = R_NSMI_REMAP_CORR_SUB.match(raw)
            if m_rc:
                corr_entries.append({
                    "value": int(m_rc.group(1)),
                    "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                })
            m_ru = R_NSMI_REMAP_UNCORR_SUB.match(raw)
            if m_ru:
                uncorr_entries.append({
                    "value": int(m_ru.group(1)),
                    "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                })
            m_rp = R_NSMI_REMAP_PEND_SUB.match(raw)
            if m_rp:
                try:
                    pend_entries.append({
                        "value": _parse_bool_flag(m_rp.group(1)),
                        "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                    })
                except ValueError:
                    pass
        m_bl = R_HBM_BLACKLIST_LINE.search(ln)
        if m_bl:
            # Prefer identity inside the HBM_BLACKLIST span, falling back to line-level BDF/UUID/GPU index
            mid = m_bl.group("mid") or ""
            mid_bdf, mid_uuid, _ = _line_gpu_identity(mid)
            bl_entries.append({
                "value": int(m_bl.group("cnt")),
                "bdf": mid_bdf or eff_bdf,
                "uuid": mid_uuid or eff_uuid,
                "gpu_idx": eff_idx,
            })
        m_hc = R_HW_REMAP_CORR.search(ln)
        if m_hc:
            corr_entries.append({
                "value": int(m_hc.group(1)),
                "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
            })
        m_hu = R_HW_REMAP_UNCORR.search(ln)
        if m_hu:
            uncorr_entries.append({
                "value": int(m_hu.group(1)),
                "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
            })
        m_hp = R_HW_REMAP_PEND.search(ln)
        if m_hp:
            try:
                pend_entries.append({
                    "value": _parse_bool_flag(m_hp.group(1)),
                    "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                })
            except ValueError:
                pass
        m_hf = R_HW_REMAP_FAIL.search(ln)
        if m_hf:
            try:
                fail_entries.append({
                    "value": _parse_bool_flag(m_hf.group(1)),
                    "bdf": eff_bdf, "uuid": eff_uuid, "gpu_idx": eff_idx,
                })
            except ValueError:
                pass

    multi_gpu_present = (
        (len(seen_gpu_idxs) > 1)
        or (len(seen_gpu_bdfs) > 1)
        or (len(seen_gpu_uuids) > 1)
    )
    sel_kw = dict(want_uuid=want_uuid, want_bdf=want_bdf, multi_gpu_present=multi_gpu_present)
    return {
        "ecc_mode": _select_target_entry(ecc_entries, **sel_kw),
        "driver_build": driver_build,
        "driver_retired_pages_64k": _select_target_entry(bl_entries, **sel_kw),
        "hw_remapped_rows": {
            "correctable": _select_target_entry(corr_entries, **sel_kw),
            "uncorrectable": _select_target_entry(uncorr_entries, **sel_kw),
            "pending": _select_target_entry(pend_entries, **sel_kw),
            "failure_occurred": _select_target_entry(fail_entries, **sel_kw),
        },
    }


def _norm_md(raw: str) -> str:
    s = raw.strip()
    if re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", s):
        return "0x%x" % int(s, 16)
    return s


def _parse_hex_field(raw: str) -> int:
    s = raw.strip()
    v = int(s, 16)
    if v < 0:
        raise ValueError("negative hex field: %r" % raw)
    return v


def _bit_positions(mask: int) -> list[int]:
    pos = []
    i = 0
    while mask:
        if mask & 1:
            pos.append(i)
        mask >>= 1
        i += 1
    return pos


def _stats_table_header_cols(raw: str) -> list[tuple[int, int]] | None:
    """Return [(char_end_pos, nibble_val), ...] for a memtest_vulkan 0x0..0xF stats header."""
    matches = list(re.finditer(r"0x([0-9a-fA-F])\b", raw))
    if len(matches) == 16 and [int(m.group(1), 16) for m in matches] == list(range(16)):
        return [(m.end() - 1, int(m.group(1), 16)) for m in matches]
    return None


def _stats_row_buckets(raw: str, cols: list[tuple[int, int]], start_col: int) -> list[int]:
    """Map right-aligned positive integer counts in a memtest_vulkan stats row to 0..15 buckets."""
    found = []
    for m in re.finditer(r"\b(\d+)\b", raw[start_col:]):
        if int(m.group(1)) <= 0:
            continue
        pos = start_col + m.end() - 1
        bucket = min(cols, key=lambda c: abs(pos - c[0]))[1]
        if bucket not in found:
            found.append(bucket)
    return found


def parse_log_lines(lines: list[str]) -> dict:
    """Extract error events, modes, bit-flip counts and iteration markers from memtest log lines."""
    events = []
    modes = Counter()
    iterations = []
    saw_pass = False
    saw_fail = False
    cur_iter = None
    cur_mode = None
    table_cols = None
    table_section = None
    table_toggle_buckets: set[int] = set()
    nsmi_in_gpu = False
    nsmi_sub = ""
    nsmi_sub_indent = -1

    for lineno, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            table_cols = None
            table_section = None
            table_toggle_buckets = set()
            nsmi_in_gpu = False
            nsmi_sub = ""
            nsmi_sub_indent = -1
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if R_GPU_SECTION_HDR.match(raw):
            nsmi_in_gpu = True
            nsmi_sub = ""
            nsmi_sub_indent = -1
        elif indent == 0:
            nsmi_in_gpu = False
            nsmi_sub = ""
            nsmi_sub_indent = -1
        elif nsmi_in_gpu:
            if nsmi_sub_indent >= 0 and indent <= nsmi_sub_indent:
                nsmi_sub = ""
                nsmi_sub_indent = -1
            if ":" not in ln:
                nsmi_sub = ln.lower()
                nsmi_sub_indent = indent

        if R_HBM_DIAG.search(ln):
            continue
        if R_PASS_LINE.search(ln):
            saw_pass = True

        # Exempt NVIDIA query headings/counters ONLY inside the matching nvidia-smi -q GPU subsection.
        is_nsmi_ecc_hdr = bool(nsmi_in_gpu and indent > 0 and R_NSMI_ECC_ERRORS_HDR.match(ln))
        is_nsmi_remap_ctr = bool(
            nsmi_in_gpu
            and nsmi_sub == "remapped rows"
            and indent > nsmi_sub_indent
            and (R_NSMI_REMAP_CORR_SUB.match(raw) or R_NSMI_REMAP_UNCORR_SUB.match(raw))
        )
        if not (is_nsmi_ecc_hdr or is_nsmi_remap_ctr):
            ln_fail_check = R_ZERO_ERROR_PHRASE.sub("", ln)
            ln_fail_check = R_HW_REMAP_UNCORR.sub("", ln_fail_check)
            ln_fail_check = R_HW_REMAP_CORR.sub("", ln_fail_check)
            ln_fail_check = R_HW_REMAP_PEND.sub("", ln_fail_check)
            ln_fail_check = R_HW_REMAP_FAIL.sub("", ln_fail_check)
            if R_FAIL_LINE.search(ln_fail_check):
                saw_fail = True

        # Skip memtest_vulkan data payload range lines ("values range: 0x...=0x...") so random
        # data values are never misparsed as failing VRAM addresses.
        if R_VALUES_RANGE.search(ln):
            table_cols = None
            table_section = None
            table_toggle_buckets = set()
            continue

        # Parse memtest_vulkan bit-level stats table (0x0..0xF header + SinglIdx/TogglCnt/0x1? rows)
        hdr = _stats_table_header_cols(raw)
        if hdr is not None:
            table_cols = hdr
            table_section = None
            table_toggle_buckets = set()
            continue
        if table_cols is not None:
            ms = R_STATS_ROW.match(raw)
            if ms and events:
                lbl = ms.group(1).strip()
                prefix_end = ms.end(1)
                if lbl in ("SinglIdx", "TogglCnt", "1sInValu"):
                    table_section = lbl
                    offset = 0
                else:
                    # "0x1?" continuation row adds +16 to the active section
                    offset = 16
                buckets = [offset + b for b in _stats_row_buckets(raw, table_cols, prefix_end)]
                ev = events[-1]
                if table_section == "SinglIdx" and buckets:
                    ev["bit_indices"] = sorted(set(ev.get("bit_indices") or []) | set(buckets))
                elif table_section == "TogglCnt" and buckets:
                    table_toggle_buckets.update(buckets)
                    max_t = max(table_toggle_buckets)
                    ev["bit_count"] = 1 if (table_toggle_buckets == {1}) else max(2, max_t)
                continue
            table_cols = None
            table_section = None
            table_toggle_buckets = set()

        mi = R_ITER.search(ln)
        if mi:
            cur_iter = int(mi.group(1) or mi.group(2))
            iterations.append(cur_iter)
        mm = R_MODE.search(ln)
        if mm:
            cur_mode = mm.group(1)

        bit_count = None
        bit_indices = []
        me = R_EXP_ACT.search(ln)
        if me:
            xor = int(me.group(1), 16) ^ int(me.group(2), 16)
            bit_indices = _bit_positions(xor)
            bit_count = len(bit_indices)
        else:
            mb = R_BIT_TOG.search(ln)
            if mb:
                bit_count = int(mb.group(1))
            elif R_SINGLE_BIT_TAG.search(ln):
                bit_count = 1
            elif R_MULTI_BIT_TAG.search(ln):
                bit_count = 2  # at least 2 bits

        # 1. Explicit range 0xA..=0xB
        mr = R_RANGE.search(ln)
        if mr:
            lo, hi = int(mr.group(1), 16), int(mr.group(2), 16)
            if hi < lo:
                lo, hi = hi, lo
            if cur_mode:
                modes[cur_mode] += 1
            events.append({
                "line": lineno, "start": lo, "end": hi, "mode": cur_mode,
                "iteration": cur_iter, "bit_count": bit_count, "bit_indices": bit_indices,
            })
            continue

        # 2. Labeled address/offset
        ma = R_ADDR_LABELED.search(ln)
        if ma:
            addr = int(ma.group(1), 16)
            if cur_mode:
                modes[cur_mode] += 1
            events.append({
                "line": lineno, "start": addr, "end": addr, "mode": cur_mode,
                "iteration": cur_iter, "bit_count": bit_count, "bit_indices": bit_indices,
            })
            continue

        # 3. Plain hex address line (offset list)
        mp = R_PLAIN_HEX.match(ln)
        if mp:
            addr = int(mp.group(1), 16)
            events.append({
                "line": lineno, "start": addr, "end": addr, "mode": cur_mode,
                "iteration": cur_iter, "bit_count": bit_count, "bit_indices": bit_indices,
            })

    return {
        "events": events,
        "modes": dict(modes),
        "iterations": sorted(set(iterations)),
        "saw_pass": saw_pass,
        "saw_fail": saw_fail,
    }


def _page_size_rank(page_bytes: int) -> tuple[int, int]:
    """Prefer 64 KiB (0x10000) descriptors over larger pages and over 4 KiB duplicates."""
    if page_bytes == PAGE_SIZE_64K:
        return (2, page_bytes)
    if page_bytes > PAGE_SIZE_64K:
        return (1, page_bytes)
    return (0, page_bytes)


def parse_hbm_diag_lines(lines: list[str]) -> dict:
    """Parse open-kernel-module HBM_DIAG map/break trace lines into per-md physical segments.

    Expected trace lines (with optional dmesg / NVRM prefixes):
      HBM_DIAG map md=<ptr> logical=0x<L> count=0x<C> page=0x<P> first=0x<F> last=0x<E> breaks=0x<B>
      HBM_DIAG break md=<ptr> logical=0x<L> prev=0x<P1> next=0x<P2>
    """
    raw_maps: dict[str, list[dict]] = {}
    raw_breaks: dict[str, list[dict]] = {}
    map_lines = 0
    break_lines = 0

    for lineno, raw in enumerate(lines, 1):
        m = R_HBM_DIAG.search(raw)
        if not m:
            continue
        kind = m.group(1)
        kvs = {k.lower(): v for k, v in R_KV_TOKEN.findall(m.group(2))}
        if "md" not in kvs:
            continue
        md = _norm_md(kvs["md"])

        if kind == "map":
            required = ("logical", "count", "page", "first")
            if not all(k in kvs for k in required):
                continue
            try:
                logical = _parse_hex_field(kvs["logical"])
                count = _parse_hex_field(kvs["count"])
                page = _parse_hex_field(kvs["page"])
                first = _parse_hex_field(kvs["first"])
                last = _parse_hex_field(kvs["last"]) if "last" in kvs else None
                breaks = _parse_hex_field(kvs["breaks"]) if "breaks" in kvs else None
            except ValueError:
                continue
            if count == 0 or page == 0:
                continue
            map_lines += 1
            raw_maps.setdefault(md, []).append({
                "lineno": lineno,
                "md": md,
                "logical": logical,
                "logical_end": logical + count * page,
                "count": count,
                "page": page,
                "first": first,
                "last": last,
                "breaks": breaks,
            })
        elif kind == "break":
            if not all(k in kvs for k in ("logical", "next")):
                continue
            try:
                logical = _parse_hex_field(kvs["logical"])
                nxt = _parse_hex_field(kvs["next"])
                prev = _parse_hex_field(kvs["prev"]) if "prev" in kvs else None
            except ValueError:
                continue
            break_lines += 1
            raw_breaks.setdefault(md, []).append({
                "lineno": lineno,
                "md": md,
                "logical": logical,
                "prev": prev,
                "next": nxt,
            })

    descriptors: dict[str, dict] = {}
    for md, maps in raw_maps.items():
        # Group maps by page size and prefer 64 KiB (0x10000) over 4 KiB duplicates.
        by_page: dict[int, list[dict]] = {}
        for mp in maps:
            by_page.setdefault(mp["page"], []).append(mp)
        chosen_page = max(by_page.keys(), key=_page_size_rank)
        ignored_pages = sorted(p for p in by_page.keys() if p != chosen_page)
        chosen_maps = by_page[chosen_page]

        # Deduplicate exact duplicate map entries (e.g. same log passed twice).
        dedup_maps = []
        seen_map_keys = set()
        for mp in chosen_maps:
            mk = (mp["logical"], mp["count"], mp["page"], mp["first"], mp["last"], mp["breaks"])
            if mk in seen_map_keys:
                continue
            seen_map_keys.add(mk)
            dedup_maps.append(mp)

        # If the same md pointer was reused across multiple runs (overlapping logical ranges),
        # keep the latest non-overlapping set of maps.
        warnings = []
        selected_maps = []
        dropped_linenos = []
        for mp in reversed(dedup_maps):
            overlaps = any(
                not (mp["logical_end"] <= ex["logical"] or mp["logical"] >= ex["logical_end"])
                for ex in selected_maps
            )
            if overlaps:
                dropped_linenos.append(mp["lineno"])
                continue
            selected_maps.append(mp)
        selected_maps.sort(key=lambda x: x["logical"])
        md_breaks = raw_breaks.get(md, [])
        if dropped_linenos:
            cutoff = max(dropped_linenos)
            md_breaks = [b for b in md_breaks if b["lineno"] > cutoff]
            warnings.append(
                "HBM_DIAG md=%s appeared in multiple overlapping allocations; using the latest mapping." % md
            )
        segments = []
        total_breaks_expected = 0
        total_breaks_parsed = 0
        breaks_incomplete = False

        for mp in selected_maps:
            m_lo = mp["logical"]
            m_hi = mp["logical_end"]
            m_page = mp["page"]

            # Collect breaks strictly inside (m_lo, m_hi), deduplicating by logical offset.
            matched_by_log: dict[int, dict] = {}
            for brk in md_breaks:
                if m_lo < brk["logical"] < m_hi:
                    bl = brk["logical"]
                    if bl in matched_by_log:
                        if brk["lineno"] > matched_by_log[bl]["lineno"]:
                            matched_by_log[bl] = brk
                    else:
                        matched_by_log[bl] = brk

            matched = [matched_by_log[k] for k in sorted(matched_by_log.keys())]
            parsed_cnt = len(matched)
            total_breaks_parsed += parsed_cnt
            if mp["breaks"] is not None:
                total_breaks_expected += mp["breaks"]
                if parsed_cnt < mp["breaks"]:
                    breaks_incomplete = True
                    warnings.append(
                        "HBM_DIAG md=%s map at logical=%#x declared %d break(s) but only %d break line(s) "
                        "were parsed (dmesg truncation or break cap); physical mapping cannot be trusted."
                        % (md, m_lo, mp["breaks"], parsed_cnt)
                    )

            cur_log = m_lo
            cur_phys = mp["first"]
            for brk in matched:
                b_log = brk["logical"]
                seg_len = b_log - cur_log
                if seg_len <= 0:
                    continue
                seg_phys_end = cur_phys + seg_len
                if brk["prev"] is not None:
                    if brk["prev"] != seg_phys_end and brk["prev"] != seg_phys_end - m_page:
                        warnings.append(
                            "HBM_DIAG md=%s break at logical=%#x has prev=%#x, expected %#x (possible missing break)."
                            % (md, b_log, brk["prev"], seg_phys_end)
                        )
                segments.append({
                    "logical_start": cur_log,
                    "logical_end": b_log,
                    "phys_start": cur_phys,
                    "phys_end": seg_phys_end,
                    "page_bytes": m_page,
                    "bytes": seg_len,
                })
                cur_log = b_log
                cur_phys = brk["next"]

            final_len = m_hi - cur_log
            if final_len > 0:
                final_phys_end = cur_phys + final_len
                expected_last = final_phys_end - m_page
                if mp["last"] is not None and mp["last"] != expected_last and mp["last"] != final_phys_end:
                    warnings.append(
                        "HBM_DIAG md=%s map at logical=%#x has last=%#x, expected %#x from reconstructed segments."
                        % (md, m_lo, mp["last"], expected_last)
                    )
                segments.append({
                    "logical_start": cur_log,
                    "logical_end": m_hi,
                    "phys_start": cur_phys,
                    "phys_end": final_phys_end,
                    "page_bytes": m_page,
                    "bytes": final_len,
                })

        segments.sort(key=lambda s: s["logical_start"])
        total_bytes = sum(s["bytes"] for s in segments)
        if not segments:
            continue
        descriptors[md] = {
            "md": md,
            "page_bytes": chosen_page,
            "ignored_page_sizes": ignored_pages,
            "total_bytes": total_bytes,
            "logical_min": segments[0]["logical_start"],
            "logical_max_exclusive": segments[-1]["logical_end"],
            "breaks_expected": total_breaks_expected,
            "breaks_parsed": total_breaks_parsed,
            "breaks_incomplete": breaks_incomplete,
            "segments": segments,
            "warnings": warnings,
            "last_lineno": max(mp["lineno"] for mp in selected_maps),
        }

    default_md = None
    if descriptors:
        default_md = max(
            descriptors.keys(),
            key=lambda k: (
                _page_size_rank(descriptors[k]["page_bytes"])[0],
                descriptors[k]["total_bytes"],
                descriptors[k]["last_lineno"],
            ),
        )

    return {
        "descriptors": descriptors,
        "default_md": default_md,
        "map_lines": map_lines,
        "break_lines": break_lines,
    }


def map_logical_to_physical(
    events: list[dict],
    diag: dict | list[str],
    md: str | None = None,
) -> dict:
    """Map logical error intervals [start, end] to physical HBM addresses via parsed HBM_DIAG data."""
    if isinstance(diag, list):
        diag = parse_hbm_diag_lines(diag)

    descs = diag.get("descriptors", {})
    avail = [
        {
            "md": d["md"],
            "page_bytes": d["page_bytes"],
            "total_bytes": d["total_bytes"],
            "segments": len(d["segments"]),
        }
        for d in sorted(descs.values(), key=lambda x: (-_page_size_rank(x["page_bytes"])[0], -x["total_bytes"], x["md"]))
    ]

    if not descs:
        return {
            "ok": False,
            "md": None,
            "page_bytes": None,
            "total_bytes": 0,
            "logical_range": None,
            "breaks_expected": 0,
            "breaks_parsed": 0,
            "segment_count": 0,
            "segments": [],
            "mapped_events": [],
            "mapped_count": 0,
            "unmapped_count": len(events),
            "unique_mappings": [],
            "unmapped_events": [],
            "available_mds": [],
            "warnings": [],
            "errors": [
                "No valid HBM_DIAG map lines were found in --diag-log. Capture dmesg during memtest_vulkan "
                "using the snippet from `cimp mem diag-snippet`."
            ],
        }

    if md is not None:
        key = _norm_md(md)
        if key not in descs:
            known = ", ".join(x["md"] for x in avail)
            return {
                "ok": False,
                "md": key,
                "page_bytes": None,
                "total_bytes": 0,
                "logical_range": None,
                "breaks_expected": 0,
                "breaks_parsed": 0,
                "segment_count": 0,
                "segments": [],
                "mapped_events": [],
                "mapped_count": 0,
                "unmapped_count": len(events),
                "unique_mappings": [],
                "unmapped_events": [],
                "available_mds": avail,
                "warnings": [],
                "errors": [
                    "Requested --md %s not found in --diag-log (available: %s)." % (key, known)
                ],
            }
        desc = descs[key]
    else:
        desc = descs[diag["default_md"]]

    errors = []
    warnings = list(desc["warnings"])
    if desc["breaks_incomplete"]:
        errors.append(
            "HBM_DIAG break trace for md=%s is incomplete (parsed %d of %d declared break(s)); "
            "refusing to map past missing discontinuities."
            % (desc["md"], desc["breaks_parsed"], desc["breaks_expected"])
        )
    if desc["page_bytes"] != PAGE_SIZE_64K:
        warnings.append(
            "Selected md=%s uses page size %#x rather than 64 KiB (0x10000); physical 64 KiB page bases "
            "are still aligned to 0x10000." % (desc["md"], desc["page_bytes"])
        )

    segs = desc["segments"]
    mapped_events = []
    unmapped_events = []
    unique_hits: Counter = Counter()
    unique_meta: dict[tuple[int, int, int, int], dict] = {}

    for ev in events:
        lo = ev["start"]
        hi = ev["end"]
        cursor = lo
        ev_pieces = []
        gap_reason = None

        for seg in segs:
            if seg["logical_end"] <= cursor:
                continue
            if seg["logical_start"] > hi:
                break
            if seg["logical_start"] > cursor:
                gap_reason = (
                    "offset %#x..=%#x falls in an unmapped logical gap before segment %#x..%#x"
                    % (cursor, min(hi, seg["logical_start"] - 1), seg["logical_start"], seg["logical_end"])
                )
                break
            ov_lo = max(cursor, seg["logical_start"])
            ov_hi = min(hi, seg["logical_end"] - 1)
            phys_lo = seg["phys_start"] + (ov_lo - seg["logical_start"])
            phys_hi = seg["phys_start"] + (ov_hi - seg["logical_start"])
            ev_pieces.append((ov_lo, ov_hi, phys_lo, phys_hi))
            cursor = ov_hi + 1
            if cursor > hi:
                break

        if gap_reason is None and cursor <= hi:
            gap_reason = (
                "offset %#x..=%#x exceeds mapped allocation range [%#x, %#x) for md=%s"
                % (lo, hi, desc["logical_min"], desc["logical_max_exclusive"], desc["md"])
            )

        if gap_reason is not None or not ev_pieces:
            unmapped_events.append({
                "logical_start": "%#x" % lo,
                "logical_end": "%#x" % hi,
                "line": ev.get("line"),
                "reason": gap_reason or "offset outside mapped allocation",
            })
            continue

        for ov_lo, ov_hi, phys_lo, phys_hi in ev_pieces:
            p64 = phys_lo & ~0xFFFF
            off64 = phys_lo & 0xFFFF
            mapped_events.append({
                "line": ev.get("line"),
                "mode": ev.get("mode"),
                "iteration": ev.get("iteration"),
                "bit_count": ev.get("bit_count"),
                "bit_indices": list(ev.get("bit_indices") or []),
                "logical_start": "%#x" % ov_lo,
                "logical_end": "%#x" % ov_hi,
                "phys_start": "%#x" % phys_lo,
                "phys_end": "%#x" % phys_hi,
                "page_64k": "%#x" % p64,
                "offset_in_64k": "%#x" % off64,
                "start": phys_lo,
                "end": phys_hi,
                "page_64k_int": p64,
                "offset_in_64k_int": off64,
            })
            ukey = (ov_lo, ov_hi, phys_lo, phys_hi)
            unique_hits[ukey] += 1
            if ukey not in unique_meta:
                unique_meta[ukey] = {
                    "logical_start": "%#x" % ov_lo,
                    "logical_end": "%#x" % ov_hi,
                    "phys_start": "%#x" % phys_lo,
                    "phys_end": "%#x" % phys_hi,
                    "page_64k": "%#x" % p64,
                    "offset_in_64k": "%#x" % off64,
                }

    if unmapped_events:
        errors.append(
            "%d error event(s) fell outside mapped allocation [%#x, %#x) of md=%s; refusing to extrapolate."
            % (len(unmapped_events), desc["logical_min"], desc["logical_max_exclusive"], desc["md"])
        )

    unique_mappings = []
    for ukey in sorted(unique_meta.keys()):
        item = dict(unique_meta[ukey])
        item["hits"] = unique_hits[ukey]
        unique_mappings.append(item)

    fmt_segments = [
        {
            "logical_start": "%#x" % s["logical_start"],
            "logical_end_exclusive": "%#x" % s["logical_end"],
            "phys_start": "%#x" % s["phys_start"],
            "phys_end_exclusive": "%#x" % s["phys_end"],
            "bytes": s["bytes"],
        }
        for s in segs
    ]

    ok = (len(errors) == 0 and len(unmapped_events) == 0)
    return {
        "ok": ok,
        "md": desc["md"],
        "page_bytes": desc["page_bytes"],
        "total_bytes": desc["total_bytes"],
        "logical_range": {
            "start": "%#x" % desc["logical_min"],
            "end_exclusive": "%#x" % desc["logical_max_exclusive"],
        },
        "breaks_expected": desc["breaks_expected"],
        "breaks_parsed": desc["breaks_parsed"],
        "segment_count": len(segs),
        "segments": fmt_segments,
        "mapped_events": mapped_events,
        "mapped_count": len(mapped_events),
        "unmapped_count": len(unmapped_events),
        "unique_mappings": unique_mappings,
        "unmapped_events": unmapped_events,
        "available_mds": avail,
        "warnings": warnings,
        "errors": errors,
    }


def _public_mapping_summary(mapping: dict) -> dict:
    """Compact JSON-safe view of a physical_mapping result for triage reports."""
    return {
        "ok": mapping["ok"],
        "md": mapping["md"],
        "page_bytes": mapping["page_bytes"],
        "total_bytes": mapping["total_bytes"],
        "logical_range": mapping["logical_range"],
        "breaks_expected": mapping["breaks_expected"],
        "breaks_parsed": mapping["breaks_parsed"],
        "segment_count": mapping["segment_count"],
        "segments": mapping["segments"],
        "mapped_count": mapping["mapped_count"],
        "unmapped_count": mapping["unmapped_count"],
        "unique_mappings": mapping["unique_mappings"],
        "unmapped_events": mapping["unmapped_events"],
        "available_mds": mapping["available_mds"],
        "warnings": mapping["warnings"],
        "errors": mapping["errors"],
    }


def align_ranges(events: list[dict], page_bytes: int, shift: int) -> dict:
    """Align all event [start, end] intervals down/up to page_bytes and merge contiguous pages."""
    if not events:
        return {"page_bytes": page_bytes, "unique_pages": 0, "total_bytes": 0, "total_mib": 0.0, "ranges": []}
    intervals = []
    for ev in events:
        p0 = ev["start"] >> shift
        p1 = ev["end"] >> shift
        intervals.append((p0, p1))
    intervals.sort()
    merged = []
    for p0, p1 in intervals:
        if merged and p0 <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], p1))
        else:
            merged.append((p0, p1))

    ranges = []
    total_pages = 0
    for p0, p1 in merged:
        cnt = p1 - p0 + 1
        total_pages += cnt
        start_addr = p0 << shift
        end_excl = (p1 + 1) << shift
        ranges.append({
            "start": "%#012x" % start_addr,
            "end_exclusive": "%#012x" % end_excl,
            "first_page_index": p0,
            "last_page_index": p1,
            "pages": cnt,
            "bytes": cnt * page_bytes,
            "mib": round((cnt * page_bytes) / (1024 * 1024), 4),
        })
    total_bytes = total_pages * page_bytes
    return {
        "page_bytes": page_bytes,
        "unique_pages": total_pages,
        "total_bytes": total_bytes,
        "total_mib": round(total_bytes / (1024 * 1024), 4),
        "ranges": ranges,
    }


def analyze(
    parsed: dict,
    vram_gib: float = 64.0,
    is_physical: bool = False,
    physical_mapping: dict | None = None,
) -> dict:
    vram_gib = validate_vram_gib(vram_gib)
    orig_events = parsed["events"]
    if physical_mapping is not None:
        if physical_mapping["ok"]:
            addr_space = "physical_mapped"
            geom_events = physical_mapping["mapped_events"]
            suppress_offset_warn = True
        else:
            addr_space = "mapping_failed"
            geom_events = orig_events
            suppress_offset_warn = False
    else:
        addr_space = "physical" if is_physical else "vulkan_buffer_offset"
        geom_events = orig_events
        suppress_offset_warn = is_physical

    if not orig_events:
        if parsed["saw_fail"]:
            verdict = "NO_ADDRESSES_PARSED"
            rec = (
                "Log mentions failure/error but no hex error addresses were parsed; "
                "pass --addr 0x... or inspect raw output."
            )
        elif parsed["saw_pass"]:
            verdict = "CLEAN"
            rec = "Completed memory test passed with zero errors."
        else:
            verdict = "INSUFFICIENT_EVIDENCE"
            rec = (
                "No error addresses and no completed pass banner were found in input; "
                "capture a completed memtest run before treating the card as clean."
            )
        warnings = []
        if verdict == "INSUFFICIENT_EVIDENCE":
            warnings.append(
                "Input is empty or incomplete (no pass completion marker such as "
                "`Standard 5-minute test PASSed!` or `passed with 0 errors`)."
            )
        if physical_mapping is not None:
            warnings.extend(physical_mapping.get("errors", []))
            warnings.extend(physical_mapping.get("warnings", []))
        rep = {
            "verdict": verdict,
            "recommendation": rec,
            "address_space": addr_space,
            "vram_gib": vram_gib,
            "event_count": 0,
            "unique_addresses": 0,
            "address_span": None,
            "modes": parsed["modes"],
            "bit_profile": {"single_bit_events": 0, "multi_bit_events": 0, "unknown_bit_events": 0, "bit_indices": []},
            "iterations_seen": len(parsed["iterations"]),
            "max_iteration": max(parsed["iterations"]) if parsed["iterations"] else None,
            "pass_evidence": bool(parsed["saw_pass"]),
            "saw_fail": bool(parsed["saw_fail"]),
            "granularities": {k: align_ranges([], sz, sh) for k, sz, sh, _ in GRANULARITIES},
            "warnings": warnings,
            "reminders": _reminders(suppress_offset_warn),
        }
        if physical_mapping is not None:
            rep["physical_mapping"] = _public_mapping_summary(physical_mapping)
        return rep

    addr_hits = Counter()
    single_ct = multi_ct = unk_ct = 0
    bit_hits = Counter()
    for ev in orig_events:
        bc = ev["bit_count"]
        if bc == 1:
            single_ct += 1
        elif bc is not None and bc > 1:
            multi_ct += 1
        else:
            unk_ct += 1
        for bi in ev["bit_indices"]:
            bit_hits[bi] += 1

    active_events = geom_events if geom_events else orig_events
    lo_addr = min(ev["start"] for ev in active_events)
    hi_addr = max(ev["end"] for ev in active_events)
    for ev in active_events:
        if ev["start"] == ev["end"]:
            addr_hits[ev["start"]] += 1
        else:
            addr_hits[ev["start"]] += 1
            addr_hits[ev["end"]] += 1

    grans = {k: align_ranges(active_events, sz, sh) for k, sz, sh, _ in GRANULARITIES}
    p64 = grans["64k"]["unique_pages"]
    p2m = grans["2m"]["unique_pages"]
    span = hi_addr - lo_addr
    vram_bytes = int(round(vram_gib * (1024 ** 3)))
    tail_start = max(0, vram_bytes - 1536 * 1024 * 1024)

    out_of_vram = False
    if addr_space in ("physical", "physical_mapped"):
        if vram_bytes <= 0 or any(ev["start"] >= vram_bytes or ev["end"] >= vram_bytes for ev in active_events):
            out_of_vram = True
        else:
            for rng in grans["64k"]["ranges"]:
                if ((int(rng["last_page_index"]) + 1) << 16) > vram_bytes:
                    out_of_vram = True
                    break

    warnings = []
    if physical_mapping is not None:
        warnings.extend(physical_mapping.get("errors", []))
        warnings.extend(physical_mapping.get("warnings", []))
    if out_of_vram:
        warnings.append(
            "One or more physical addresses (%#x) exceed %.0f GiB VRAM bounds (%#x bytes): verify --vram-gib "
            "(for example --vram-gib 80 on an 80 GB card) or confirm inputs are valid physical HBM addresses."
            % (hi_addr, vram_gib, vram_bytes)
        )
    elif vram_bytes > 0 and hi_addr >= tail_start:
        warnings.append(
            "One or more addresses (%#x) sit inside the top 1536 MiB of %.0f GiB VRAM: verify you are running a driver "
            "with the reserved-top-of-VRAM / late-PMA fix (cmpunlocker v0.3+) before treating this as bad HBM."
            % (hi_addr, vram_gib)
        )
    if parsed["modes"].get("NEXT_RE_READ", 0) > parsed["modes"].get("INITIAL_READ", 0) and p2m > 4:
        warnings.append(
            "NEXT_RE_READ dominates across %d distinct 2 MiB regions: check HBM temperature, clocks, voltage and "
            "address-bus stability rather than assuming isolated bad cells." % p2m
        )
    if p64 > 0 and grans["2m"]["total_mib"] >= 8.0 and (grans["2m"]["total_mib"] > grans["64k"]["total_mib"] * 4):
        warnings.append(
            "2 MiB hugepage retirement would sacrifice %.2f MiB for %.2f MiB of bad 64 KiB frames; a driver small-page "
            "fallback (retrying blocked 2 MiB allocations as 64 KiB pages) recovers most of that capacity."
            % (grans["2m"]["total_mib"], grans["64k"]["total_mib"])
        )

    # Fault classification
    if out_of_vram:
        verdict = "OUT_OF_VRAM_BOUNDS"
        rec = (
            "Physical address %#x (64 KiB range end %s) falls outside %.0f GiB VRAM (%#x bytes). Static page "
            "retirement is refused: verify --vram-gib (e.g. 80 on an 80 GB card) and confirm that inputs are "
            "valid physical HBM addresses for this card."
            % (hi_addr, grans["64k"]["ranges"][-1]["end_exclusive"], vram_gib, vram_bytes)
        )
    elif p64 <= 4 and multi_ct == 0 and (single_ct > 0 or len(addr_hits) <= 4):
        verdict = "FIXED_SINGLE_BIT"
        rec = (
            "Mildest HBM fault class: %d localized 64 KiB page(s), no multi-bit errors observed. Strong candidate for "
            "driver page retirement (%.2f MiB at 64 KiB, or %.2f MiB at 2 MiB hugepage granularity via cmp-badblk), "
            "optionally paired with software ECC."
            % (p64, grans["64k"]["total_mib"], grans["2m"]["total_mib"])
        )
    elif p2m <= 64:
        verdict = "FIXED_CLUSTERED"
        rec = (
            "Localized bad region (%d unique 64 KiB pages across %d 2 MiB hugepages). Candidate for per-card driver "
            "frame blacklisting (%.2f MiB at 64 KiB, %.2f MiB at 2 MiB). Verify the same addresses repeat across "
            "multiple runs before retiring."
            % (p64, p2m, grans["64k"]["total_mib"], grans["2m"]["total_mib"])
        )
    else:
        verdict = "WIDESPREAD_OR_SCATTERED"
        rec = (
            "Errors span %d unique 64 KiB pages across %d 2 MiB regions (span %.2f GiB). Static bad-block fencing is "
            "unlikely to be practical; check HBM cooling (< 75 C), core/memory clocks, power limit, HBMVDD rail, "
            "or a bad bank column (which requires disabling the FBP pair via fuses)."
            % (p64, p2m, span / (1024 ** 3))
        )

    top_addrs = [{"address": "%#012x" % a, "hits": c} for a, c in addr_hits.most_common(10)]
    rep = {
        "verdict": verdict,
        "recommendation": rec,
        "address_space": addr_space,
        "vram_gib": vram_gib,
        "event_count": len(orig_events),
        "unique_addresses": len(addr_hits),
        "top_addresses": top_addrs,
        "address_span": {"min": "%#012x" % lo_addr, "max": "%#012x" % hi_addr, "bytes": span},
        "modes": parsed["modes"],
        "bit_profile": {
            "single_bit_events": single_ct,
            "multi_bit_events": multi_ct,
            "unknown_bit_events": unk_ct,
            "bit_indices": [{"bit": b, "hits": c} for b, c in bit_hits.most_common(8)],
        },
        "iterations_seen": len(parsed["iterations"]),
        "max_iteration": max(parsed["iterations"]) if parsed["iterations"] else None,
        "pass_evidence": bool(parsed["saw_pass"]),
        "saw_fail": bool(parsed["saw_fail"]),
        "granularities": grans,
        "warnings": warnings,
        "reminders": _reminders(suppress_offset_warn),
    }
    if physical_mapping is not None:
        rep["physical_mapping"] = _public_mapping_summary(physical_mapping)
    return rep


def _reminders(is_physical: bool) -> list[str]:
    rem = []
    if not is_physical:
        rem.append(
            "BUFFER OFFSET WARNING: memtest_vulkan prints offsets inside its test buffer, not physical HBM addresses. "
            "Map failing allocations to physical addresses on the target host/driver (for example via `cimp mem diag-snippet` "
            "+ `--diag-log`, or cmp-badblk) before blacklisting frames."
        )
    rem.append(
        "80 GB FBP BURN REMINDER: burning the 80 GB memory unlock changes the active FBP mask (8 -> 10 FBPs) and "
        "HUBMMU interleaving, which shifts every physical address and exposes 2 previously untested FBPs. Always burn "
        "and cold-verify first, then re-test and re-map physical bad-block addresses on the 80 GiB geometry."
    )
    rem.append(
        "ECC NOTE: software-enabled ECC on CMP 170HX is proven to report enabled and turn silent errors into Xid traps, "
        "but VRAM single-bit correction is contested. Treat ECC as defense-in-depth, not a substitute for retiring a "
        "known weak page."
    )
    return rem


def run_triage(
    log_files: list[str] | None = None,
    diag_files: list[str] | None = None,
    addrs: list[int | str] | None = None,
    ranges: list[tuple[int, int] | str] | None = None,
    vram_gib: float = 64.0,
    is_physical: bool = False,
    md: str | None = None,
    log_lines: list[str] | None = None,
    diag_lines: list[str] | None = None,
    die_id_sha256: str | None = None,
    gpu_uuid: str | None = None,
    bdf: str | None = None,
    card_label: str | None = None,
    ecc_mode: str | None = None,
    driver_build: str | None = None,
    driver_retired_pages_64k: int | None = None,
    hw_remapped_correctable: int | None = None,
    hw_remapped_uncorrectable: int | None = None,
    hw_remapped_pending: bool | None = None,
    hw_remapped_failure: bool | None = None,
) -> dict:
    """High-level read-only triage and optional HBM_DIAG physical-mapping helper for CLI and TUI."""
    vram_gib = validate_vram_gib(vram_gib)
    has_diag = bool(diag_files) or bool(diag_lines)
    if is_physical and has_diag:
        raise ValueError(
            "cannot combine --physical with --diag-log: --physical declares inputs are already physical HBM "
            "addresses, while --diag-log maps logical buffer offsets to physical addresses"
        )

    lines: list[str] = []
    for path in (log_files or []):
        if path == "-":
            lines.extend(sys.stdin.read().splitlines())
        else:
            with open(path, errors="replace") as f:
                lines.extend(f.read().splitlines())
    if log_lines:
        lines.extend(log_lines)

    parsed = parse_log_lines(lines)
    for raw_addr in (addrs or []):
        if isinstance(raw_addr, bool):
            raise ValueError("address must be a 64-bit hex string or non-negative int: %r" % (raw_addr,))
        v = raw_addr if isinstance(raw_addr, int) else parse_u64(raw_addr)
        if v < 0 or v > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("address out of 64-bit unsigned range: %r" % (raw_addr,))
        parsed["events"].append({
            "line": None, "start": v, "end": v, "mode": None,
            "iteration": None, "bit_count": None, "bit_indices": [],
        })
    for rng in (ranges or []):
        if isinstance(rng, str):
            lo, hi = parse_range_arg(rng)
        else:
            lo, hi = int(rng[0]), int(rng[1])
            if lo < 0 or hi < lo:
                raise ValueError("invalid range: %r" % (rng,))
        parsed["events"].append({
            "line": None, "start": lo, "end": hi, "mode": None,
            "iteration": None, "bit_count": None, "bit_indices": [],
        })

    phys_map = None
    dlines: list[str] = []
    if has_diag:
        for path in (diag_files or []):
            if path == "-":
                dlines.extend(sys.stdin.read().splitlines())
            else:
                with open(path, errors="replace") as f:
                    dlines.extend(f.read().splitlines())
        if diag_lines:
            dlines.extend(diag_lines)
        diag_parsed = parse_hbm_diag_lines(dlines)
        phys_map = map_logical_to_physical(parsed["events"], diag_parsed, md=md)

    rep = analyze(parsed, vram_gib=vram_gib, is_physical=is_physical, physical_mapping=phys_map)
    norm_die = parse_die_id(die_id_sha256) if die_id_sha256 else None
    norm_uuid = parse_gpu_uuid(gpu_uuid)["canonical"] if gpu_uuid else None
    norm_bdf = parse_bdf(bdf)["canonical"] if bdf else None
    norm_label = _sanitize_card_label(card_label) if card_label else None
    rep["card_identity"] = {
        "die_id_sha256": norm_die,
        "gpu_uuid": norm_uuid,
        "bdf": norm_bdf,
        "card_label": norm_label,
    }

    ctx = extract_runtime_context(lines + dlines, target_bdf=norm_bdf, target_gpu_uuid=norm_uuid)
    if ecc_mode is not None:
        ctx["ecc_mode"] = normalize_ecc_mode(ecc_mode)
    if driver_build is not None and str(driver_build).strip():
        ctx["driver_build"] = str(driver_build).strip()
    if driver_retired_pages_64k is not None:
        if isinstance(driver_retired_pages_64k, bool) or int(driver_retired_pages_64k) < 0:
            raise ValueError("driver_retired_pages_64k must be a non-negative integer")
        ctx["driver_retired_pages_64k"] = int(driver_retired_pages_64k)
    hw = ctx["hw_remapped_rows"]
    if hw_remapped_correctable is not None:
        if isinstance(hw_remapped_correctable, bool) or int(hw_remapped_correctable) < 0:
            raise ValueError("hw_remapped_correctable must be a non-negative integer")
        hw["correctable"] = int(hw_remapped_correctable)
    if hw_remapped_uncorrectable is not None:
        if isinstance(hw_remapped_uncorrectable, bool) or int(hw_remapped_uncorrectable) < 0:
            raise ValueError("hw_remapped_uncorrectable must be a non-negative integer")
        hw["uncorrectable"] = int(hw_remapped_uncorrectable)
    if hw_remapped_pending is not None:
        hw["pending"] = _parse_bool_flag(hw_remapped_pending)
    if hw_remapped_failure is not None:
        hw["failure_occurred"] = _parse_bool_flag(hw_remapped_failure)
    rep["runtime_context"] = ctx
    return rep


def render_diag_snippet() -> str:
    """Return the read-only HBM_DIAG trace snippet for memdescFillPages() plus build/capture steps."""
    return """=== HBM_DIAG READ-ONLY PHYSICAL-ADDRESS TRACE SNIPPET ===

Purpose:
  Log the physical page map of large FBMEM allocations in NVIDIA open-gpu-kernel-modules so
  Vulkan/CUDA buffer offsets from memtest_vulkan can be converted to exact 64 KiB physical HBM
  pages via `cimp mem plan memtest.log --diag-log hbm_diag.log`.
  This snippet is strictly read-only on GPU memory behavior: it only prints allocation geometry to
  dmesg and does not retire pages. Restore your rollback nvidia.ko once mapping is captured.

Step 1: Back up the currently installed nvidia.ko (MANDATORY)
  mkdir -p ~/cmp170-rollback
  MOD=$(modinfo -n nvidia)
  cp -a "$MOD" ~/cmp170-rollback/nvidia.ko
  sha256sum "$MOD" ~/cmp170-rollback/nvidia.ko | tee ~/cmp170-rollback/nvidia.ko.sha256
  # Note: if $MOD ends in .zst or .xz, keep a copy with the matching extension as well:
  # cp -a "$MOD" ~/cmp170-rollback/$(basename "$MOD")

Step 2: Insert this trace in open-gpu-kernel-modules
  File:     src/nvidia/src/kernel/gpu/mem_mgr/mem_desc.c
  Function: memdescFillPages()
  Place directly after the NV_ASSERT_OR_RETURN_VOID(pageSize > 0); check and before
  if (SYS_GET_INSTANCE()->bEnableDynamicGranularityPageArrays):

/* --- BEGIN HBM_DIAG (temporary read-only trace) --- */
    if (pMemDesc->_addressSpace == ADDR_FBMEM &&
        pPages != NULL && pageCount > 0 && pageSize >= 0x10000ULL &&
        ((NvU64)pageCount * pageSize) >= (256ULL << 20))
    {
        NvU64 baseLogical = (NvU64)pageIndex * pageSize;
        NvU32 dIdx;
        NvU32 breaks = 0;

        for (dIdx = 1; dIdx < pageCount; dIdx++)
        {
            NvU64 expected = pPages[dIdx - 1] + pageSize;
            if (pPages[dIdx] != expected)
            {
                breaks++;
                if (breaks <= 128)
                {
                    NV_PRINTF(LEVEL_ERROR,
                              "HBM_DIAG break md=0x%llx logical=0x%llx prev=0x%llx next=0x%llx\\n",
                              (NvU64)(NvUPtr)pMemDesc,
                              baseLogical + ((NvU64)dIdx * pageSize),
                              expected,
                              pPages[dIdx]);
                }
            }
        }
        NV_PRINTF(LEVEL_ERROR,
                  "HBM_DIAG map md=0x%llx logical=0x%llx count=0x%x page=0x%llx first=0x%llx last=0x%llx breaks=0x%x\\n",
                  (NvU64)(NvUPtr)pMemDesc,
                  baseLogical,
                  pageCount,
                  pageSize,
                  pPages[0],
                  pPages[pageCount - 1],
                  breaks);
    }
/* --- END HBM_DIAG --- */

Step 3: Build and verify BEFORE installing
  make modules -j$(nproc)
  modinfo kernel-open/nvidia.ko | grep -E "filename|vermagic|version"
  strings kernel-open/nvidia.ko | grep HBM_DIAG
  # Expect both "HBM_DIAG map ..." and "HBM_DIAG break ..." in the strings output.

Step 4: Install, rebuild initramfs, and reboot
  sudo make modules_install
  sudo depmod -a
  sudo update-initramfs -u -k "$(uname -r)"
  sudo reboot

Step 5: Capture memtest_vulkan and HBM_DIAG together in the SAME run
  sudo dmesg -C
  ./memtest_vulkan 2>&1 | tee memtest.log
  dmesg | grep HBM_DIAG > hbm_diag.log

Step 6: Map offsets to physical 64 KiB pages and generate the per-card kit
  ./cimp mem plan memtest.log --diag-log hbm_diag.log
  ./cimp mem plan memtest.log --diag-log hbm_diag.log \\
      --export-dir ./card-retirement-kit --bdf 0000:41:00.0
  # Remove the temporary HBM_DIAG snippet from mem_desc.c before building the final retirement module.
"""


def _sanitize_card_label(label: str | None) -> str | None:
    if label is None:
        return None
    s = label.strip()
    if not s:
        return None
    if len(s) > 64:
        raise ValueError("card label is too long (%d chars; max 64)" % len(s))
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in s):
        raise ValueError("card label must contain printable ASCII characters only")
    if "*/" in s or "/*" in s:
        raise ValueError("card label must not contain C comment delimiters ('/*' or '*/')")
    return s


def _validate_granularity_entry(
    gk: str,
    gv: dict,
    *,
    source: str = "<report>",
    event_count: int | None = None,
    address_span: dict | None = None,
) -> tuple[dict, list[int]]:
    """Validate page_bytes, range alignment/bounds/indices/counts, and return normalized entry + exact page start list."""
    if not isinstance(gv, dict):
        raise ValueError("invalid granularities[%r] in %s" % (gk, source))
    up = _require_nonneg_int(gv.get("unique_pages"), "granularities.%s.unique_pages" % gk, source)
    pb = _require_nonneg_int(gv.get("page_bytes"), "granularities.%s.page_bytes" % gk, source)
    if gk in GRAN_MAP:
        want_pb, shift, _ = GRAN_MAP[gk]
        if pb != want_pb:
            raise ValueError(
                "granularities.%s.page_bytes=%d does not match expected %d in %s" % (gk, pb, want_pb, source)
            )
    else:
        if pb <= 0 or (pb & (pb - 1)) != 0:
            raise ValueError("invalid granularities.%s.page_bytes=%d in %s" % (gk, pb, source))
        shift = pb.bit_length() - 1

    rngs = gv.get("ranges")
    if not isinstance(rngs, list):
        raise ValueError("invalid granularities.%s.ranges in %s" % (gk, source))

    total_pages = 0
    prev_p1: int | None = None
    norm_ranges: list[dict] = []
    page_starts: list[int] = []
    for idx, r in enumerate(rngs):
        if not isinstance(r, dict):
            raise ValueError("invalid range[%d] in granularities.%s in %s" % (idx, gk, source))
        for rk in ("start", "end_exclusive", "pages", "first_page_index", "last_page_index", "mib"):
            if rk not in r:
                raise ValueError("missing %s in granularities.%s.ranges[%d] in %s" % (rk, gk, idx, source))
        if not isinstance(r["start"], str) or not isinstance(r["end_exclusive"], str):
            raise ValueError("invalid hex range bounds in granularities.%s.ranges[%d] in %s" % (gk, idx, source))
        start_addr = parse_u64(r["start"])
        end_excl = parse_u64(r["end_exclusive"])
        p0 = _require_nonneg_int(r["first_page_index"], "granularities.%s.ranges[%d].first_page_index" % (gk, idx), source)
        p1 = _require_nonneg_int(r["last_page_index"], "granularities.%s.ranges[%d].last_page_index" % (gk, idx), source)
        cnt = _require_nonneg_int(r["pages"], "granularities.%s.ranges[%d].pages" % (gk, idx), source)
        if isinstance(r["mib"], bool) or not isinstance(r["mib"], (int, float)) or not math.isfinite(float(r["mib"])):
            raise ValueError("invalid mib in granularities.%s.ranges[%d] in %s" % (gk, idx, source))

        if p1 < p0 or cnt == 0:
            raise ValueError(
                "invalid page index interval %d..%d (pages=%d) in granularities.%s.ranges[%d] in %s"
                % (p0, p1, cnt, gk, idx, source)
            )
        if (start_addr & (pb - 1)) != 0 or (end_excl & (pb - 1)) != 0 or end_excl <= start_addr:
            raise ValueError(
                "unaligned or invalid address bounds %s..%s for page_bytes=%d in granularities.%s.ranges[%d] in %s"
                % (r["start"], r["end_exclusive"], pb, gk, idx, source)
            )
        if start_addr != (p0 << shift) or end_excl != ((p1 + 1) << shift):
            raise ValueError(
                "inconsistent range bounds %s..%s vs page indices %d..%d in granularities.%s.ranges[%d] in %s"
                % (r["start"], r["end_exclusive"], p0, p1, gk, idx, source)
            )
        if cnt != (p1 - p0 + 1) or cnt != ((end_excl - start_addr) >> shift):
            raise ValueError(
                "inconsistent page count %d vs index interval %d..%d in granularities.%s.ranges[%d] in %s"
                % (cnt, p0, p1, gk, idx, source)
            )
        if "bytes" in r:
            rb = _require_nonneg_int(r["bytes"], "granularities.%s.ranges[%d].bytes" % (gk, idx), source)
            if rb != cnt * pb:
                raise ValueError(
                    "inconsistent bytes=%d vs pages*page_bytes=%d in granularities.%s.ranges[%d] in %s"
                    % (rb, cnt * pb, gk, idx, source)
                )
        want_mib = round((cnt * pb) / (1024.0 * 1024.0), 4)
        if abs(float(r["mib"]) - want_mib) > 1e-3:
            raise ValueError(
                "inconsistent mib=%s vs expected %.4f in granularities.%s.ranges[%d] in %s"
                % (r["mib"], want_mib, gk, idx, source)
            )
        if prev_p1 is not None and p0 <= prev_p1:
            raise ValueError(
                "overlapping or unsorted page ranges in granularities.%s (prev_last=%d, next_first=%d) in %s"
                % (gk, prev_p1, p0, source)
            )
        prev_p1 = p1
        total_pages += cnt
        nr = dict(r)
        nr["bytes"] = cnt * pb
        nr["mib"] = want_mib
        norm_ranges.append(nr)
        # Only materialize full page list for 64k within the GA100 driver hard cap (never allocate over-limit spans).
        if gk == "64k" and total_pages <= GA100_DRIVER_MAX_BLACKLIST_PAGES:
            for p_i in range(p0, p1 + 1):
                page_starts.append(p_i << shift)

    if up != total_pages:
        raise ValueError(
            "granularities.%s.unique_pages=%d does not match summed range pages=%d in %s"
            % (gk, up, total_pages, source)
        )
    if "total_bytes" in gv:
        tb = _require_nonneg_int(gv["total_bytes"], "granularities.%s.total_bytes" % gk, source)
        if tb != total_pages * pb:
            raise ValueError(
                "granularities.%s.total_bytes=%d does not match unique_pages*page_bytes=%d in %s"
                % (gk, tb, total_pages * pb, source)
            )
    if "total_mib" in gv:
        tm = gv["total_mib"]
        if isinstance(tm, bool) or not isinstance(tm, (int, float)) or not math.isfinite(float(tm)):
            raise ValueError("invalid granularities.%s.total_mib in %s" % (gk, source))
        want_tmib = round((total_pages * pb) / (1024.0 * 1024.0), 4)
        if abs(float(tm) - want_tmib) > 1e-3:
            raise ValueError(
                "granularities.%s.total_mib=%s does not match expected %.4f in %s" % (gk, tm, want_tmib, source)
            )

    if event_count is not None:
        if event_count == 0 and (total_pages != 0 or norm_ranges):
            raise ValueError("granularities.%s must be empty when event_count=0 in %s" % (gk, source))
        if event_count > 0 and (total_pages == 0 or not norm_ranges):
            raise ValueError("granularities.%s must be non-empty when event_count=%d in %s" % (gk, event_count, source))

    if address_span is not None and norm_ranges:
        lo_s = parse_u64(address_span["min"])
        hi_s = parse_u64(address_span["max"])
        want_first_addr = (lo_s >> shift) << shift
        want_last_end = ((hi_s >> shift) + 1) << shift
        got_first_addr = parse_u64(norm_ranges[0]["start"])
        got_last_end = parse_u64(norm_ranges[-1]["end_exclusive"])
        if got_first_addr != want_first_addr or got_last_end != want_last_end:
            raise ValueError(
                "granularities.%s range span %s..%s does not match address_span %s..%s in %s"
                % (gk, norm_ranges[0]["start"], norm_ranges[-1]["end_exclusive"],
                   address_span["min"], address_span["max"], source)
            )

    norm_gv = dict(gv)
    norm_gv["page_bytes"] = pb
    norm_gv["unique_pages"] = total_pages
    norm_gv["total_bytes"] = total_pages * pb
    norm_gv["total_mib"] = round((total_pages * pb) / (1024.0 * 1024.0), 4)
    norm_gv["ranges"] = norm_ranges
    return norm_gv, page_starts


def _validated_export_granularities(rep: dict) -> tuple[dict, dict, list[int]]:
    """Validate 64k + 2m granularities (deriving exact totals) without enumerating over-cap page lists."""
    grans = rep.get("granularities")
    if not isinstance(grans, dict) or "64k" not in grans:
        raise ValueError("report is missing granularities['64k']")
    if "2m" not in grans:
        raise ValueError("report is missing granularities['2m']")
    ev_ct = rep.get("event_count") if (isinstance(rep.get("event_count"), int) and not isinstance(rep.get("event_count"), bool)) else None
    span = rep.get("address_span") if isinstance(rep.get("address_span"), dict) else None
    norm_g64, pages_64k = _validate_granularity_entry("64k", grans["64k"], source="<export>", event_count=ev_ct, address_span=span)
    norm_g2m, _ = _validate_granularity_entry("2m", grans["2m"], source="<export>", event_count=ev_ct, address_span=span)
    return norm_g64, norm_g2m, pages_64k


def _extract_64k_pages(rep: dict) -> list[int]:
    norm_g64, _norm_g2m, pages = _validated_export_granularities(rep)
    if norm_g64["unique_pages"] > GA100_DRIVER_MAX_BLACKLIST_PAGES:
        raise ValueError(
            "64 KiB page count %d exceeds GA100 driver hard cap (%d); refusing to enumerate over-limit range"
            % (norm_g64["unique_pages"], GA100_DRIVER_MAX_BLACKLIST_PAGES)
        )
    return pages


def _render_blacklist_c(
    rep: dict,
    bdf_info: dict | None,
    pages_64k: list[int],
    card_label: str | None,
    uuid_info: dict | None = None,
) -> str:
    g64 = rep["granularities"]["64k"]
    g2m = rep["granularities"]["2m"]
    lines = [
        "/*",
        " * Per-card static HBM 64 KiB page retirement snippet for GA100 (CMP 170HX).",
        " * Target file:     src/nvidia/src/kernel/gpu/mem_mgr/arch/ampere/mem_mgr_ga100.c",
        " * Target function: memmgrGetBlackListPages_GA100()",
        " * Placement:       Insert at the very top of memmgrGetBlackListPages_GA100(),",
        " *                  before PDB_PROP_GPU_ALLOW_PAGE_RETIREMENT / InfoROM checks.",
        " *",
    ]
    if uuid_info is not None:
        lines.append(
            " * Card GPU UUID:   %s (hardware identity match; follows card across PCIe slots/hosts)"
            % uuid_info["canonical"]
        )
    if bdf_info is not None:
        suffix = " (informational; matched by GPU UUID)" if uuid_info is not None else " (slot-bound match)"
        lines.append(" * Card PCI BDF:    %s%s" % (bdf_info["canonical"], suffix))
    if card_label:
        lines.append(" * Card label:      %s" % card_label)
    lines.extend([
        " * VRAM geometry:   %.0f GiB" % rep["vram_gib"],
        " * Verdict:         %s" % rep["verdict"],
        " * Address space:   %s" % rep["address_space"],
        " * Retired pages:   %d x 64 KiB (%.4f MiB with small-page fallback; %.4f MiB at 2 MiB hugepages)"
        % (len(pages_64k), g64["total_mib"], g2m["total_mib"]),
        " *",
        " * WARNING: PRIVATE TO THIS PHYSICAL CARD AND VRAM GEOMETRY.",
        " *          Do NOT copy to another card. Re-test and re-map after any 80 GB FBP burn.",
    ])
    if uuid_info is None and bdf_info is not None and bdf_info["function"] != 0:
        lines.append(
            " * NOTE:    Requested PCI function is .%d; GA100 RM matches (domain, bus, device)."
            % bdf_info["function"]
        )
    lines.append(" */")

    page_lines = ["            0x%xULL," % p for p in pages_64k]
    n_bad = len(pages_64k)
    guard = [
        "#if defined(NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES) && (%dU > NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES)" % n_bad,
        '#error "HBM_BLACKLIST page count exceeds GA100 NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES (512)"',
        "#endif",
    ]
    if uuid_info is not None:
        b = uuid_info["bytes"]
        row0 = ", ".join("0x%02xU" % x for x in b[:8])
        row1 = ", ".join("0x%02xU" % x for x in b[8:])
        code = [
            *guard,
            "    {",
            "        static const NvU8 s_hbmTargetUuid[16] = {",
            "            %s," % row0,
            "            %s," % row1,
            "        };",
            "        NvBool bHbmCardMatch = NV_FALSE;",
            "",
            "        if (!pGpu->gpuUuid.isInitialized)",
            "        {",
            "            (void)gpuGetGidInfo(pGpu, NULL, NULL,",
            "                                DRF_DEF(2080_GPU_CMD, _GPU_GET_GID_FLAGS, _TYPE, _SHA1));",
            "        }",
            "        if (!pGpu->gpuUuid.isInitialized)",
            "        {",
            '            NV_PRINTF(LEVEL_ERROR,',
            '                      "HBM_BLACKLIST %04x:%02x:%02x.0: GPU UUID unavailable during blacklist init; static retirement skipped\\n",',
            "                      gpuGetDomain(pGpu), gpuGetBus(pGpu), gpuGetDevice(pGpu));",
            "        }",
            "        else if (portMemCmp(pGpu->gpuUuid.uuid, s_hbmTargetUuid, sizeof(s_hbmTargetUuid)) == 0)",
            "        {",
            "            bHbmCardMatch = NV_TRUE;",
            "        }",
            "",
            "        if (bHbmCardMatch)",
            "        {",
            "            static const NvU64 s_hbmBadPages[%d] = {" % n_bad,
            *("    " + pl for pl in page_lines),
            "            };",
            "            const NvU32 nBad = %dU;" % n_bad,
            "            NvU32 i;",
            "",
            "            if (pCount == NULL)",
            "            {",
            "                return NV_ERR_INVALID_ARGUMENT;",
            "            }",
            "            if (pBlAddrs == NULL || *pCount < nBad)",
            "            {",
            "                *pCount = nBad;",
            "                return NV_ERR_BUFFER_TOO_SMALL;",
            "            }",
            "            for (i = 0; i < nBad; i++)",
            "            {",
            "                pBlAddrs[i].address = s_hbmBadPages[i];",
            "                pBlAddrs[i].type    = NV2080_CTRL_FB_OFFLINED_PAGES_SOURCE_DPR_DBE;",
            "            }",
            "            *pCount = nBad;",
            '            NV_PRINTF(LEVEL_ERROR,',
            '                      "HBM_BLACKLIST %s (%04x:%02x:%02x.0) retired %u 64 KiB page(s) (first=0x%llx last=0x%llx)\\n",',
            '                      "%s",' % uuid_info["canonical"],
            "                      gpuGetDomain(pGpu), gpuGetBus(pGpu), gpuGetDevice(pGpu),",
            "                      nBad, s_hbmBadPages[0], s_hbmBadPages[nBad - 1]);",
            "            return NV_OK;",
            "        }",
            "    }",
            "",
        ]
    else:
        assert bdf_info is not None
        code = [
            *guard,
            "    if (gpuGetDomain(pGpu) == 0x%04xU &&" % bdf_info["domain"],
            "        gpuGetBus(pGpu)    == 0x%02xU &&" % bdf_info["bus"],
            "        gpuGetDevice(pGpu) == 0x%02xU)" % bdf_info["device"],
            "    {",
            "        static const NvU64 s_hbmBadPages[%d] = {" % n_bad,
            *page_lines,
            "        };",
            "        const NvU32 nBad = %dU;" % n_bad,
            "        NvU32 i;",
            "",
            "        if (pCount == NULL)",
            "        {",
            "            return NV_ERR_INVALID_ARGUMENT;",
            "        }",
            "        if (pBlAddrs == NULL || *pCount < nBad)",
            "        {",
            "            *pCount = nBad;",
            "            return NV_ERR_BUFFER_TOO_SMALL;",
            "        }",
            "        for (i = 0; i < nBad; i++)",
            "        {",
            "            pBlAddrs[i].address = s_hbmBadPages[i];",
            "            pBlAddrs[i].type    = NV2080_CTRL_FB_OFFLINED_PAGES_SOURCE_DPR_DBE;",
            "        }",
            "        *pCount = nBad;",
            '        NV_PRINTF(LEVEL_ERROR,',
            '                  "HBM_BLACKLIST %04x:%02x:%02x.%d retired %u 64 KiB page(s) (first=0x%llx last=0x%llx)\\n",',
            "                  gpuGetDomain(pGpu), gpuGetBus(pGpu), gpuGetDevice(pGpu), %d," % bdf_info["function"],
            "                  nBad, s_hbmBadPages[0], s_hbmBadPages[nBad - 1]);",
            "        return NV_OK;",
            "    }",
            "",
        ]
    return "\n".join(lines + code)


def _render_install_and_rollback(
    rep: dict,
    bdf_info: dict | None,
    pages_64k: list[int],
    c_filename: str,
    card_label: str | None,
    uuid_info: dict | None = None,
) -> str:
    g64 = rep["granularities"]["64k"]
    g2m = rep["granularities"]["2m"]
    id_lines = []
    if uuid_info is not None:
        id_lines.append(
            "- **Match mode:** `gpu_uuid` (`%s`, follows this physical GPU across PCIe slots/hosts)"
            % uuid_info["canonical"]
        )
    if bdf_info is not None:
        id_lines.append(
            "- **PCI BDF:** `%s` (domain `0x%04x`, bus `0x%02x`, device `0x%02x`, function `%d`)%s"
            % (
                bdf_info["canonical"], bdf_info["domain"], bdf_info["bus"], bdf_info["device"], bdf_info["function"],
                "" if uuid_info is None else " (informational)",
            )
        )
    if card_label:
        id_lines.append("- **Card label:** `%s`" % card_label)
    id_block = "\n".join(id_lines) + "\n"
    all_warns = list(rep.get("warnings", []))
    if uuid_info is None:
        all_warns.append(
            "SLOT-BOUND MATCH (--bdf only): moving this card to another PCIe slot or host will silently stop masking it "
            "(and retire pages on whichever GPU takes the old slot). Re-export with --gpu-uuid GPU-... to follow the card."
        )
    extra_warns = ""
    if all_warns:
        extra_warns = "\n### Triage warnings carried from analysis\n\n" + "\n".join(
            "- %s" % w for w in all_warns
        ) + "\n"
    target_desc = uuid_info["canonical"] if uuid_info is not None else bdf_info["canonical"]
    verify_cmd = (
        "nvidia-smi --query-gpu=uuid,pci.bus_id,memory.total --format=csv"
        if uuid_info is not None
        else "lspci -Dnn | grep -i nvidia"
    )
    expected_log = (
        "HBM_BLACKLIST %s (<domain>:<bus>:<dev>.0) retired %d 64 KiB page(s) (first=%#x last=%#x)"
        % (uuid_info["canonical"], len(pages_64k), pages_64k[0], pages_64k[-1])
        if uuid_info is not None
        else "HBM_BLACKLIST %s retired %d 64 KiB page(s) (first=%#x last=%#x)"
        % (bdf_info["canonical"], len(pages_64k), pages_64k[0], pages_64k[-1])
    )

    return (
        "# Per-Card HBM Page Retirement Install and Rollback Checklist\n\n"
        "> **PRIVATE PER-CARD KIT:** Do not copy these files to another GPU. "
        "Re-test and re-map physical pages after any 80 GB FBP fuse burn%s.\n\n"
        "## Card Summary\n\n"
        "%s"
        "- **VRAM geometry:** `%.0f GiB`\n"
        "- **Triage verdict:** `%s`\n"
        "- **Address space:** `%s`\n"
        "- **Retired 64 KiB pages:** `%d` (`%#x` .. `%#x`, GA100 driver max `%d`)\n"
        "- **Capacity cost (with small-page fallback):** `%.4f MiB` (`%d` x 64 KiB)\n"
        "- **Capacity cost (without small-page fallback, 2 MiB hugepages):** `%.4f MiB` (`%d` x 2 MiB)\n"
        "- **Generated C snippet:** `%s`\n"
        "- **Manifest:** `retirement-manifest.json`\n"
        "%s\n"
        "## 1. Capture Baseline\n\n"
        "1. Verify the target card identity:\n"
        "   ```sh\n"
        "   %s\n"
        "   ```\n"
        "   Confirm `%s` is the affected CMP 170HX card.\n"
        "2. Confirm visible VRAM matches `%.0f GiB` (`nvidia-smi --query-gpu=pci.bus_id,memory.total --format=csv`).\n"
        "3. Save the baseline failing `memtest_vulkan` log (and `hbm_diag.log` if mapped via `HBM_DIAG`).\n\n"
        "## 2. Create Verified Rollback Copy of `nvidia.ko`\n\n"
        "```sh\n"
        "mkdir -p ~/cmp170-rollback\n"
        "MOD=$(modinfo -n nvidia)\n"
        "cp -a \"$MOD\" ~/cmp170-rollback/nvidia.ko\n"
        "sha256sum \"$MOD\" ~/cmp170-rollback/nvidia.ko | tee ~/cmp170-rollback/nvidia.ko.sha256\n"
        "# If $MOD ends in .zst or .xz, keep a copy with the original filename as well:\n"
        "# cp -a \"$MOD\" ~/cmp170-rollback/$(basename \"$MOD\")\n"
        "```\n\n"
        "## 3. Patch `mem_mgr_ga100.c`\n\n"
        "1. If you previously added the temporary `HBM_DIAG` snippet to `src/nvidia/src/kernel/gpu/mem_mgr/mem_desc.c`, "
        "remove it first so normal runs do not spam `dmesg`.\n"
        "2. Open `src/nvidia/src/kernel/gpu/mem_mgr/arch/ampere/mem_mgr_ga100.c` and locate "
        "`memmgrGetBlackListPages_GA100()`.\n"
        "3. Insert the contents of `%s` at the very top of `memmgrGetBlackListPages_GA100()`, "
        "before the `PDB_PROP_GPU_ALLOW_PAGE_RETIREMENT` / InfoROM control checks.\n\n"
        "## 4. Build, Verify, Install, and Update Initramfs\n\n"
        "```sh\n"
        "make modules -j$(nproc)\n"
        "modinfo kernel-open/nvidia.ko | grep -E \"filename|vermagic|version\"\n"
        "strings kernel-open/nvidia.ko | grep HBM_BLACKLIST\n"
        "sudo make modules_install\n"
        "sudo depmod -a\n"
        "sudo update-initramfs -u -k \"$(uname -r)\"\n"
        "sudo reboot\n"
        "```\n\n"
        "## 5. Boot Log Verification\n\n"
        "After reboot, confirm the driver matched `%s` and retired `%d` page(s):\n\n"
        "```sh\n"
        "dmesg | grep HBM_BLACKLIST\n"
        "```\n\n"
        "Expected line:\n\n"
        "```text\n"
        "%s\n"
        "```\n\n"
        "## 6. Acceptance Criteria\n\n"
        "1. Run `memtest_vulkan` standard 5-minute test on the target GPU: **must PASS with 0 errors**.\n"
        "2. Run an extended `memtest_vulkan` pass plus `cuda_memtest` (for example test 6) and a real "
        "compute/inference workload while monitoring HBM temperature (< 75 C).\n"
        "3. Check `dmesg` for any Xid 31, 48, 63, 64, 79, or 172 errors.\n\n"
        "## 7. Exact Rollback Commands\n\n"
        "If the patched module fails to load, hits Xid errors, or degrades stability:\n\n"
        "```sh\n"
        "MOD=$(modinfo -n nvidia)\n"
        "sudo cp -a ~/cmp170-rollback/nvidia.ko \"$MOD\"\n"
        "sha256sum -c ~/cmp170-rollback/nvidia.ko.sha256\n"
        "sudo depmod -a\n"
        "sudo update-initramfs -u -k \"$(uname -r)\"\n"
        "sudo reboot\n"
        "```\n\n"
        "If the host boots without GPU init, log in over SSH or console, run the rollback commands above, "
        "and reboot.\n"
    ) % (
        "" if uuid_info is not None else " or PCIe slot change",
        id_block,
        rep["vram_gib"],
        rep["verdict"],
        rep["address_space"],
        len(pages_64k), pages_64k[0], pages_64k[-1], GA100_DRIVER_MAX_BLACKLIST_PAGES,
        g64["total_mib"], g64["unique_pages"],
        g2m["total_mib"], g2m["unique_pages"],
        c_filename,
        extra_warns,
        verify_cmd,
        target_desc,
        rep["vram_gib"],
        c_filename,
        target_desc, len(pages_64k),
        expected_log,
    )


def _write_private_file(dir_fd: int, filename: str, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    wrote_ok = False
    try:
        os.fchmod(fd, 0o600)
        data = content.encode("utf-8")
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        wrote_ok = True
    finally:
        os.close(fd)
        if not wrote_ok:
            try:
                os.unlink(filename, dir_fd=dir_fd)
            except OSError:
                pass


def export_retirement_kit(
    rep: dict,
    export_dir: str,
    bdf: str = "",
    card_label: str | None = None,
    allow_large_blacklist: bool = False,
    gpu_uuid: str | None = None,
) -> dict:
    """Export a private per-card GA100 retirement kit behind fail-closed safety gates.

    Writes nothing (and does not create export_dir) if any safety gate fails.
    """
    # Gate 1: Strict card identity validation (GPU UUID recommended, or PCI BDF).
    if not bdf and not gpu_uuid:
        raise ValueError(
            "export requires --gpu-uuid GPU-... (recommended, follows the card across slots/hosts) "
            "or --bdf <DDDD:BB:DD.F> (e.g. 0000:41:00.0 from `lspci -Dnn | grep -i nvidia`) "
            "so the generated snippet matches only the target card"
        )
    bdf_info = parse_bdf(bdf) if bdf else None
    uuid_info = parse_gpu_uuid(gpu_uuid) if gpu_uuid else None
    match_mode = "gpu_uuid" if uuid_info is not None else "pci_bdf"
    clean_label = _sanitize_card_label(card_label)

    # Gate 2: Physical mapping integrity (refuse unmapped/out-of-range offsets or incomplete breaks).
    pmap = rep.get("physical_mapping")
    if pmap is not None:
        if not pmap.get("ok", False) or pmap.get("errors") or pmap.get("unmapped_events"):
            detail = "; ".join(pmap.get("errors") or ["unmapped or out-of-range offsets present"])
            raise ValueError(
                "cannot export retirement kit with incomplete or out-of-range HBM_DIAG mapping: %s" % detail
            )

    # Gate 3: Physical address space required (refuse raw Vulkan/CUDA buffer offsets).
    addr_space = rep.get("address_space")
    if addr_space not in ("physical", "physical_mapped"):
        raise ValueError(
            "cannot export retirement kit from address space %r: Vulkan/CUDA buffer offsets shift across "
            "allocations and memory reservations. Map offsets to physical HBM pages first with "
            "`cimp mem diag-snippet` + `--diag-log <dmesg.log>`, or pass `--physical` ONLY if inputs are "
            "already verified physical HBM addresses." % (addr_space,)
        )

    # Gate 4: Fenceable verdict allow-list.
    verdict = rep.get("verdict")
    if verdict not in FENCEABLE_VERDICTS:
        reasons = {
            "WIDESPREAD_OR_SCATTERED": (
                "verdict is WIDESPREAD_OR_SCATTERED: static page retirement cannot safely fix scattered "
                "errors; check HBM cooling (< 75 C), clocks, power limit, HBMVDD rail, or a bad bank column"
            ),
            "CLEAN": "verdict is CLEAN: completed pass had zero failing memory addresses, so there is nothing to retire",
            "INSUFFICIENT_EVIDENCE": (
                "verdict is INSUFFICIENT_EVIDENCE: input had neither error addresses nor a completed pass "
                "marker, so there is nothing validated to retire"
            ),
            "NO_ADDRESSES_PARSED": (
                "verdict is NO_ADDRESSES_PARSED: failure text appeared in the log but no error addresses "
                "were parsed; inspect the raw log or supply explicit addresses"
            ),
            "OUT_OF_VRAM_BOUNDS": (
                "verdict is OUT_OF_VRAM_BOUNDS: one or more physical 64 KiB pages fall outside %s VRAM "
                "bounds; verify --vram-gib and the physical address source before retiring pages"
                % (
                    ("%.0f GiB" % float(rep["vram_gib"]))
                    if isinstance(rep.get("vram_gib"), (int, float))
                    and not isinstance(rep.get("vram_gib"), bool)
                    and math.isfinite(float(rep["vram_gib"]))
                    else ("%r GiB" % (rep.get("vram_gib"),))
                )
            ),
        }
        raise ValueError(
            reasons.get(
                verdict,
                "verdict %r is not fenceable by static page retirement (allowed: %s)"
                % (verdict, ", ".join(sorted(FENCEABLE_VERDICTS))),
            )
        )

    # Gate 5 & Gate 6: Validate 64k + 2m ranges, VRAM bounds, and caps BEFORE enumerating any over-limit page list.
    g64, g2m, pages_64k = _validated_export_granularities(rep)
    page_count_64k = g64["unique_pages"]
    if page_count_64k <= 0 or not g64["ranges"]:
        raise ValueError("no 64 KiB physical pages found to retire")
    raw_vram = rep.get("vram_gib")
    if (
        "vram_gib" not in rep
        or raw_vram is None
        or isinstance(raw_vram, bool)
        or not isinstance(raw_vram, (int, float))
    ):
        raise ValueError("cannot export retirement kit without a valid finite numeric vram_gib in report")
    try:
        vram_gib_val = validate_vram_gib(raw_vram)
    except ValueError as e:
        raise ValueError("cannot export retirement kit with invalid vram_gib: %s" % e)
    vram_bytes = int(round(vram_gib_val * (1024 ** 3)))

    # Check VRAM bounds directly on validated range endpoints (O(#ranges), zero over-limit allocation).
    for rng in g64["ranges"]:
        r_start = parse_u64(rng["start"])
        r_end = parse_u64(rng["end_exclusive"])
        if vram_bytes <= 0 or r_end > vram_bytes:
            first_oob = max(r_start, (vram_bytes // PAGE_SIZE_64K) * PAGE_SIZE_64K)
            raise ValueError(
                "refusing to export out-of-VRAM physical page %#x (exceeds %.0f GiB VRAM bounds)"
                % (first_oob, vram_gib_val)
            )

    # Gate 6a: Non-overridable GA100 driver hard cap (512 pages = NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES).
    if page_count_64k > GA100_DRIVER_MAX_BLACKLIST_PAGES:
        raise ValueError(
            "refusing to export %d retired 64 KiB pages (%.2f MiB): exceeds GA100 driver hard limit of %d pages "
            "(NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES in kmemsysGetMaximumBlacklistPages_GA100). "
            "Returning > %d pages triggers NV_ERR_BUFFER_TOO_SMALL and causes the driver to silently drop "
            "the entire blacklist. --allow-large-blacklist cannot override this hardware/driver limit."
            % (
                page_count_64k,
                (page_count_64k * PAGE_SIZE_64K) / (1024 * 1024),
                GA100_DRIVER_MAX_BLACKLIST_PAGES,
                GA100_DRIVER_MAX_BLACKLIST_PAGES,
            )
        )

    # Gate 6b: Soft safety cap (> 256 pages = > 16 MiB requires --allow-large-blacklist, up to 512 max).
    if page_count_64k > MAX_SAFE_RETIRE_PAGES_64K and not allow_large_blacklist:
        raise ValueError(
            "refusing to export %d retired 64 KiB pages (%.2f MiB), which exceeds the safe cap of %d pages "
            "(%.2f MiB): a page list this large usually points to thermal, voltage rail, or bank-column "
            "failure rather than isolated weak cells. Pass --allow-large-blacklist (up to the %d-page GA100 "
            "driver limit) only if you have confirmed a stable, localized defect."
            % (
                page_count_64k,
                (page_count_64k * PAGE_SIZE_64K) / (1024 * 1024),
                MAX_SAFE_RETIRE_PAGES_64K,
                (MAX_SAFE_RETIRE_PAGES_64K * PAGE_SIZE_64K) / (1024 * 1024),
                GA100_DRIVER_MAX_BLACKLIST_PAGES,
            )
        )

    # Gate 7: Safe target directory checks (refuse symlinked or existing export_dir).
    if not export_dir or not isinstance(export_dir, str):
        raise ValueError("export_dir must be a non-empty path")
    norm_dir = export_dir.rstrip(os.sep) or os.sep
    if os.path.islink(norm_dir):
        raise OSError("refusing to export into symlink path: %s" % export_dir)
    if os.path.exists(norm_dir):
        st = os.lstat(norm_dir)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError("export path exists and is not a directory: %s" % export_dir)
        raise FileExistsError(
            "refusing to export into existing directory %s (choose a new directory path; "
            "existing directories and earlier kits are never modified)" % export_dir
        )

    slug = uuid_info["slug"] if uuid_info is not None else bdf_info["slug"]
    c_filename = "blacklist-ga100-%s.c" % slug
    manifest_filename = "retirement-manifest.json"
    checklist_filename = "INSTALL_AND_ROLLBACK.md"

    rep_norm = dict(rep)
    rep_norm["granularities"] = dict(rep["granularities"])
    rep_norm["granularities"]["64k"] = g64
    rep_norm["granularities"]["2m"] = g2m
    manifest_warnings = [
        "PRIVATE PER-CARD ARTIFACT: do not copy this manifest or C snippet to another card.",
        "80 GB FBP BURN: re-test and re-map every physical page after any 80 GB FBP fuse burn.",
    ]
    if uuid_info is not None:
        manifest_warnings.append(
            "GPU UUID IDENTITY: snippet matches hardware GPU UUID %s and follows this card across PCIe slots/hosts."
            % uuid_info["canonical"]
        )
    else:
        manifest_warnings.append(
            "PCI BDF IDENTITY (SLOT-BOUND): update domain/bus/device checks if the card moves to another PCIe slot or host, "
            "or re-export with --gpu-uuid GPU-... so the mask follows the card."
        )
    for w in rep.get("warnings", []):
        if w not in manifest_warnings:
            manifest_warnings.append(w)

    manifest = {
        "schema_version": 2 if uuid_info is not None else 1,
        "private_per_card": True,
        "match_mode": match_mode,
        "gpu_uuid": uuid_info["canonical"] if uuid_info is not None else None,
        "bdf": (
            {
                "canonical": bdf_info["canonical"],
                "domain": "0x%04x" % bdf_info["domain"],
                "bus": "0x%02x" % bdf_info["bus"],
                "device": "0x%02x" % bdf_info["device"],
                "function": bdf_info["function"],
                "slug": bdf_info["slug"],
            }
            if bdf_info is not None
            else None
        ),
        "card_label": clean_label,
        "vram_gib": rep["vram_gib"],
        "verdict": verdict,
        "address_space": addr_space,
        "page_size_bytes": PAGE_SIZE_64K,
        "ga100_driver_max_pages": GA100_DRIVER_MAX_BLACKLIST_PAGES,
        "retired_page_count_64k": len(pages_64k),
        "retired_pages_64k": ["0x%x" % p for p in pages_64k],
        "retired_ranges_64k": g64["ranges"],
        "capacity_cost": {
            "with_small_page_fallback_bytes": g64["total_bytes"],
            "with_small_page_fallback_mib": g64["total_mib"],
            "without_small_page_fallback_2m_pages": g2m["unique_pages"],
            "without_small_page_fallback_2m_bytes": g2m["total_bytes"],
            "without_small_page_fallback_2m_mib": g2m["total_mib"],
        },
        "logical_to_physical_map": (
            {
                "md": pmap["md"],
                "page_bytes": pmap["page_bytes"],
                "segments": pmap["segments"],
                "unique_mappings": pmap["unique_mappings"],
            }
            if pmap is not None
            else None
        ),
        "exported_files": {
            "c_snippet": c_filename,
            "manifest": manifest_filename,
            "checklist": checklist_filename,
        },
        "warnings": manifest_warnings,
    }

    c_text = _render_blacklist_c(rep_norm, bdf_info, pages_64k, clean_label, uuid_info=uuid_info)
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    checklist_text = _render_install_and_rollback(
        rep_norm, bdf_info, pages_64k, c_filename, clean_label, uuid_info=uuid_info
    )

    # Atomically create a brand-new directory (mode 0700); never fchmod an existing or swapped directory.
    try:
        os.mkdir(norm_dir, 0o700)
    except FileExistsError:
        raise FileExistsError(
            "refusing to export into existing directory %s (choose a new directory path; "
            "existing directories and earlier kits are never modified)" % export_dir
        )
    dir_fd = -1
    dir_verified = False
    created_files: list[str] = []
    kit_items = (
        (c_filename, c_text),
        (manifest_filename, manifest_text),
        (checklist_filename, checklist_text),
    )
    try:
        dir_fd = os.open(norm_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fst = os.fstat(dir_fd)
        lst = os.lstat(norm_dir)
        if (
            not stat.S_ISDIR(fst.st_mode)
            or fst.st_uid != os.geteuid()
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            raise OSError(
                "refusing to export into %s: directory identity or ownership changed after creation" % export_dir
            )
        dir_verified = True
        os.fchmod(dir_fd, 0o700)
        for fname, content in kit_items:
            _write_private_file(dir_fd, fname, content)
            created_files.append(fname)
    except BaseException:
        for fname in reversed(created_files):
            try:
                if dir_fd >= 0:
                    os.unlink(fname, dir_fd=dir_fd)
                else:
                    os.unlink(os.path.join(norm_dir, fname))
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass
            dir_fd = -1
        if dir_verified:
            try:
                os.rmdir(norm_dir)
            except OSError:
                pass
        raise
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)

    abs_dir = os.path.abspath(norm_dir)
    return {
        "export_dir": abs_dir,
        "match_mode": match_mode,
        "gpu_uuid": uuid_info["canonical"] if uuid_info is not None else None,
        "bdf": bdf_info["canonical"] if bdf_info is not None else None,
        "card_label": clean_label,
        "retired_page_count_64k": len(pages_64k),
        "files": {
            "c_snippet": os.path.join(abs_dir, c_filename),
            "manifest": os.path.join(abs_dir, manifest_filename),
            "checklist": os.path.join(abs_dir, checklist_filename),
        },
    }


def _normalize_card_identity(raw: dict | None) -> dict:
    src = raw if isinstance(raw, dict) else {}
    die_s = src.get("die_id_sha256")
    uuid_s = src.get("gpu_uuid")
    bdf_s = src.get("bdf")
    lbl_s = src.get("card_label")
    return {
        "die_id_sha256": parse_die_id(die_s) if die_s else None,
        "gpu_uuid": parse_gpu_uuid(uuid_s)["canonical"] if uuid_s else None,
        "bdf": parse_bdf(bdf_s)["canonical"] if bdf_s else None,
        "card_label": _sanitize_card_label(lbl_s) if lbl_s else None,
    }


def _normalize_runtime_context(raw: dict | None) -> dict:
    src = raw if isinstance(raw, dict) else {}
    hw_in = src.get("hw_remapped_rows") if isinstance(src.get("hw_remapped_rows"), dict) else {}
    ecc_raw = src.get("ecc_mode")
    ecc_val = normalize_ecc_mode(ecc_raw) if ecc_raw else None
    drv_raw = src.get("driver_build")
    drv_val = str(drv_raw).strip() if drv_raw else None
    ret_raw = src.get("driver_retired_pages_64k")
    ret_val = int(ret_raw) if (ret_raw is not None and not isinstance(ret_raw, bool)) else None
    corr_raw = hw_in.get("correctable")
    uncorr_raw = hw_in.get("uncorrectable")
    hw_out = {
        "correctable": int(corr_raw) if (corr_raw is not None and not isinstance(corr_raw, bool)) else None,
        "uncorrectable": int(uncorr_raw) if (uncorr_raw is not None and not isinstance(uncorr_raw, bool)) else None,
        "pending": _parse_bool_flag(hw_in.get("pending")) if hw_in.get("pending") is not None else None,
        "failure_occurred": _parse_bool_flag(hw_in.get("failure_occurred")) if hw_in.get("failure_occurred") is not None else None,
    }
    bh_in = hw_in.get("bank_histogram")
    if isinstance(bh_in, dict) and bh_in:
        bh_out = {}
        for bk in ("max", "high", "partial", "low", "none"):
            v = bh_in.get(bk)
            if v is not None and not isinstance(v, bool):
                bh_out[bk] = int(v)
        if bh_out:
            hw_out["bank_histogram"] = bh_out
    out_ctx = {
        "ecc_mode": ecc_val,
        "driver_build": drv_val,
        "driver_retired_pages_64k": ret_val,
        "hw_remapped_rows": hw_out,
    }
    ec_in = src.get("ecc_counters")
    if isinstance(ec_in, dict) and ec_in:
        ec_out = {}
        for ek in ("volatile_dram_correctable", "volatile_dram_correctable_run",
                   "volatile_sram_correctable", "volatile_sram_correctable_run",
                   "volatile_uncorrectable",
                   "aggregate_dram_correctable", "aggregate_sram_correctable",
                   "aggregate_uncorrectable"):
            v = ec_in.get(ek)
            ec_out[ek] = int(v) if (v is not None and not isinstance(v, bool)) else None
        if any(v is not None for v in ec_out.values()):
            out_ctx["ecc_counters"] = ec_out
    return out_ctx


def save_receipt(rep: dict, path: str) -> str:
    """Atomically write a private 0600 JSON memory-triage receipt bound to its card_identity."""
    out_path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not out_path:
        raise ValueError("receipt path cannot be empty")
    parent = os.path.dirname(out_path) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.islink(out_path):
        raise ValueError("refusing to overwrite symlink receipt path: %s" % out_path)
    payload = dict(rep)
    payload["schema"] = MEM_RECEIPT_SCHEMA
    payload["card_identity"] = _normalize_card_identity(rep.get("card_identity"))
    payload["runtime_context"] = _normalize_runtime_context(rep.get("runtime_context"))
    tmp_path = "%s.tmp.%d.%s" % (out_path, os.getpid(), os.urandom(6).hex())
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=1, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return out_path


def _require_nonneg_int(val, field: str, source: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError("invalid %s in memory receipt %s (expected non-negative int)" % (field, source))
    return val


def validate_and_normalize_receipt(obj: dict, source: str = "<receipt>") -> dict:
    """Strictly validate all display/compare/export fields and normalize legacy CLEAN receipts."""
    if not isinstance(obj, dict):
        raise ValueError("not a valid CiMP memory report receipt (expected JSON object): %s" % source)

    verdict = obj.get("verdict")
    if not isinstance(verdict, str) or verdict not in KNOWN_VERDICTS:
        raise ValueError("invalid or missing verdict %r in memory receipt %s" % (verdict, source))

    aspace = obj.get("address_space")
    if not isinstance(aspace, str) or aspace not in KNOWN_ADDRESS_SPACES:
        raise ValueError("invalid or missing address_space %r in memory receipt %s" % (aspace, source))

    if "vram_gib" not in obj:
        raise ValueError("missing vram_gib in memory receipt %s" % source)
    vram_gib = validate_vram_gib(obj["vram_gib"])

    event_count = _require_nonneg_int(obj.get("event_count"), "event_count", source)
    unique_addresses = _require_nonneg_int(obj.get("unique_addresses"), "unique_addresses", source)

    rec = obj.get("recommendation")
    if not isinstance(rec, str):
        raise ValueError("missing or invalid recommendation in memory receipt %s" % source)

    bp_raw = obj.get("bit_profile")
    if not isinstance(bp_raw, dict):
        raise ValueError("missing or invalid bit_profile in memory receipt %s" % source)
    sb_ct = _require_nonneg_int(bp_raw.get("single_bit_events"), "bit_profile.single_bit_events", source)
    mb_ct = _require_nonneg_int(bp_raw.get("multi_bit_events"), "bit_profile.multi_bit_events", source)
    uk_ct = _require_nonneg_int(bp_raw.get("unknown_bit_events"), "bit_profile.unknown_bit_events", source)
    bi_raw = bp_raw.get("bit_indices")
    if not isinstance(bi_raw, list):
        raise ValueError("missing or invalid bit_profile.bit_indices in memory receipt %s" % source)
    norm_bi = []
    for item in bi_raw:
        if not isinstance(item, dict):
            raise ValueError("invalid bit_indices entry in memory receipt %s" % source)
        norm_bi.append({
            "bit": _require_nonneg_int(item.get("bit"), "bit_indices[].bit", source),
            "hits": _require_nonneg_int(item.get("hits"), "bit_indices[].hits", source),
        })

    modes_raw = obj.get("modes", {})
    if not isinstance(modes_raw, dict):
        raise ValueError("invalid modes in memory receipt %s" % source)
    norm_modes = {}
    for mk, mv in modes_raw.items():
        norm_modes[str(mk)] = _require_nonneg_int(mv, "modes[%r]" % (mk,), source)

    addr_span = obj.get("address_span")
    if addr_span is not None:
        if not isinstance(addr_span, dict) or not all(k in addr_span for k in ("min", "max", "bytes")):
            raise ValueError("invalid address_span in memory receipt %s" % source)
        if not isinstance(addr_span["min"], str) or not isinstance(addr_span["max"], str):
            raise ValueError("invalid address_span bounds in memory receipt %s" % source)
        lo_sp = parse_u64(addr_span["min"])
        hi_sp = parse_u64(addr_span["max"])
        sp_bytes = _require_nonneg_int(addr_span["bytes"], "address_span.bytes", source)
        if hi_sp < lo_sp or sp_bytes != (hi_sp - lo_sp):
            raise ValueError(
                "inconsistent address_span %s..%s (bytes=%d) in memory receipt %s"
                % (addr_span["min"], addr_span["max"], sp_bytes, source)
            )
    elif event_count > 0:
        raise ValueError("missing address_span for non-empty event_count=%d in memory receipt %s" % (event_count, source))

    grans_raw = obj.get("granularities")
    if not isinstance(grans_raw, dict) or "64k" not in grans_raw:
        raise ValueError("missing granularities['64k'] in memory receipt %s" % source)
    if "2m" not in grans_raw:
        raise ValueError("missing granularities['2m'] in memory receipt %s" % source)
    norm_grans = {}
    for gk, gv in grans_raw.items():
        norm_gv, _ = _validate_granularity_entry(
            gk, gv, source=source, event_count=event_count, address_span=addr_span
        )
        norm_grans[gk] = norm_gv

    iters_seen = _require_nonneg_int(obj.get("iterations_seen", 0), "iterations_seen", source)
    max_iter = obj.get("max_iteration")
    if max_iter is not None:
        max_iter = _require_nonneg_int(max_iter, "max_iteration", source)

    warnings_raw = obj.get("warnings")
    if not isinstance(warnings_raw, list) or not all(isinstance(x, str) for x in warnings_raw):
        raise ValueError("missing or invalid warnings list in memory receipt %s" % source)
    reminders_raw = obj.get("reminders")
    if not isinstance(reminders_raw, list) or not all(isinstance(x, str) for x in reminders_raw):
        raise ValueError("missing or invalid reminders list in memory receipt %s" % source)

    pmap = obj.get("physical_mapping")
    if pmap is not None:
        if not isinstance(pmap, dict) or "ok" not in pmap:
            raise ValueError("invalid physical_mapping in memory receipt %s" % source)

    pass_evidence = obj.get("pass_evidence") is True
    saw_fail = obj.get("saw_fail") is True
    norm_warnings = list(warnings_raw)

    # Normalize legacy CLEAN reports that lack affirmative pass_evidence (prevents false green on old empty-log JSONs).
    if verdict == "CLEAN":
        if event_count > 0:
            raise ValueError(
                "corrupt memory receipt %s: verdict is CLEAN but event_count=%d" % (source, event_count)
            )
        if saw_fail:
            verdict = "NO_ADDRESSES_PARSED"
            rec = "Normalized from CLEAN receipt with saw_fail=True; inspect raw memtest output."
            norm_warnings.append("Normalized legacy/inconsistent CLEAN receipt with saw_fail=True to NO_ADDRESSES_PARSED.")
        elif not pass_evidence:
            verdict = "INSUFFICIENT_EVIDENCE"
            rec = (
                "Normalized from legacy CLEAN receipt lacking affirmative pass_evidence; "
                "re-capture a completed memtest pass before treating this card as clean."
            )
            norm_warnings.append(
                "Legacy CLEAN receipt had no affirmative pass_evidence flag; normalized to INSUFFICIENT_EVIDENCE."
            )

    out = dict(obj)
    out["verdict"] = verdict
    out["address_space"] = aspace
    out["vram_gib"] = vram_gib
    out["event_count"] = event_count
    out["unique_addresses"] = unique_addresses
    out["recommendation"] = rec
    out["modes"] = norm_modes
    out["address_span"] = addr_span
    out["iterations_seen"] = iters_seen
    out["max_iteration"] = max_iter
    out["pass_evidence"] = pass_evidence
    out["saw_fail"] = saw_fail
    out["bit_profile"] = {
        "single_bit_events": sb_ct,
        "multi_bit_events": mb_ct,
        "unknown_bit_events": uk_ct,
        "bit_indices": norm_bi,
    }
    out["granularities"] = norm_grans
    out["warnings"] = norm_warnings
    out["reminders"] = list(reminders_raw)
    out["card_identity"] = _normalize_card_identity(obj.get("card_identity"))
    out["runtime_context"] = _normalize_runtime_context(obj.get("runtime_context"))

    # Guarantee report can render cleanly before handing it back to CLI or TUI.
    try:
        format_report_lines(out)
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError("malformed memory receipt %s (incomplete display structure: %s)" % (source, e)) from e
    return out


def load_receipt(path: str) -> dict:
    """Load, validate, and normalize a saved JSON memory-triage receipt without mutating its card_identity."""
    in_path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not in_path or not os.path.isfile(in_path):
        raise ValueError("memory receipt not found: %s" % (path or "(empty)"))
    with open(in_path, "r", encoding="utf-8") as fh:
        obj = json.load(fh)
    return validate_and_normalize_receipt(obj, source=in_path)


def _extract_side_summary(rep: dict) -> dict:
    ctx = _normalize_runtime_context(rep.get("runtime_context"))
    grans = rep.get("granularities") or {}
    p64 = ((grans.get("64k") or {}).get("unique_pages", 0))
    return {
        "verdict": rep.get("verdict"),
        "address_space": rep.get("address_space"),
        "vram_gib": rep.get("vram_gib"),
        "ecc_mode": ctx["ecc_mode"],
        "driver_build": ctx["driver_build"],
        "errors": int(rep.get("event_count", 0)),
        "unique_addresses": int(rep.get("unique_addresses", 0)),
        "last_iteration": rep.get("max_iteration"),
        "pass_evidence": bool(rep.get("pass_evidence", False)),
        "planned_pages_64k": int(p64),
        "driver_retired_pages_64k": ctx["driver_retired_pages_64k"],
        "hw_remapped_rows": dict(ctx["hw_remapped_rows"]),
    }


def compare_reports(before: dict, after: dict, *, allow_unidentified: bool = False) -> dict:
    """Compare two memory reports strictly bound to the card identity inside the saved captures."""
    id_b = _normalize_card_identity(before.get("card_identity"))
    id_a = _normalize_card_identity(after.get("card_identity"))

    matched_by: list[str] = []
    for key in ("die_id_sha256", "gpu_uuid"):
        vb, va = id_b.get(key), id_a.get(key)
        if vb and va:
            if vb != va:
                raise ValueError(
                    "card identity mismatch (%s: before=%s vs after=%s); refusing to pair different cards"
                    % (key, vb, va)
                )
            matched_by.append(key)
        elif vb or va:
            raise ValueError(
                "incomplete card identity (%s present in only one capture: before=%r after=%r); "
                "cannot verify both captures belong to the same card"
                % (key, vb, va)
            )

    if matched_by:
        identity_status = "MATCHED"
    else:
        if not allow_unidentified:
            raise ValueError(
                "cannot pair memory reports without card identity (die_id_sha256 or gpu_uuid); "
                "bind receipts with --die-id / --gpu-uuid or pass --allow-unidentified explicitly"
            )
        for soft_key in ("card_label", "bdf"):
            vb, va = id_b.get(soft_key), id_a.get(soft_key)
            if vb and va and vb != va:
                raise ValueError(
                    "capture %s conflict (before=%r vs after=%r); refusing to pair"
                    % (soft_key, vb, va)
                )
        identity_status = "UNBOUND"

    sb = _extract_side_summary(before)
    sa = _extract_side_summary(after)

    warnings: list[str] = []
    if sb["ecc_mode"] and sa["ecc_mode"] and sb["ecc_mode"] != sa["ecc_mode"]:
        warnings.append(
            "ECC mode changed between captures (%s -> %s); hardware ECC masks single-bit errors."
            % (sb["ecc_mode"], sa["ecc_mode"])
        )
    if sb["vram_gib"] is not None and sa["vram_gib"] is not None and float(sb["vram_gib"]) != float(sa["vram_gib"]):
        warnings.append(
            "VRAM geometry changed between captures (%.0f GiB -> %.0f GiB); physical HBM addresses shift across FBP layouts."
            % (float(sb["vram_gib"]), float(sa["vram_gib"]))
        )
    if sa["verdict"] == "INSUFFICIENT_EVIDENCE":
        warnings.append(
            "After capture has verdict INSUFFICIENT_EVIDENCE (no completed pass banner); cannot confirm retirement success."
        )
    if identity_status == "UNBOUND":
        warnings.append(
            "Captures lacked hardware identity (die_id_sha256 / gpu_uuid); compared only because --allow-unidentified was set."
        )

    def _delta(b_val, a_val):
        if b_val is None or a_val is None:
            return None
        return a_val - b_val

    return {
        "identity_status": identity_status,
        "matched_by": matched_by,
        "card_identity": {
            "die_id_sha256": id_a["die_id_sha256"] or id_b["die_id_sha256"],
            "gpu_uuid": id_a["gpu_uuid"] or id_b["gpu_uuid"],
            "bdf": id_a["bdf"] or id_b["bdf"],
            "card_label": id_a["card_label"] or id_b["card_label"],
        },
        "before": sb,
        "after": sa,
        "delta": {
            "errors": _delta(sb["errors"], sa["errors"]),
            "last_iteration": _delta(sb["last_iteration"], sa["last_iteration"]),
            "planned_pages_64k": _delta(sb["planned_pages_64k"], sa["planned_pages_64k"]),
            "driver_retired_pages_64k": _delta(sb["driver_retired_pages_64k"], sa["driver_retired_pages_64k"]),
            "hw_remapped_correctable": _delta(
                sb["hw_remapped_rows"]["correctable"], sa["hw_remapped_rows"]["correctable"]
            ),
            "hw_remapped_uncorrectable": _delta(
                sb["hw_remapped_rows"]["uncorrectable"], sa["hw_remapped_rows"]["uncorrectable"]
            ),
        },
        "warnings": warnings,
    }


def _fmt_opt(val, default: str = "unknown") -> str:
    if val is None:
        return default
    if isinstance(val, bool):
        return "yes" if val else "no"
    return str(val)


def format_comparison_lines(cmp_rep: dict) -> list[str]:
    cid = cmp_rep.get("card_identity") or {}
    sb = cmp_rep["before"]
    sa = cmp_rep["after"]
    id_bits = []
    if cid.get("die_id_sha256"):
        id_bits.append("die=%s" % cid["die_id_sha256"][:16])
    if cid.get("gpu_uuid"):
        id_bits.append("uuid=%s" % cid["gpu_uuid"])
    if cid.get("card_label"):
        id_bits.append("label=%s" % cid["card_label"])
    if cid.get("bdf"):
        id_bits.append("bdf=%s" % cid["bdf"])
    id_desc = ", ".join(id_bits) if id_bits else "(none)"
    match_tag = cmp_rep.get("identity_status", "UNKNOWN")
    if cmp_rep.get("matched_by"):
        match_tag += " via " + "+".join(cmp_rep["matched_by"])

    def _hw_str(hw: dict) -> str:
        return "corr=%s uncorr=%s pend=%s fail=%s" % (
            _fmt_opt(hw.get("correctable"), "-"),
            _fmt_opt(hw.get("uncorrectable"), "-"),
            _fmt_opt(hw.get("pending"), "-"),
            _fmt_opt(hw.get("failure_occurred"), "-"),
        )

    out = [
        "=== HBM BEFORE / AFTER COMPARISON (CARD-BOUND) ===",
        "card identity:   %s [%s]" % (id_desc, match_tag),
        "%-26s | %-24s | %-24s" % ("Metric", "Before", "After"),
        "-" * 80,
        "%-26s | %-24s | %-24s" % ("Verdict", _fmt_opt(sb["verdict"]), _fmt_opt(sa["verdict"])),
        "%-26s | %-24s | %-24s" % ("ECC mode", _fmt_opt(sb["ecc_mode"]), _fmt_opt(sa["ecc_mode"])),
        "%-26s | %-24s | %-24s" % ("Driver build", _fmt_opt(sb["driver_build"]), _fmt_opt(sa["driver_build"])),
        "%-26s | %-24s | %-24s" % ("Errors (events)", str(sb["errors"]), str(sa["errors"])),
        "%-26s | %-24s | %-24s" % ("Last iteration", _fmt_opt(sb["last_iteration"]), _fmt_opt(sa["last_iteration"])),
        "%-26s | %-24s | %-24s" % ("Planned 64KiB pages", str(sb["planned_pages_64k"]), str(sa["planned_pages_64k"])),
        "%-26s | %-24s | %-24s" % (
            "Driver retired (64KiB)",
            _fmt_opt(sb["driver_retired_pages_64k"]),
            _fmt_opt(sa["driver_retired_pages_64k"]),
        ),
        "%-26s | %-24s | %-24s" % (
            "HW remapper rows",
            _hw_str(sb["hw_remapped_rows"]),
            _hw_str(sa["hw_remapped_rows"]),
        ),
    ]
    if cmp_rep.get("warnings"):
        out.append("")
        out.append("Comparison warnings:")
        for w in cmp_rep["warnings"]:
            out.append("  WARN: %s" % w)
    return out


def format_report_lines(rep: dict, gran_filter: str = "all") -> list[str]:
    """Format a triage report dict into display lines for both CLI stdout and TUI panes."""
    out = [
        "=== HBM BAD-BLOCK TRIAGE & PAGE-RETIREMENT PLAN ===",
        "verdict:         %s" % rep["verdict"],
        "address space:   %s (assumed %.0f GiB VRAM)" % (rep["address_space"], rep["vram_gib"]),
        "events parsed:   %d (%d unique address(es))" % (rep["event_count"], rep["unique_addresses"]),
    ]
    if rep["address_span"]:
        sp = rep["address_span"]
        out.append("address span:    %s .. %s (%.2f MiB)" % (sp["min"], sp["max"], sp["bytes"] / (1024 * 1024)))
    if rep["modes"]:
        out.append("modes:           %s" % ", ".join("%s=%d" % kv for kv in sorted(rep["modes"].items())))
    bp = rep["bit_profile"]
    bit_s = "single-bit=%d, multi-bit=%d, unspecified=%d" % (
        bp["single_bit_events"], bp["multi_bit_events"], bp["unknown_bit_events"]
    )
    if bp["bit_indices"]:
        bit_s += "  bits=" + ",".join("b%d(%d)" % (x["bit"], x["hits"]) for x in bp["bit_indices"])
    out.append("bit profile:     %s" % bit_s)
    if rep["max_iteration"] is not None:
        out.append("iterations:      %d logged (max %d)" % (rep["iterations_seen"], rep["max_iteration"]))
    cid = rep.get("card_identity") or {}
    id_parts = []
    if cid.get("die_id_sha256"):
        id_parts.append("die=%s" % cid["die_id_sha256"][:16])
    if cid.get("gpu_uuid"):
        id_parts.append("uuid=%s" % cid["gpu_uuid"])
    if cid.get("card_label"):
        id_parts.append("label=%s" % cid["card_label"])
    if cid.get("bdf"):
        id_parts.append("bdf=%s" % cid["bdf"])
    if id_parts:
        out.append("card identity:   %s" % ", ".join(id_parts))
    rctx = rep.get("runtime_context") or {}
    ctx_parts = []
    if rctx.get("ecc_mode"):
        ctx_parts.append("ecc=%s" % rctx["ecc_mode"])
    if rctx.get("driver_build"):
        ctx_parts.append("driver=%s" % rctx["driver_build"])
    if rctx.get("driver_retired_pages_64k") is not None:
        ctx_parts.append("driver_retired_64k=%d" % rctx["driver_retired_pages_64k"])
    hw = rctx.get("hw_remapped_rows") or {}
    if any(hw.get(k) is not None for k in ("correctable", "uncorrectable", "pending", "failure_occurred")):
        ctx_parts.append(
            "hw_remapper(corr=%s,uncorr=%s,pend=%s,fail=%s)"
            % (
                _fmt_opt(hw.get("correctable"), "-"),
                _fmt_opt(hw.get("uncorrectable"), "-"),
                _fmt_opt(hw.get("pending"), "-"),
                _fmt_opt(hw.get("failure_occurred"), "-"),
            )
        )
    ec = rctx.get("ecc_counters") or {}
    if any(ec.get(k) is not None for k in ("volatile_dram_correctable", "volatile_dram_correctable_run", "volatile_uncorrectable", "aggregate_dram_correctable")):
        ctx_parts.append(
            "hbm_dram_sbe(run=%s,vol=%s,agg=%s) ecc_dbe(vol=%s)"
            % (
                _fmt_opt(ec.get("volatile_dram_correctable_run"), "-"),
                _fmt_opt(ec.get("volatile_dram_correctable"), "-"),
                _fmt_opt(ec.get("aggregate_dram_correctable"), "-"),
                _fmt_opt(ec.get("volatile_uncorrectable"), "-"),
            )
        )
    if any(ec.get(k) is not None for k in ("volatile_sram_correctable", "volatile_sram_correctable_run", "aggregate_sram_correctable")):
        ctx_parts.append(
            "ondie_sram_sbe(run=%s,vol=%s,agg=%s)"
            % (
                _fmt_opt(ec.get("volatile_sram_correctable_run"), "-"),
                _fmt_opt(ec.get("volatile_sram_correctable"), "-"),
                _fmt_opt(ec.get("aggregate_sram_correctable"), "-"),
            )
        )
    bh = hw.get("bank_histogram") if isinstance(hw, dict) else None
    if isinstance(bh, dict) and bh:
        tot_b = sum(int(v) for v in bh.values())
        ctx_parts.append(
            "banks(max=%d/%d,low=%d,none=%d)"
            % (int(bh.get("max") or 0), tot_b, int(bh.get("low") or 0), int(bh.get("none") or 0))
        )
    if ctx_parts:
        out.append("runtime context: %s" % "  ".join(ctx_parts))
    out.append("summary:         %s" % rep["recommendation"])

    pmap = rep.get("physical_mapping")
    if pmap is not None:
        out.append("")
        out.append("Physical address mapping (HBM_DIAG):")
        if pmap["md"] is not None and pmap["page_bytes"] is not None:
            out.append(
                "  md=%s  page=%#x  size=%.2f GiB  segments=%d  breaks=%d/%d"
                % (
                    pmap["md"],
                    pmap["page_bytes"],
                    pmap["total_bytes"] / (1024 ** 3),
                    pmap["segment_count"],
                    pmap["breaks_parsed"],
                    pmap["breaks_expected"],
                )
            )
        if pmap["unique_mappings"]:
            for um in pmap["unique_mappings"][:24]:
                l_rng = (
                    um["logical_start"]
                    if um["logical_start"] == um["logical_end"]
                    else "%s..=%s" % (um["logical_start"], um["logical_end"])
                )
                p_rng = (
                    um["phys_start"]
                    if um["phys_start"] == um["phys_end"]
                    else "%s..=%s" % (um["phys_start"], um["phys_end"])
                )
                out.append(
                    "  %s -> phys %s  (64 KiB page %s, offset %s, %d hit(s))"
                    % (l_rng, p_rng, um["page_64k"], um["offset_in_64k"], um["hits"])
                )
            if len(pmap["unique_mappings"]) > 24:
                out.append(
                    "  ... (%d more mapping(s); use --json for full list)" % (len(pmap["unique_mappings"]) - 24)
                )
        if pmap["errors"]:
            for err in pmap["errors"]:
                out.append("  ERROR: %s" % err)
        if pmap["unmapped_events"]:
            for ue in pmap["unmapped_events"][:12]:
                out.append("  UNMAPPED: %s..=%s (%s)" % (ue["logical_start"], ue["logical_end"], ue["reason"]))
            if len(pmap["unmapped_events"]) > 12:
                out.append("  ... (%d more unmapped event(s))" % (len(pmap["unmapped_events"]) - 12))

    if rep["event_count"] > 0:
        out.append("")
        out.append("Page-aligned retirement ranges:")
        keys = [k for k, _, _, _ in GRANULARITIES] if gran_filter == "all" else [gran_filter]
        for k in keys:
            g = rep["granularities"][k]
            lbl = GRAN_MAP[k][2]
            out.append(
                "  [%s] %d page(s), %.3f MiB total (%d range(s)):"
                % (lbl, g["unique_pages"], g["total_mib"], len(g["ranges"]))
            )
            for r in g["ranges"][:24]:
                out.append(
                    "    %s .. %s  (%d page(s), idx %d..%d, %.3f MiB)"
                    % (r["start"], r["end_exclusive"], r["pages"],
                       r["first_page_index"], r["last_page_index"], r["mib"])
                )
            if len(g["ranges"]) > 24:
                out.append("    ... (%d more range(s); use --json for full list)" % (len(g["ranges"]) - 24))

    if rep["warnings"]:
        out.append("")
        out.append("Warnings:")
        for w in rep["warnings"]:
            out.append("  WARN: %s" % w)
    if rep["reminders"]:
        out.append("")
        out.append("Reminders:")
        for r in rep["reminders"]:
            out.append("  - %s" % r)
    return out


def print_report(rep: dict, gran_filter: str = "all") -> None:
    for line in format_report_lines(rep, gran_filter=gran_filter):
        print(line)


def build_parser():
    ap = argparse.ArgumentParser(
        prog="cimp mem",
        description=(
            "Read-only HBM bad-block triage, HBM_DIAG physical-address mapper, pinned memtest_vulkan runner, "
            "GA100 HBM topology decoder, and per-card retirement kit generator. Subcommands: "
            "`cimp mem [plan] ...`, `cimp mem run`, `cimp mem topo`, `cimp mem compare`, and `cimp mem diag-snippet`."
        ),
    )
    ap.add_argument("files", nargs="*", help="memtest_vulkan / cuda_memtest log file(s), or '-' for stdin")
    ap.add_argument("--addr", action="append", default=[], metavar="HEX",
                    help="explicit failing hex offset/address, with or without 0x prefix (repeatable, e.g. 0x3C2D4834C)")
    ap.add_argument("--range", dest="ranges", action="append", default=[], type=parse_range_arg, metavar="START..END",
                    help="explicit failing hex range, with or without 0x prefix (repeatable, e.g. 0x100000..=0x10ffff)")
    ap.add_argument("--diag-log", action="append", default=[], metavar="PATH",
                    help="dmesg / log file containing HBM_DIAG map/break lines (repeatable)")
    ap.add_argument("--md", default=None, metavar="PTR",
                    help="select a specific HBM_DIAG memory descriptor pointer (default: largest 64 KiB allocation)")
    ap.add_argument("--granularity", choices=("all", "64k", "256k", "2m"), default="all",
                    help="page alignment granularity to display (default: all)")
    ap.add_argument("--vram-gib", type=_parse_vram_gib_arg, default=64.0,
                    help="visible VRAM size in GiB (0 < GiB <= 1024; default: 64; use 80 after 80 GB burn)")
    ap.add_argument("--physical", action="store_true",
                    help="inputs are already mapped physical HBM addresses (not Vulkan buffer offsets)")
    ap.add_argument("--export-dir", default=None, metavar="DIR",
                    help="export private per-card GA100 retirement kit to DIR (fail-closed safety gates apply)")
    ap.add_argument("--gpu-uuid", default=None, metavar="UUID",
                    help="target GPU UUID (GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx from nvidia-smi --query-gpu=uuid); recommended with --export-dir so retirement follows the card across slots/hosts")
    ap.add_argument("--bdf", default=None, metavar="BDF",
                    help="target GPU PCI BDF (DDDD:BB:DD.F or BB:DD.F); used as slot-bound match if --gpu-uuid is omitted")
    ap.add_argument("--card-label", default=None, metavar="NAME",
                    help="optional human-readable label recorded in the exported retirement kit")
    ap.add_argument("--die-id", default=None, metavar="HEX",
                    help="canonical die_id_sha256 (16-64 hex chars) to bind this memory report to one physical card")
    ap.add_argument("--ecc-mode", default=None, metavar="MODE",
                    help="record ECC mode for this capture (ON, OFF, N/A, UNKNOWN)")
    ap.add_argument("--driver-build", default=None, metavar="VER",
                    help="record NVIDIA kernel driver version for this capture (e.g. 615.71.09)")
    ap.add_argument("--driver-retired-pages", type=int, default=None, metavar="N",
                    help="record active driver HBM_BLACKLIST retired 64 KiB page count (distinct from HW remapper)")
    ap.add_argument("--hw-remapped-correctable", type=int, default=None, metavar="N",
                    help="record hardware row-remapper correctable row count (distinct from driver blacklist)")
    ap.add_argument("--hw-remapped-uncorrectable", type=int, default=None, metavar="N",
                    help="record hardware row-remapper uncorrectable row count (distinct from driver blacklist)")
    ap.add_argument("--hw-remapped-pending", default=None, metavar="yes|no",
                    help="record whether hardware row remapping is pending reboot")
    ap.add_argument("--hw-remapped-failure", default=None, metavar="yes|no",
                    help="record whether hardware row remapper reported a failure")
    ap.add_argument("--save-receipt", default=None, metavar="PATH",
                    help="atomically save this card-bound triage report as a private 0600 JSON receipt")
    ap.add_argument("--allow-large-blacklist", action="store_true",
                    help="override the 256-page (16 MiB) soft safety cap up to the 512-page GA100 driver hard limit")
    ap.add_argument("--json", action="store_true", help="output structured JSON report")
    return ap


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Handle `cimp mem diag-snippet` before argparse positional handling.
    if argv and argv[0] == "diag-snippet" and not os.path.exists("diag-snippet"):
        if len(argv) > 1 and argv[1] in ("-h", "--help"):
            print(
                "usage: cimp mem diag-snippet\n\n"
                "Print the read-only HBM_DIAG trace snippet for memdescFillPages() and capture steps."
            )
            return 0
        if len(argv) > 1:
            print("cimp mem diag-snippet: unexpected arguments: %s" % " ".join(argv[1:]), file=sys.stderr)
            return 2
        print(render_diag_snippet())
        return 0

    # Handle `cimp mem compare <before.json> <after.json>` subcommand
    if argv and argv[0] == "compare" and not os.path.exists("compare"):
        cap = argparse.ArgumentParser(
            prog="cimp mem compare",
            description="Compare two saved card-bound memory receipts side by side (refuses cross-card pairing).",
        )
        cap.add_argument("before", help="baseline receipt JSON file")
        cap.add_argument("after", help="post-change receipt JSON file")
        cap.add_argument("--allow-unidentified", action="store_true",
                         help="allow comparing two receipts that both lack die_id_sha256 and gpu_uuid")
        cap.add_argument("--json", action="store_true", help="output structured JSON comparison")
        ca = cap.parse_args(argv[1:])
        try:
            rb = load_receipt(ca.before)
            ra = load_receipt(ca.after)
            cmp_rep = compare_reports(rb, ra, allow_unidentified=ca.allow_unidentified)
        except (ValueError, OSError, json.JSONDecodeError) as e:
            print("cimp mem compare: %s" % e, file=sys.stderr)
            return 2
        if ca.json:
            print(json.dumps(cmp_rep, indent=1, sort_keys=True))
        else:
            for ln in format_comparison_lines(cmp_rep):
                print(ln)
        return 0

    # Allow both `cimp mem plan <args>` and `cimp mem <args>`
    if argv and argv[0] == "plan" and not os.path.exists("plan"):
        argv = argv[1:]
    ap = build_parser()
    a = ap.parse_args(argv)

    if a.bdf is not None:
        try:
            parse_bdf(a.bdf)
        except ValueError as e:
            print("cimp mem: %s" % e, file=sys.stderr)
            return 2

    if a.gpu_uuid is not None:
        try:
            parse_gpu_uuid(a.gpu_uuid)
        except ValueError as e:
            print("cimp mem: %s" % e, file=sys.stderr)
            return 2

    if a.physical and a.diag_log:
        print("cimp mem: cannot combine --physical with --diag-log", file=sys.stderr)
        return 2

    log_lines: list[str] = []
    if not a.files and not a.addr and not a.ranges:
        if not sys.stdin.isatty():
            log_lines = sys.stdin.read().splitlines()
        else:
            ap.print_help()
            return 2

    try:
        rep = run_triage(
            log_files=a.files,
            diag_files=a.diag_log,
            addrs=a.addr,
            ranges=a.ranges,
            vram_gib=a.vram_gib,
            is_physical=a.physical,
            md=a.md,
            log_lines=log_lines,
            die_id_sha256=a.die_id,
            gpu_uuid=a.gpu_uuid,
            bdf=a.bdf,
            card_label=a.card_label,
            ecc_mode=a.ecc_mode,
            driver_build=a.driver_build,
            driver_retired_pages_64k=a.driver_retired_pages,
            hw_remapped_correctable=a.hw_remapped_correctable,
            hw_remapped_uncorrectable=a.hw_remapped_uncorrectable,
            hw_remapped_pending=_parse_bool_flag(a.hw_remapped_pending) if a.hw_remapped_pending is not None else None,
            hw_remapped_failure=_parse_bool_flag(a.hw_remapped_failure) if a.hw_remapped_failure is not None else None,
        )
    except OSError as e:
        print("cimp mem: cannot read input: %s" % e, file=sys.stderr)
        return 1
    except ValueError as e:
        print("cimp mem: %s" % e, file=sys.stderr)
        return 2

    mapping_failed = (
        rep.get("physical_mapping") is not None and not rep["physical_mapping"].get("ok", False)
    )

    if a.save_receipt is not None:
        try:
            saved_p = save_receipt(rep, a.save_receipt)
            rep["saved_receipt"] = saved_p
        except (ValueError, OSError) as e:
            print("cimp mem: cannot save receipt: %s" % e, file=sys.stderr)
            return 2

    export_info = None
    if a.export_dir is not None:
        try:
            export_info = export_retirement_kit(
                rep,
                export_dir=a.export_dir,
                bdf=a.bdf or "",
                card_label=a.card_label,
                allow_large_blacklist=a.allow_large_blacklist,
                gpu_uuid=a.gpu_uuid,
            )
        except (ValueError, OSError) as e:
            print("cimp mem: export refused: %s" % e, file=sys.stderr)
            return 2
        rep["export"] = export_info

    if a.json:
        print(json.dumps(rep, indent=1, sort_keys=True))
    else:
        print_report(rep, gran_filter=a.granularity)
        if export_info is not None:
            print("\nExported per-card retirement kit:")
            print("  directory: %s (mode 0700)" % export_info["export_dir"])
            if export_info.get("gpu_uuid"):
                print("  GPU UUID:  %s (%d x 64 KiB page(s), follows card across slots/hosts)" % (export_info["gpu_uuid"], export_info["retired_page_count_64k"]))
            if export_info.get("bdf"):
                print("  PCI BDF:   %s (%d x 64 KiB page(s))" % (export_info["bdf"], export_info["retired_page_count_64k"]))
            print("  C snippet: %s" % export_info["files"]["c_snippet"])
            print("  manifest:  %s" % export_info["files"]["manifest"])
            print("  checklist: %s" % export_info["files"]["checklist"])

    return 1 if mapping_failed else 0


if __name__ == "__main__":
    sys.exit(main())
