#!/usr/bin/env python3
"""Fresh-Pico firmware verification, flashing, reproducible building, and bench readiness (`cimp pico`).

Standard library only. Works locally (--local) or against the configured CiMP bench over SSH.

Core guarantees:
  - Verifies every 512-byte UF2 block, RP2350 ARM-S family ID (0xe48bff59), embedded
    `fw=lab-psr1-push3[-debug]` marker, and SHA-256 checksum BEFORE touching any USB device.
  - Refuses RP2040 boards (2e8a:0003 / RPI-RP2) and ambiguous multi-BOOTSEL attachments.
  - Never invokes `picotool load -f` against a running board (known hang trap in docs/PUSH3.md);
    guides the operator into clean BOOTSEL entry and supports both `picotool load -v -x` and
    zero-dependency USB mass-storage RP2350 flashing (gated on TRAN=usb, LABEL=RP2350, and
    INFO_UF2.TXT verification).
  - Verifies the freshly flashed board live over serial (`v` command under the Pico file lock)
    and checks bench `ga100vfi` host-package patch parity so a fresh Pico is campaign-ready
    within seconds.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import stat
import threading
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)
FW_DIR = os.path.join(REPO, "firmware")
PREBUILT_DIR = os.path.join(FW_DIR, "prebuilt")

UF2_BLOCK_SIZE = 512
UF2_MAX_BYTES = 16 * 1024 * 1024  # 16 MiB RP2350 QSPI flash ceiling
UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID = 0x00002000

FAMILY_RP2040 = 0xE48BFF56
FAMILY_RP2350_ABSOLUTE = 0xE48BFF57
FAMILY_RP2350_ARM_S = 0xE48BFF59
FAMILY_RP2350_RISCV = 0xE48BFF5A

UPSTREAM_REPO = "https://github.com/dalzyu/pico-ga100vfi"
UPSTREAM_COMMIT = "e1ebd97"
TARGET_PROGRAM = "pwmvid"
TARGET_BUILD_ID = "p3-r1"
CANONICAL_PICO_LOCK = "/run/lock/vfi-pico.lock"
CANONICAL_BURN_LOCK = "/run/lock/vfi-burn.lock"

BOARD_ALIASES = {
    "pico2": "pico2",
    "pico-2": "pico2",
    "rp2350a-pico2": "pico2",
    "pico2_w": "pico2_w",
    "pico2w": "pico2_w",
    "pico-2-w": "pico2_w",
    "pico2-w": "pico2_w",
    "rp2350a": "pico2_w",
    "rp2350b": "rp2350b",
    "waveshare": "rp2350b",
    "waveshare-rp2350b": "rp2350b",
    "plus-w": "rp2350b",
    "pico2w-rp2350b": "rp2350b",
}

BOARD_SPECS = {
    "pico2_w": {
        "board": "pico2_w",
        "board_id": "pico2_w-rp2350a",
        "program": TARGET_PROGRAM,
        "label": "Official Raspberry Pi Pico 2 W (RP2350A)",
        "chip_family": "RP2350A",
        "i2c_pins": "GP0 (SDA) / GP1 (SCL)",
        "pex_rst_pin": "GP22",
        "adc_pin": "GP26 (ADC0, debug only)",
        "normal_file": "pico2w-rp2350a-push3.uf2",
        "debug_file": "pico2w-rp2350a-push3-debug.uf2",
        "cmake_base": ["-DPICO_BOARD=pico2_w", "-DBOARD_RP2350A=ON", "-DFW_BOARD_ID=pico2_w-rp2350a"],
    },
    "pico2": {
        "board": "pico2",
        "board_id": "pico2-rp2350a",
        "program": TARGET_PROGRAM,
        "label": "Official Raspberry Pi Pico 2 (RP2350A)",
        "chip_family": "RP2350A",
        "i2c_pins": "GP0 (SDA) / GP1 (SCL)",
        "pex_rst_pin": "GP22",
        "adc_pin": "GP26 (ADC0, debug only)",
        "normal_file": "pico2-rp2350a-push3.uf2",
        "debug_file": "pico2-rp2350a-push3-debug.uf2",
        "cmake_base": ["-DPICO_BOARD=pico2", "-DBOARD_RP2350A=ON", "-DFW_BOARD_ID=pico2-rp2350a"],
    },
    "rp2350b": {
        "board": "rp2350b",
        "board_id": "rp2350b",
        "program": TARGET_PROGRAM,
        "label": "Waveshare RP2350B-Plus-W / QFN-80 (RP2350B)",
        "chip_family": "RP2350B",
        "i2c_pins": "GP0 (SDA) / GP1 (SCL)",
        "pex_rst_pin": "GP22",
        "adc_pin": "GP42 (ADC2, debug only)",
        "normal_file": "rp2350b-push3.uf2",
        "debug_file": "rp2350b-push3-debug.uf2",
        "cmake_base": ["-DPICO_BOARD=pico2_w", "-DBOARD_RP2350B=ON", "-DFW_BOARD_ID=rp2350b"],
    },
}

R_FW_MARKER_BIN = re.compile(rb"fw=(lab-psr1(?:-[a-z0-9-]+)?)")
R_BOARD_ID_BIN = re.compile(rb"\bboard=([a-z0-9_.-]+)")
R_BUILD_ID_BIN = re.compile(rb"\bbuild=([a-z0-9_.-]+)")
R_FW_MARKER_TXT = re.compile(r"\bfw=([A-Za-z0-9._-]+)")
R_BOARD_ID_TXT = re.compile(r"\bboard=([A-Za-z0-9._-]+)")
R_BUILD_ID_TXT = re.compile(r"\bbuild=([A-Za-z0-9._-]+)")
R_CLK_MHZ = re.compile(r"\bclk=(\d+)\s*MHz\b", re.I)
R_LAST_RESET = re.compile(r"\blast reset:\s*([^\r\n|]+)", re.I)
R_SHA256_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$")


def normalize_board(raw: str) -> str:
    key = str(raw or "").strip().lower()
    if key in BOARD_ALIASES:
        return BOARD_ALIASES[key]
    raise ValueError(
        "unknown board %r (choose one of: pico2_w, pico2, rp2350b)" % (raw,)
    )


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_patch_series_sha256(fw_dir: str | Path = FW_DIR) -> tuple[str, list[str]]:
    """Compute canonical SHA-256 over firmware/0001..0012 in firmware/series order."""
    base = Path(fw_dir)
    series_path = base / "series"
    names = [
        ln.strip()
        for ln in series_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    h = hashlib.sha256()
    for name in names:
        data = (base / name).read_bytes()
        h.update(name.encode("utf-8") + b"\0" + data)
    return h.hexdigest(), names


# ------------------------------------------------------------------ UF2 verifier


def inspect_uf2(path: str | Path) -> dict:
    """Strictly parse and validate an RP2350 UF2 binary image (pure stdlib)."""
    p = Path(path)
    errors: list[str] = []
    if not p.is_file():
        return {
            "ok": False,
            "path": str(p),
            "errors": ["UF2 file not found: %s" % p],
        }
    size = p.stat().st_size
    if size <= 0:
        return {"ok": False, "path": str(p), "size_bytes": 0, "errors": ["UF2 file is empty"]}
    if size > UF2_MAX_BYTES:
        return {
            "ok": False,
            "path": str(p),
            "size_bytes": size,
            "errors": ["UF2 file exceeds 16 MiB RP2350 flash limit (%d bytes)" % size],
        }
    if size % UF2_BLOCK_SIZE != 0:
        return {
            "ok": False,
            "path": str(p),
            "size_bytes": size,
            "errors": ["UF2 file size %d is not a multiple of 512 bytes" % size],
        }

    data = p.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    n_blocks = size // UF2_BLOCK_SIZE
    family_ids: set[int] = set()
    fam_blocks: dict[int, list[tuple[int, int, int, int, int]]] = {}
    arm_s_flash_bytes = 0
    arm_s_payload = bytearray()
    arm_s_addr_chunks: list[tuple[int, bytes]] = []
    non_meta_payload = bytearray()

    for i in range(n_blocks):
        off = i * UF2_BLOCK_SIZE
        m0, m1, flags, t_addr, psize, bno, ntot, fid = struct.unpack_from("<8I", data, off)
        (mend,) = struct.unpack_from("<I", data, off + 508)
        if m0 != UF2_MAGIC_START0 or m1 != UF2_MAGIC_START1 or mend != UF2_MAGIC_END:
            errors.append("block %d has invalid UF2 magic header/trailer" % i)
            break
        if psize > 476:
            errors.append("block %d has invalid payload size %d (> 476)" % (i, psize))
            break
        if ntot == 0 or bno >= ntot:
            errors.append("block %d has invalid block index %d/%d" % (i, bno, ntot))
            break
        is_not_main_flash = bool(flags & 0x00000001)
        chunk = data[off + 32 : off + 32 + psize]
        if flags & UF2_FLAG_FAMILY_ID:
            family_ids.add(fid)
            fam_blocks.setdefault(fid, []).append((bno, ntot, flags, t_addr, psize))
            if fid == FAMILY_RP2350_ARM_S and not is_not_main_flash:
                arm_s_flash_bytes += psize
                arm_s_payload.extend(chunk)
                arm_s_addr_chunks.append((t_addr, chunk))
        if not is_not_main_flash:
            non_meta_payload.extend(chunk)

    has_arm_s_flash = (FAMILY_RP2350_ARM_S in fam_blocks) and (arm_s_flash_bytes > 0)
    is_rp2350 = has_arm_s_flash
    is_rp2040 = FAMILY_RP2040 in family_ids and not is_rp2350
    if not errors:
        if is_rp2040:
            errors.append("UF2 targets RP2040 (0xe48bff56); GA100 VFI requires RP2350 (Pico 2 / Pico 2 W / RP2350B)")
        elif FAMILY_RP2350_ARM_S not in family_ids:
            errors.append(
                "UF2 is missing RP2350 ARM-S family ID 0xe48bff59 (found: %s)"
                % (", ".join("0x%08x" % x for x in sorted(family_ids)) or "none")
            )
        elif not has_arm_s_flash:
            errors.append(
                "UF2 RP2350 ARM-S family 0xe48bff59 has no nonempty main-flash payload (metadata-only or zero-byte blocks)"
            )
        else:
            for check_fid, entries in sorted(fam_blocks.items()):
                # Per UF2 spec, 0x00000001 is UF2_FLAG_NOT_MAIN_FLASH (non-flash metadata).
                # 0x00008000 is extension tags on flashable data and MUST still be completeness-checked!
                flash_entries = [e for e in entries if not (e[2] & 0x00000001)]
                if not flash_entries:
                    continue
                # Exact documented Raspberry Pi RP2350-E10 errata workaround block emitted by pico-sdk/picotool:
                # single block 0/2 in FAMILY_RP2350_ABSOLUTE (0xe48bff57) targeting 0x10ffff00.
                if (
                    check_fid == FAMILY_RP2350_ABSOLUTE
                    and len(flash_entries) == 1
                    and flash_entries[0][0] == 0
                    and flash_entries[0][1] == 2
                    and flash_entries[0][3] == 0x10FFFF00
                ):
                    continue
                ntots = {nt for _, nt, _, _, _ in flash_entries}
                if len(ntots) != 1:
                    errors.append(
                        "UF2 family 0x%08x has inconsistent numBlocks declarations: %s"
                        % (check_fid, sorted(ntots))
                    )
                    break
                want_tot = next(iter(ntots))
                bnos = [bn for bn, _, _, _, _ in flash_entries]
                uniq_bnos = set(bnos)
                if len(uniq_bnos) != len(bnos):
                    errors.append("UF2 family 0x%08x contains duplicate block numbers" % check_fid)
                    break
                if len(uniq_bnos) != want_tot or uniq_bnos != set(range(want_tot)):
                    errors.append(
                        "UF2 family 0x%08x is incomplete: present %d of %d declared blocks"
                        % (check_fid, len(uniq_bnos), want_tot)
                    )
                    break

    # Derive target firmware identity strictly from applicable main-flash ARM-S data (never metadata blocks).
    found_fw, found_board, found_build = set(), set(), set()
    looks_like_detect = False
    if has_arm_s_flash:
        sorted_arm_s = b"".join(c for _, c in sorted(arm_s_addr_chunks, key=lambda x: x[0]))
        for blob in (bytes(arm_s_payload), sorted_arm_s):
            for m in R_FW_MARKER_BIN.findall(blob):
                found_fw.add("fw=" + m.decode("ascii", "ignore"))
            for m in R_BOARD_ID_BIN.findall(blob):
                found_board.add(m.decode("ascii", "ignore"))
            for m in R_BUILD_ID_BIN.findall(blob):
                found_build.add(m.decode("ascii", "ignore"))
            if b"I2C scan" in blob or b"detect.c" in blob:
                looks_like_detect = True
    elif non_meta_payload:
        if b"I2C scan" in non_meta_payload or b"detect.c" in non_meta_payload:
            looks_like_detect = True
    markers = sorted(found_fw)
    fw_marker = markers[0] if len(markers) == 1 else (markers[-1] if markers else "")
    board_id = sorted(found_board)[-1] if found_board else ""
    build_id = sorted(found_build)[-1] if found_build else ""
    is_push3 = fw_marker in ("fw=lab-psr1-push3", "fw=lab-psr1-push3-debug")
    is_debug = fw_marker.endswith("-debug")
    if fw_marker:
        program = TARGET_PROGRAM
    elif looks_like_detect or p.name.lower().startswith("detect"):
        program = "detect"
        errors.append("UF2 appears to be the standalone `detect` I2C scanner, not `pwmvid` glitch firmware")
    else:
        program = "unknown"

    return {
        "ok": len(errors) == 0,
        "path": str(p),
        "filename": p.name,
        "program": program,
        "sha256": sha,
        "size_bytes": size,
        "blocks": n_blocks,
        "family_ids": ["0x%08x" % x for x in sorted(family_ids)],
        "is_rp2350": is_rp2350,
        "is_rp2040": is_rp2040,
        "fw_marker": fw_marker,
        "fw_markers": markers,
        "board_id": board_id,
        "build_id": build_id,
        "is_push3": is_push3,
        "is_debug": is_debug,
        "errors": errors,
    }


def load_prebuilt_manifest(prebuilt_dir: str | Path = PREBUILT_DIR) -> dict | None:
    mp = Path(prebuilt_dir) / "manifest.json"
    if not mp.is_file():
        return None
    try:
        data = json.loads(mp.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def parse_sha256sums(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in text.splitlines():
        m = R_SHA256_LINE.match(ln.strip())
        if m:
            out[os.path.basename(m.group(2))] = m.group(1).lower()
    return out


def verify_prebuilt_catalog(prebuilt_dir: str | Path = PREBUILT_DIR, fw_dir: str | Path = FW_DIR) -> dict:
    """Verify firmware/prebuilt/ manifest, SHA256SUMS.txt, patch series parity, and every UF2."""
    pdir = Path(prebuilt_dir)
    errs: list[str] = []
    manifest = load_prebuilt_manifest(pdir)
    if manifest is None:
        return {"ok": False, "errors": ["missing or invalid %s/manifest.json" % pdir], "images": {}}

    sums_path = pdir / "SHA256SUMS.txt"
    sums: dict[str, str] = {}
    if sums_path.is_file():
        sums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
    else:
        errs.append("missing %s" % sums_path)

    if (Path(fw_dir) / "series").is_file():
        live_series_sha, _ = compute_patch_series_sha256(fw_dir)
        man_series_sha = str(manifest.get("patch_series_sha256") or "").lower()
        if man_series_sha and man_series_sha != live_series_sha:
            errs.append(
                "prebuilt manifest patch_series_sha256 %s differs from repo firmware/series %s (rebuild via `cimp pico build --all --both`)"
                % (man_series_sha[:12], live_series_sha[:12])
            )

    verified: dict[str, dict] = {}
    for key, entry in sorted((manifest.get("images") or {}).items()):
        fname = str(entry.get("filename") or "")
        want_sha = str(entry.get("sha256") or "").lower()
        want_marker = str(entry.get("fw_marker") or "")
        want_board_id = str(entry.get("board_id") or "")
        want_build_id = str(entry.get("build_id") or "")
        fpath = pdir / fname
        info = inspect_uf2(fpath)
        img_errs = list(info.get("errors") or [])
        if entry.get("debug") or info.get("is_debug"):
            img_errs.append("prebuilt auto-install catalog must not ship 1.50 V DEBUG builds")
        if str(entry.get("program") or "") != TARGET_PROGRAM or info.get("program") != TARGET_PROGRAM:
            img_errs.append("program must be %r (got manifest=%r, uf2=%r)" % (TARGET_PROGRAM, entry.get("program"), info.get("program")))
        if info.get("ok"):
            if want_sha and info["sha256"] != want_sha:
                img_errs.append("SHA-256 mismatch vs manifest.json (got %s want %s)" % (info["sha256"][:12], want_sha[:12]))
            if sums and fname in sums and info["sha256"] != sums[fname]:
                img_errs.append("SHA-256 mismatch vs SHA256SUMS.txt")
            if want_marker and info["fw_marker"] != want_marker:
                img_errs.append("fw marker %r != expected %r" % (info["fw_marker"], want_marker))
            if want_board_id and info["board_id"] != want_board_id:
                img_errs.append("board_id %r != expected %r" % (info["board_id"], want_board_id))
            if want_build_id and info["build_id"] != want_build_id:
                img_errs.append("build_id %r != expected %r" % (info["build_id"], want_build_id))
        info["ok"] = len(img_errs) == 0
        info["errors"] = img_errs
        verified[key] = info
        if img_errs:
            errs.append("%s (%s): %s" % (key, fname, "; ".join(img_errs)))

    return {
        "ok": len(errs) == 0 and len(verified) > 0,
        "manifest": manifest,
        "images": verified,
        "errors": errs,
    }


def default_cache_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".cache")
    return base / "cimp" / "firmware"


def fetch_uf2_from_release(
    release_url: str,
    filename: str,
    *,
    cache_dir: str | Path | None = None,
    expected_marker: str = "",
    expected_board_id: str | None = None,
    expected_sha256: str | None = None,
    allow_debug: bool = False,
) -> dict:
    """Download a UF2 + SHA256SUMS.txt over HTTPS, verify checksum + UF2 header, cache atomically."""
    base_url = str(release_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("release URL must use https:// (got %r)" % (release_url,))
    safe_name = os.path.basename(filename)
    if not safe_name or safe_name != filename or not safe_name.endswith(".uf2"):
        raise ValueError("invalid UF2 filename %r" % (filename,))

    cdir = Path(cache_dir) if cache_dir else default_cache_dir()
    cdir.mkdir(parents=True, exist_ok=True)

    sums_url = "%s/SHA256SUMS.txt" % base_url
    uf2_url = "%s/%s" % (base_url, safe_name)

    with urllib.request.urlopen(sums_url, timeout=20) as resp:
        raw_sums = resp.read(256 * 1024).decode("utf-8", "replace")
    sums = parse_sha256sums(raw_sums)
    if safe_name not in sums:
        raise ValueError("SHA256SUMS.txt at %s does not list %s" % (sums_url, safe_name))
    want_sha = sums[safe_name]

    with urllib.request.urlopen(uf2_url, timeout=60) as resp:
        data = resp.read(UF2_MAX_BYTES + 1)
    if len(data) > UF2_MAX_BYTES:
        raise ValueError("downloaded UF2 exceeds 16 MiB limit")
    got_sha = hashlib.sha256(data).hexdigest()
    if got_sha != want_sha:
        raise ValueError(
            "downloaded %s SHA-256 mismatch: got %s, expected %s" % (safe_name, got_sha, want_sha)
        )
    if expected_sha256 and got_sha.lower() != expected_sha256.strip().lower():
        raise ValueError(
            "downloaded %s digest %s does not match approved sha256=%s"
            % (safe_name, got_sha[:16], expected_sha256.strip()[:16])
        )

    dst = cdir / safe_name
    tmp = cdir / ("%s.tmp.%d.%d" % (safe_name, os.getpid(), int(time.time() * 1e6)))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        info = inspect_uf2(tmp)
        if not info["ok"]:
            raise ValueError("downloaded UF2 failed verification: %s" % "; ".join(info["errors"]))
        if info["is_debug"] and not allow_debug:
            raise ValueError(
                "downloaded %s is a 1.50 V DEBUG build (%s) and cannot be auto-installed without --allow-debug"
                % (safe_name, info["fw_marker"])
            )
        if expected_marker and info["fw_marker"] != expected_marker:
            raise ValueError(
                "downloaded UF2 marker %r does not match expected %r" % (info["fw_marker"], expected_marker)
            )
        if expected_board_id and info["board_id"] != expected_board_id:
            raise ValueError(
                "downloaded %s has board=%r, expected %r"
                % (safe_name, info["board_id"] or "none", expected_board_id)
            )
        os.replace(str(tmp), str(dst))
    except Exception:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    info["path"] = str(dst)
    info["source"] = "release_https"
    return info


def resolve_uf2(
    board: str,
    *,
    debug: bool = False,
    uf2_path: str | None = None,
    uf2_dir: str | None = None,
    release_url: str | None = None,
    allow_unverified: bool = False,
    allow_debug: bool = False,
    expected_sha256: str | None = None,
) -> dict:
    """Resolve and strictly verify the target `pwmvid` UF2 image before flashing.

    Auto-install only ships and resolves normal 150 MHz builds. Flashing a 1.50 V
    -DDEBUG=ON calibration build requires building it from source (`cimp pico build --debug`)
    and passing both `--uf2 <path>` and `--allow-debug`.
    """
    norm_board = normalize_board(board)
    spec = BOARD_SPECS[norm_board]
    want_board_id = spec["board_id"]

    if debug and not (uf2_path and allow_debug):
        raise ValueError(
            "auto-installing DEBUG firmware is disabled because -DDEBUG=ON raises RP2350 DVDD to 1.50 V "
            "(above 1.21 V max). Build intentionally with `./cimp pico build --board %s --debug --out-dir ./fw-debug` "
            "and flash explicitly with `--uf2 <path> --allow-debug`."
            % norm_board
        )

    variant = "normal"
    fname = spec["normal_file"]
    want_marker = "fw=lab-psr1-push3"

    if uf2_path:
        p = Path(os.path.expanduser(uf2_path))
        info = inspect_uf2(p)
        if not info["ok"]:
            raise ValueError("UF2 verification failed: %s" % "; ".join(info["errors"]))
        if info["is_debug"] and not allow_debug:
            raise ValueError(
                "UF2 %s is a 1.50 V DEBUG build (%s); pass --allow-debug explicitly to flash a calibration debug image"
                % (p, info["fw_marker"])
            )
        if not allow_unverified:
            if info["program"] != TARGET_PROGRAM or not info["is_push3"]:
                raise ValueError(
                    "UF2 %s is not a verified `pwmvid` lab-psr1-push3 image (program=%r, marker=%r); "
                    "pass --allow-unverified only if flashing custom/older firmware intentionally"
                    % (p, info["program"], info["fw_marker"] or "none")
                )
            if info["board_id"] and info["board_id"] != want_board_id:
                raise ValueError(
                    "UF2 %s is built for board=%s, not --board %s (%s)"
                    % (p, info["board_id"], norm_board, want_board_id)
                )
        if expected_sha256 and info["sha256"].lower() != expected_sha256.strip().lower():
            raise ValueError(
                "UF2 %s changed since approval (expected sha256=%s, got %s); re-verify and confirm again"
                % (p, expected_sha256.strip()[:16], info["sha256"][:16])
            )
        info["board"] = norm_board
        info["variant"] = "debug" if info["is_debug"] else "normal"
        info["source"] = "explicit_uf2"
        return info

    search_dirs: list[tuple[str, Path]] = []
    if uf2_dir:
        search_dirs.append(("uf2_dir", Path(os.path.expanduser(uf2_dir))))
    search_dirs.append(("prebuilt", Path(PREBUILT_DIR)))
    search_dirs.append(("cache", default_cache_dir()))

    for src_tag, sdir in search_dirs:
        cand = sdir / fname
        if not cand.is_file():
            continue
        info = inspect_uf2(cand)
        if not info["ok"]:
            raise ValueError("%s/%s failed UF2 verification: %s" % (sdir, fname, "; ".join(info["errors"])))
        if info["is_debug"]:
            raise ValueError("%s/%s is a DEBUG build and cannot be auto-installed" % (sdir, fname))
        if info["fw_marker"] != want_marker and not allow_unverified:
            raise ValueError(
                "%s/%s has marker %r, expected %r" % (sdir, fname, info["fw_marker"], want_marker)
            )
        if info["board_id"] and info["board_id"] != want_board_id and not allow_unverified:
            raise ValueError(
                "%s/%s has board=%s, expected %s" % (sdir, fname, info["board_id"], want_board_id)
            )
        man = load_prebuilt_manifest(sdir)
        man_key = "%s:%s" % (norm_board, variant)
        if man and isinstance(man.get("images"), dict) and man_key in man["images"]:
            want_sha = str(man["images"][man_key].get("sha256") or "").lower()
            if want_sha and info["sha256"] != want_sha:
                raise ValueError(
                    "%s/%s SHA-256 mismatch vs manifest.json (got %s want %s)"
                    % (sdir, fname, info["sha256"][:12], want_sha[:12])
                )
        sums_p = sdir / "SHA256SUMS.txt"
        if sums_p.is_file():
            sums = parse_sha256sums(sums_p.read_text(encoding="utf-8"))
            if fname in sums and info["sha256"] != sums[fname]:
                raise ValueError(
                    "%s/%s SHA-256 mismatch vs SHA256SUMS.txt (got %s want %s)"
                    % (sdir, fname, info["sha256"][:12], sums[fname][:12])
                )
        if expected_sha256 and info["sha256"].lower() != expected_sha256.strip().lower():
            raise ValueError(
                "%s/%s changed since approval (expected sha256=%s, got %s); re-verify and confirm again"
                % (sdir, fname, expected_sha256.strip()[:16], info["sha256"][:16])
            )
        info["board"] = norm_board
        info["variant"] = variant
        info["source"] = src_tag
        return info

    if release_url:
        info = fetch_uf2_from_release(
            release_url,
            fname,
            expected_marker=want_marker,
            expected_board_id=None if allow_unverified else want_board_id,
            expected_sha256=expected_sha256,
            allow_debug=False,
        )
        info["board"] = norm_board
        info["variant"] = variant
        return info

    raise FileNotFoundError(
        "no verified %s found in %s or cache; run `./cimp pico build --board %s%s` or pass `--uf2 <path>` / `--release-url <https://...>`"
        % (fname, PREBUILT_DIR, norm_board, " --debug" if debug else "")
    )


# ------------------------------------------------------------------ Live USB / Banner Parsing


def parse_pico_banner(
    text: str,
    *,
    expected_board: str | None = None,
    expected_build: str = TARGET_BUILD_ID,
) -> dict:
    """Parse Pico `v` status response (fw=, board=, build=, clk=) into structured readiness."""
    raw = str(text or "").strip()
    m_fw = R_FW_MARKER_TXT.search(raw)
    marker = ("fw=" + m_fw.group(1)) if m_fw else ""
    m_bd = R_BOARD_ID_TXT.search(raw)
    board_id = m_bd.group(1) if m_bd else ""
    m_bl = R_BUILD_ID_TXT.search(raw)
    build_id = m_bl.group(1) if m_bl else ""
    m_clk = R_CLK_MHZ.search(raw)
    clk_mhz = int(m_clk.group(1)) if m_clk else None
    m_rst = R_LAST_RESET.search(raw)
    last_reset = m_rst.group(1).strip() if m_rst else ""

    want_board_id = BOARD_SPECS[normalize_board(expected_board)]["board_id"] if expected_board else ""
    board_mismatch = bool(want_board_id and board_id and board_id != want_board_id)
    build_outdated = bool(
        marker in ("fw=lab-psr1-push3", "fw=lab-psr1-push3-debug")
        and expected_build
        and build_id != expected_build
    )
    is_debug = marker.endswith("-debug")
    if board_mismatch:
        status = "BOARD_MISMATCH"
        campaign_ready = False
        overlap_ready = False
        note = "flashed board=%s does not match expected %s; reflash the matching board UF2" % (board_id, want_board_id)
    elif marker == "fw=lab-psr1-push3":
        status = "READY"
        campaign_ready = True
        overlap_ready = True
        if build_outdated:
            note = "lab-psr1-push3 (build=%s, latest=%s): campaign-ready; newer build available" % (
                build_id or "unversioned", expected_build
            )
        else:
            note = "lab-psr1-push3 (stock 150 MHz, board=%s, build=%s): ready for full campaigns" % (
                board_id or "unspecified", build_id or "unversioned"
            )
    elif marker == "fw=lab-psr1-push3-debug":
        status = "READY_DEBUG"
        campaign_ready = True
        overlap_ready = True
        note = "lab-psr1-push3-debug (400 MHz / 1.50 V DVDD + ADC trace, board=%s, build=%s): calibration build" % (
            board_id or "unspecified", build_id or "unversioned"
        )
    elif re.fullmatch(r"fw=lab-psr1-push[12](?:-debug)?", marker):
        status = "OUTDATED"
        campaign_ready = True
        overlap_ready = False
        note = "%s works for non-overlap hunts; upgrade to lab-psr1-push3 for push3 overlap escalation" % marker
    elif marker.startswith("fw=lab-psr1"):
        status = "LEGACY"
        campaign_ready = False
        overlap_ready = False
        note = "%s is too old for the push1/2/3 adaptive runner; flash lab-psr1-push3" % marker
    elif raw:
        status = "UNPATCHED_OR_UNKNOWN"
        campaign_ready = False
        overlap_ready = False
        note = "missing fw=lab-psr1-* marker (stock upstream or unknown firmware); flash lab-psr1-push3 before glitching"
    else:
        status = "NO_RESPONSE"
        campaign_ready = False
        overlap_ready = False
        note = "serial port did not return a `v` status banner"

    return {
        "raw": raw,
        "fw_marker": marker,
        "board_id": board_id,
        "build_id": build_id,
        "clk_mhz": clk_mhz,
        "last_reset": last_reset,
        "is_debug": is_debug,
        "board_mismatch": board_mismatch,
        "build_outdated": build_outdated,
        "status": status,
        "campaign_ready": campaign_ready,
        "overlap_ready": overlap_ready,
        "note": note,
    }


def classify_usb_inventory(
    lsusb_text: str,
    tty_ports: list[str],
    bootsel_devs: list[dict],
) -> dict:
    """Classify Raspberry Pi Pico USB topology from lsusb, ttyACM ports, and lsblk volumes."""
    rp2350_bootsel = len(re.findall(r"\b2e8a:000f\b", lsusb_text, re.I))
    rp2040_bootsel = len(re.findall(r"\b2e8a:0003\b", lsusb_text, re.I))
    cdc_serial = len(re.findall(r"\b2e8a:000[9a]\b", lsusb_text, re.I))

    rp2350_vols = [d for d in bootsel_devs if str(d.get("label") or "").upper() == "RP2350"]
    rp2040_vols = [d for d in bootsel_devs if str(d.get("label") or "").upper() == "RPI-RP2"]

    bootsel_2350_count = max(rp2350_bootsel, len(rp2350_vols))
    bootsel_2040_count = max(rp2040_bootsel, len(rp2040_vols))

    if bootsel_2040_count > 0 and bootsel_2350_count == 0:
        state = "WRONG_CHIP_RP2040"
    elif bootsel_2350_count > 1:
        state = "MULTI_BOOTSEL_RP2350"
    elif bootsel_2350_count == 1:
        state = "FRESH_BOOTSEL_RP2350"
    elif cdc_serial > 0 or tty_ports:
        state = "RUNNING_CDC"
    else:
        state = "NO_PICO"

    return {
        "state": state,
        "rp2350_bootsel": bootsel_2350_count,
        "rp2040_bootsel": bootsel_2040_count,
        "cdc_serial": cdc_serial,
        "tty_ports": list(tty_ports),
        "rp2350_vols": rp2350_vols,
        "rp2040_vols": rp2040_vols,
    }


# ------------------------------------------------------------------ Target Transport (Local or Bench SSH)


class TargetExec:
    """Execute commands and stage UF2 files either locally or on the configured CiMP bench over SSH."""

    def __init__(self, *, local: bool, profile: str = "", cimp_mod=None):
        self.local = bool(local)
        self.profile = profile
        self.cimp_mod = cimp_mod
        self.eff: dict = {}
        self.cards: dict = {}
        self.env: dict = dict(os.environ)
        self.batch: list[str] = []
        self.host_label = "local"
        self.pico_port = os.environ.get("VFI_PORT", "/dev/ttyACM0")
        self.bench_py = sys.executable

        if not self.local:
            if cimp_mod is None:
                raise RuntimeError("remote bench mode requires cimp module (or pass --local)")
            eff, _src, cards = cimp_mod.resolve(profile)
            if not (eff.get("bench_host") or "").strip():
                raise RuntimeError(
                    "profile %r has no bench_host configured (run `./cimp config` or pass `--local` to operate on this machine)"
                    % profile
                )
            cimp_mod.ensure_session_ssh_password(profile, eff)
            gen = cimp_mod.generate(profile, eff, cards)
            self.eff = eff
            self.cards = cards
            self.env = dict(os.environ, PATH=gen["bin"] + os.pathsep + os.environ.get("PATH", ""))
            if eff.get("ssh_auth") == "password":
                pw = cimp_mod.ssh_password(profile)
                if pw:
                    self.env["SSHPASS"] = pw
                else:
                    self.env.pop("SSHPASS", None)
            else:
                self.env.pop("SSHPASS", None)
            self.batch = [] if self.env.get("SSHPASS") else ["-o", "BatchMode=yes"]
            self.host_label = "%s@%s:%d" % (
                eff.get("bench_user") or "root",
                eff["bench_host"],
                int(eff.get("bench_port") or 22),
            )
            self.pico_port = eff.get("pico_port") or "/dev/ttyACM0"
            self.bench_py = eff.get("bench_py") or "python3"

    def run_sh(self, script: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess:
        if self.local:
            return subprocess.run(
                ["bash", "-c", script],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        return subprocess.run(
            ["ssh"] + self.batch + ["cimp-bench", "bash -s"],
            input=script,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def _python_cmd(self, py_code: str, args: list[str] | None = None) -> str:
        b64 = base64.b64encode(py_code.encode("utf-8")).decode("ascii")
        extra = " ".join(shlex.quote(a) for a in (args or []))
        py_bin = shlex.quote(self.bench_py if not self.local else sys.executable)
        return (
            '%s -c "import base64,sys; exec(compile(base64.b64decode(\'%s\'), \'<cimp_pico_probe>\', \'exec\'))" %s'
            % (py_bin, b64, extra)
        )

    def run_python(self, py_code: str, args: list[str] | None = None, *, timeout: float = 30.0) -> subprocess.CompletedProcess:
        return self.run_sh(self._python_cmd(py_code, args), timeout=timeout)

    def run_python_stream(
        self,
        py_code: str,
        args: list[str] | None = None,
        *,
        timeout: float = 120.0,
        on_stderr_line=None,
    ) -> subprocess.CompletedProcess:
        """Run a Python script locally or over SSH, streaming stderr progress lines live while capturing stdout."""
        script = self._python_cmd(py_code, args)
        if self.local:
            cmd = ["bash", "-c", script]
            stdin_mode = subprocess.DEVNULL
            env = None
        else:
            cmd = ["ssh"] + self.batch + ["cimp-bench", "bash -s"]
            stdin_mode = subprocess.PIPE
            env = self.env
        proc = subprocess.Popen(
            cmd,
            stdin=stdin_mode,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        if not self.local and proc.stdin is not None:
            try:
                proc.stdin.write(script)
                proc.stdin.close()
            except OSError:
                pass
        out_chunks: list[str] = []
        err_chunks: list[str] = []

        def _read_out():
            assert proc.stdout is not None
            out_chunks.append(proc.stdout.read())

        def _read_err():
            assert proc.stderr is not None
            for line in proc.stderr:
                err_chunks.append(line)
                if on_stderr_line is not None:
                    txt = line.rstrip("\r\n")
                    if txt:
                        on_stderr_line(txt)

        t_out = threading.Thread(target=_read_out, daemon=True)
        t_err = threading.Thread(target=_read_err, daemon=True)
        t_out.start()
        t_err.start()
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise
        t_out.join(timeout=5.0)
        t_err.join(timeout=5.0)
        return subprocess.CompletedProcess(cmd, rc, stdout="".join(out_chunks), stderr="".join(err_chunks))

    def stage_file(self, local_path: str | Path, remote_path: str, *, expected_sha256: str) -> None:
        parent_dir = os.path.dirname(remote_path)
        is_private_stage = bool(parent_dir and parent_dir.startswith("/tmp/cimp-pico-stage-"))
        if self.local:
            if is_private_stage:
                os.mkdir(parent_dir, 0o700)
                os.chmod(parent_dir, 0o700)
            elif parent_dir and parent_dir != "/tmp":
                os.makedirs(parent_dir, mode=0o700, exist_ok=True)
                os.chmod(parent_dir, 0o700)
            shutil.copyfile(str(local_path), remote_path)
            os.chmod(remote_path, 0o600)
            if sha256_file(remote_path) != expected_sha256:
                try:
                    os.unlink(remote_path)
                except OSError:
                    pass
                if is_private_stage:
                    try:
                        os.rmdir(parent_dir)
                    except OSError:
                        pass
                raise RuntimeError("staged local UF2 SHA-256 mismatch (file changed during staging)")
            return
        if is_private_stage:
            mk = self.run_sh("mkdir -m 0700 %s && chmod 0700 %s" % (shlex.quote(parent_dir), shlex.quote(parent_dir)), timeout=15)
            if mk.returncode != 0:
                raise RuntimeError("failed to create private remote staging dir: %s" % (mk.stderr or mk.stdout).strip())
        elif parent_dir and parent_dir != "/tmp":
            mk = self.run_sh("mkdir -p -m 0700 %s && chmod 0700 %s" % (shlex.quote(parent_dir), shlex.quote(parent_dir)), timeout=15)
            if mk.returncode != 0:
                raise RuntimeError("failed to create private remote staging dir: %s" % (mk.stderr or mk.stdout).strip())
        p = subprocess.run(
            ["scp", "-q"] + self.batch + [str(local_path), "cimp-bench:%s" % remote_path],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if p.returncode != 0:
            self.run_sh("rm -rf %s" % shlex.quote(parent_dir if (parent_dir and parent_dir != "/tmp") else remote_path), timeout=10)
            raise RuntimeError("scp to bench failed: %s" % (p.stderr or p.stdout).strip())
        self.run_sh("chmod 0600 %s" % shlex.quote(remote_path), timeout=10)
        chk = self.run_sh("sha256sum %s | awk '{print $1}'" % shlex.quote(remote_path), timeout=20)
        got = chk.stdout.strip().lower()
        if chk.returncode != 0 or got != expected_sha256.lower():
            self.run_sh("rm -rf %s" % shlex.quote(parent_dir if (parent_dir and parent_dir != "/tmp") else remote_path), timeout=10)
            raise RuntimeError("remote staged UF2 SHA-256 mismatch (got %r want %r)" % (got, expected_sha256))


# Shared target-side helper block matching tools/cardlock.py canonical lock contract.
_REMOTE_COMMON_PY = r'''
import errno, fcntl, glob, hashlib, inspect, json, os, re, select, shlex, shutil, stat, subprocess, sys, termios, time

CANONICAL_PICO_LOCK = "/run/lock/vfi-pico.lock"
CANONICAL_BURN_LOCK = "/run/lock/vfi-burn.lock"
GA100_DEV_IDS = ("0x20c2", "0x20b5", "0x20b2", "0x20b0", "0x20bf")


def run_out(cmd, timeout=6):
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except Exception:
        return ""


def take_canonical_lock(path):
    """Non-blocking exclusive lock matching tools/cardlock.py (O_NOFOLLOW, regular file owned by euid, 0600)."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError("%s is not a regular file owned by this user" % path)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    return fd


def probe_burn_lock_busy(path):
    """Non-blocking probe on existing burn lock without creating it if absent."""
    if not os.path.exists(path):
        return False, ""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        return True, "cannot inspect burn lock %s: %s" % (path, e)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return True, "%s is not a regular file owned by this user" % path
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False, ""
    except OSError as e:
        if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            return True, "bench burn lock %s is held by an active tool" % path
        return True, "burn lock %s error: %s" % (path, e)
    finally:
        os.close(fd)


def probe_host_gpu():
    """Read-only sysfs + /proc/modules check for powered/active GA100 cards (never touches PCI config or BAR0)."""
    info = {
        "modules_readable": False,
        "nvidia_loaded": False,
        "ga100_devices": [],
        "card_present": False,
        "active_driver": False,
    }
    try:
        with open("/proc/modules", "r", encoding="utf-8", errors="replace") as f:
            mods = f.read()
        info["modules_readable"] = True
        for ln in mods.splitlines():
            name = ln.split()[0] if ln.split() else ""
            if name in ("nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_uvm", "nouveau"):
                info["nvidia_loaded"] = True
                break
    except OSError:
        info["modules_readable"] = False

    for dev_dir in sorted(glob.glob("/sys/bus/pci/devices/*")):
        try:
            with open(os.path.join(dev_dir, "vendor"), "r", encoding="utf-8") as f:
                vend = f.read().strip().lower()
            if vend != "0x10de":
                continue
            with open(os.path.join(dev_dir, "device"), "r", encoding="utf-8") as f:
                dev = f.read().strip().lower()
            if dev not in GA100_DEV_IDS:
                continue
            drv_link = os.path.join(dev_dir, "driver")
            drv = os.path.basename(os.readlink(drv_link)) if os.path.islink(drv_link) else ""
            info["ga100_devices"].append({"bdf": os.path.basename(dev_dir), "device": dev, "driver": drv})
        except OSError:
            continue
    info["card_present"] = bool(info["ga100_devices"])
    info["active_driver"] = bool(
        info["card_present"]
        and (
            info["nvidia_loaded"]
            or any(d.get("driver") not in ("", "pci-stub") for d in info["ga100_devices"])
        )
    )
    return info


def probe_usb_and_host():
    lsusb_txt = run_out(["lsusb"]) if shutil.which("lsusb") else ""
    bootsel_devs = []
    if shutil.which("lsblk"):
        raw = run_out(["lsblk", "-nrpo", "NAME,LABEL,TRAN,MOUNTPOINT"])
        for ln in raw.splitlines():
            parts = ln.split(None, 3)
            if len(parts) >= 3:
                name, label, tran = parts[0], parts[1], parts[2]
                mnt = parts[3] if len(parts) >= 4 else ""
                if label in ("RP2350", "RPI-RP2") and tran == "usb":
                    bootsel_devs.append({"path": name, "label": label, "tran": tran, "mountpoint": mnt})
    tty_ports = sorted(set(glob.glob("/dev/ttyACM*") + glob.glob("/dev/serial/by-id/*Pico*") + glob.glob("/dev/serial/by-id/*RP2*")))
    picotool_path = shutil.which("picotool") or ""
    host_pkg = {"installed": False, "has_poison_guard": False, "has_aligned_wr32": False, "detail": ""}
    try:
        import ga100vfi
        import ga100vfi.bar0 as b0
        import ga100vfi.classify as cl
        host_pkg["installed"] = True
        host_pkg["has_poison_guard"] = hasattr(cl, "_poisoned") or hasattr(cl, "POISON_TAG")
        try:
            src_wr = inspect.getsource(b0.Bar0.wr32)
            host_pkg["has_aligned_wr32"] = "memoryview" in src_wr
        except Exception:
            host_pkg["has_aligned_wr32"] = False
        host_pkg["detail"] = getattr(ga100vfi, "__file__", "installed")
    except Exception as e:
        host_pkg["detail"] = str(e)
    return lsusb_txt, bootsel_devs, tty_ports, picotool_path, host_pkg


def read_serial_banner_unlocked(cand_port):
    """Read live `v` status banner from cand_port. Caller MUST already hold canonical VFI_PICO_LOCK."""
    fd = os.open(cand_port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = (attrs[2] & ~(termios.PARENB | termios.CSTOPB | termios.CSIZE)) | termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)
        deadline_drain = time.monotonic() + 0.15
        while time.monotonic() < deadline_drain:
            r, _, _ = select.select([fd], [], [], 0.05)
            if not r:
                break
            try:
                if not os.read(fd, 1024):
                    break
            except BlockingIOError:
                break
        os.write(fd, b"v\r\n")
        buf = bytearray()
        deadline = time.monotonic() + 1.2
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.1)
            if not r:
                if buf:
                    break
                continue
            try:
                chunk = os.read(fd, 1024)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf and (b"fw=" in buf or b"clk=" in buf):
                    time.sleep(0.05)
                    continue
            except BlockingIOError:
                break
        return buf.decode("utf-8", "replace").strip()
    finally:
        os.close(fd)


def pick_cand_port(port_arg, tty_ports):
    if port_arg and os.path.exists(port_arg):
        return port_arg
    for tp in tty_ports:
        if os.path.exists(tp):
            return tp
    return ""


def classify_usb_raw(lsusb_txt, tty_ports, bootsel_devs):
    rp2350_n = len(re.findall(r"2e8a:000f", lsusb_txt, re.I))
    rp2040_n = len(re.findall(r"2e8a:0003", lsusb_txt, re.I))
    for d in bootsel_devs:
        if d.get("label") == "RP2350" and rp2350_n == 0:
            rp2350_n = 1
        elif d.get("label") == "RPI-RP2" and rp2040_n == 0:
            rp2040_n = 1
    if rp2040_n > 0:
        return "WRONG_CHIP_RP2040"
    if rp2350_n > 1:
        return "MULTI_BOOTSEL_RP2350"
    if rp2350_n == 1:
        return "FRESH_BOOTSEL_RP2350"
    if tty_ports:
        return "RUNNING_CDC"
    return "NO_PICO"
'''


_REMOTE_PROBE_PY = _REMOTE_COMMON_PY + r'''
port_arg = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyACM0"
skip_serial = (sys.argv[2] == "1") if len(sys.argv) > 2 else False
pico_lock_path = os.environ.get("VFI_PICO_LOCK", CANONICAL_PICO_LOCK)
burn_lock_path = os.environ.get("VFI_BURN_LOCK", CANONICAL_BURN_LOCK)

lsusb_txt, bootsel_devs, tty_ports, picotool_path, host_pkg = probe_usb_and_host()
host_gpu = probe_host_gpu()
burn_busy = False
burn_err = ""

serial_probe = {
    "port": "",
    "banner": "",
    "locked_busy": False,
    "error": "",
    "lock_path": pico_lock_path,
}
cand_port = pick_cand_port(port_arg, tty_ports)

if cand_port and not skip_serial:
    serial_probe["port"] = cand_port
    burn_fd = -1
    pico_fd = -1
    try:
        # Acquire and HOLD BOTH canonical locks in the same order as flash (burn first, pico second)
        # through closing the serial descriptor.
        try:
            burn_fd = take_canonical_lock(burn_lock_path)
        except OSError as e:
            burn_busy = True
            burn_err = (
                "bench burn lock %s is held by an active tool" % burn_lock_path
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK)
                else "cannot acquire canonical burn lock %s: %s" % (burn_lock_path, e)
            )
            serial_probe["locked_busy"] = True
            serial_probe["error"] = burn_err
        if burn_fd >= 0:
            try:
                pico_fd = take_canonical_lock(pico_lock_path)
            except OSError as e:
                serial_probe["locked_busy"] = True
                serial_probe["error"] = (
                    "Pico lock %s held by another running tool" % pico_lock_path
                    if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK)
                    else "cannot acquire canonical Pico lock %s: %s" % (pico_lock_path, e)
                )
        if burn_fd >= 0 and pico_fd >= 0:
            serial_probe["banner"] = read_serial_banner_unlocked(cand_port)
    except Exception as e:
        serial_probe["error"] = str(e)
    finally:
        for fd_close in (pico_fd, burn_fd):
            if fd_close >= 0:
                try:
                    fcntl.flock(fd_close, fcntl.LOCK_UN)
                    os.close(fd_close)
                except OSError:
                    pass
else:
    burn_busy, burn_err = probe_burn_lock_busy(burn_lock_path)

print(json.dumps({
    "lsusb": lsusb_txt,
    "bootsel_devs": bootsel_devs,
    "tty_ports": tty_ports,
    "picotool": picotool_path,
    "ga100vfi": host_pkg,
    "host_gpu": host_gpu,
    "burn_lock_busy": burn_busy,
    "burn_lock_error": burn_err,
    "pico_lock_path": pico_lock_path,
    "serial": serial_probe,
}))
'''


_REMOTE_FLASH_PY = _REMOTE_COMMON_PY + r'''
req = json.loads(sys.argv[1])
port_arg = req.get("port") or "/dev/ttyACM0"
remote_uf2 = req.get("remote_uf2") or ""
remote_stage_dir = req.get("remote_stage_dir") or ""
expected_sha256 = str(req.get("expected_sha256") or "").strip().lower()
method = req.get("method") or "auto"
auto_bootsel = bool(req.get("auto_bootsel"))
wait_bootsel_s = int(req.get("wait_bootsel_s", 60))
if_needed = bool(req.get("if_needed"))
dry_run = bool(req.get("dry_run"))
card_parked = bool(req.get("card_parked"))
want_marker = req.get("want_marker") or ""
want_board_id = req.get("want_board_id") or ""
want_build_id = req.get("want_build_id") or ""
mount_script = req.get("mount_script") or ""

pico_lock_path = os.environ.get("VFI_PICO_LOCK", CANONICAL_PICO_LOCK)
burn_lock_path = os.environ.get("VFI_BURN_LOCK", CANONICAL_BURN_LOCK)


def _emit(msg):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def _fail(code, msg, extra=None):
    out = {"ok": False, "error_code": code, "error": msg}
    if extra:
        out.update(extra)
    print(json.dumps(out))
    raise SystemExit(0)


def _snapshot(skip_serial=False):
    lsusb_txt, bootsel_devs, tty_ports, picotool_path, host_pkg = probe_usb_and_host()
    state = classify_usb_raw(lsusb_txt, tty_ports, bootsel_devs)
    serial_info = {"port": "", "banner": "", "locked_busy": False, "error": "", "lock_path": pico_lock_path}
    cand = pick_cand_port(port_arg, tty_ports)
    if cand and not skip_serial and state == "RUNNING_CDC":
        serial_info["port"] = cand
        try:
            serial_info["banner"] = read_serial_banner_unlocked(cand)
        except Exception as e:
            serial_info["error"] = str(e)
    return {
        "lsusb": lsusb_txt,
        "bootsel_devs": bootsel_devs,
        "tty_ports": tty_ports,
        "picotool": picotool_path,
        "ga100vfi": host_pkg,
        "host_gpu": probe_host_gpu(),
        "burn_lock_busy": False,
        "burn_lock_error": "",
        "pico_lock_path": pico_lock_path,
        "serial": serial_info,
        "state": state,
    }


burn_fd = -1
pico_fd = -1
try:
    # Acquire and HOLD BOTH canonical locks continuously for the entire probe -> reset -> flash -> verify sequence.
    try:
        burn_fd = take_canonical_lock(burn_lock_path)
    except OSError as e:
        _fail("LOCK_BUSY", "REFUSED: cannot acquire canonical bench burn lock %s: %s" % (burn_lock_path, e))
    try:
        pico_fd = take_canonical_lock(pico_lock_path)
    except OSError as e:
        _fail("LOCK_BUSY", "REFUSED: cannot acquire canonical Pico lock %s (another hunt/burn/tool is active): %s" % (pico_lock_path, e))

    st0 = _snapshot(skip_serial=False)
    state0 = st0["state"]
    if state0 == "WRONG_CHIP_RP2040":
        _fail(
            "WRONG_CHIP_RP2040",
            "RP2040 Pico detected (2e8a:0003 / RPI-RP2). GA100 VFI requires an RP2350 board (Pico 2, Pico 2 W, or Waveshare RP2350B-Plus-W).",
            {"initial_probe": st0},
        )
    if state0 == "MULTI_BOOTSEL_RP2350":
        _fail(
            "MULTI_BOOTSEL_RP2350",
            "multiple RP2350 BOOTSEL boards detected; unplug extra boards before flashing.",
            {"initial_probe": st0},
        )

    banner0 = (st0.get("serial") or {}).get("banner") or ""
    m_fw0 = re.search(r"fw=lab-psr1(?:-[a-z0-9]+)*", banner0)
    fw0_marker = m_fw0.group(0) if m_fw0 else ""
    m_bd0 = re.search(r"\bboard=([a-z0-9_-]+)", banner0)
    fw0_board = m_bd0.group(1) if m_bd0 else ""
    m_bl0 = re.search(r"\bbuild=([a-z0-9._-]+)", banner0)
    fw0_build = m_bl0.group(1) if m_bl0 else ""

    if if_needed and state0 == "RUNNING_CDC" and banner0:
        same_m = bool(want_marker and fw0_marker == want_marker)
        same_bd = (not want_board_id) or (fw0_board == want_board_id)
        same_bl = (not want_build_id) or (fw0_build == want_build_id)
        if same_m and same_bd and same_bl:
            print(json.dumps({"ok": True, "already_ready": True, "initial_probe": st0, "final_probe": st0, "method": "none"}))
            raise SystemExit(0)

    def _enforce_card_safe(snap, *, banner="", check_parked_flag=True, phase="pre-flash"):
        gpu_cur = (snap or {}).get("host_gpu") or {}
        if gpu_cur.get("card_present"):
            if not gpu_cur.get("modules_readable", False):
                _fail(
                    "CARD_STATE_UNKNOWN",
                    "REFUSED (%s): cannot read /proc/modules to confirm GPU driver state before flashing Pico." % phase,
                    {"initial_probe": st0, "last_probe": snap},
                )
            if gpu_cur.get("active_driver"):
                devs_cur = ", ".join("%s(%s)" % (d["bdf"], d["driver"] or "unbound") for d in gpu_cur.get("ga100_devices", []))
                _fail(
                    "CARD_ACTIVE_DRIVER",
                    "REFUSED (%s): active GPU driver detected on GA100 (nvidia_loaded=%s, devices=%s); unload driver and power off or park the card before flashing Pico."
                    % (phase, gpu_cur.get("nvidia_loaded"), devs_cur or "none"),
                    {"initial_probe": st0, "last_probe": snap},
                )
        nvvdd_cur = None
        if banner:
            m_vc = re.search(r"\bnvvdd=([0-9]+(?:\.[0-9]+)?)\s*V", banner)
            if m_vc:
                try:
                    nvvdd_cur = float(m_vc.group(1))
                    if 0.10 < nvvdd_cur < 0.55:
                        _fail(
                            "CARD_UNPARKED_RAIL",
                            "REFUSED (%s): live Pico reports nvvdd=%.4f V (<0.55 V, crashed/unparked rail); run vfi_park.py or power off the card before flashing Pico."
                            % (phase, nvvdd_cur),
                            {"initial_probe": st0, "last_probe": snap},
                        )
                except ValueError:
                    nvvdd_cur = None
        if check_parked_flag:
            powered_cur = bool(
                gpu_cur.get("card_present")
                or (nvvdd_cur is not None and nvvdd_cur > 0.10)
                or (bool(req.get("remote_bench")) and (snap or {}).get("state") == "RUNNING_CDC")
            )
            if powered_cur and not card_parked:
                devs_cur = ", ".join("%s(%s)" % (d["bdf"], d["driver"] or "unbound") for d in gpu_cur.get("ga100_devices", []))
                detail_cur = devs_cur or (("nvvdd=%.4f V" % nvvdd_cur) if nvvdd_cur is not None else "configured bench Pico running")
                _fail(
                    "CARD_NOT_CONFIRMED_PARKED",
                    "REFUSED (%s): target card may be powered (%s); Pico pins reset during reboot/flash. Power off or park the card (run vfi_park.py if a hunt ran), then re-run with --card-parked."
                    % (phase, detail_cur),
                    {"initial_probe": st0, "last_probe": snap},
                )

    # Card off / parked guard BEFORE any reboot, reset, or BOOTSEL wait.
    _enforce_card_safe(st0, banner=banner0, check_parked_flag=True, phase="pre-bootsel")

    use_method = method
    if use_method == "auto":
        use_method = "picotool" if st0["picotool"] else "mount"
    if use_method == "picotool" and not st0["picotool"]:
        _fail("NO_PICOTOOL", "picotool not found on target host (pass --method mount or install picotool)", {"initial_probe": st0})

    if dry_run:
        print(json.dumps({"ok": True, "dry_run": True, "initial_probe": st0, "final_probe": st0, "method": use_method}))
        raise SystemExit(0)

    # Enter BOOTSEL while holding BOTH canonical locks continuously.
    st = st0
    if st["state"] != "FRESH_BOOTSEL_RP2350" and st["state"] == "RUNNING_CDC" and auto_bootsel:
        if re.fullmatch(r"fw=lab-psr1-push[12](?:-debug)?", fw0_marker):
            _emit("Skipping --auto-bootsel on %s (docs/PUSH3.md hang trap on push1/push2); use BOOTSEL button." % fw0_marker)
        else:
            if st["picotool"]:
                _emit("Requesting software BOOTSEL via `picotool reboot -f -u`...")
                subprocess.run(["picotool", "reboot", "-f", "-u"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
                for _ in range(3):
                    time.sleep(1.0)
                    st = _snapshot(skip_serial=True)
                    if st["state"] == "FRESH_BOOTSEL_RP2350":
                        _emit("Software BOOTSEL succeeded via picotool reboot -f -u.")
                        break
            if st["state"] != "FRESH_BOOTSEL_RP2350":
                cdc_p = (st0.get("serial") or {}).get("port") or port_arg
                if cdc_p and os.path.exists(cdc_p):
                    _emit("Trying 1200-baud USB-CDC BOOTSEL touch on %s..." % cdc_p)
                    try:
                        fd12 = os.open(cdc_p, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                        try:
                            a12 = termios.tcgetattr(fd12)
                            a12[4] = termios.B1200
                            a12[5] = termios.B1200
                            termios.tcsetattr(fd12, termios.TCSANOW, a12)
                            time.sleep(0.15)
                        finally:
                            os.close(fd12)
                    except OSError:
                        pass
                    for _ in range(3):
                        time.sleep(1.0)
                        st = _snapshot(skip_serial=True)
                        if st["state"] == "FRESH_BOOTSEL_RP2350":
                            _emit("Software BOOTSEL succeeded via 1200-baud touch.")
                            break
            if st["state"] != "FRESH_BOOTSEL_RP2350":
                _emit("Software BOOTSEL did not trigger; falling back to manual BOOTSEL button.")

    if st["state"] != "FRESH_BOOTSEL_RP2350":
        if st["state"] == "RUNNING_CDC":
            _emit("Pico is running on %s (%s)." % ((st0.get("serial") or {}).get("port") or port_arg, fw0_marker or "unknown"))
            _emit("Hold the BOOTSEL button while replugging USB, then release after 1 second.")
        else:
            _emit("No RP2350 BOOTSEL device detected yet. Plug in fresh Pico 2 (or hold BOOTSEL while plugging in USB).")
        if wait_bootsel_s <= 0:
            _fail("NO_BOOTSEL", "Pico is not in RP2350 BOOTSEL mode (--wait-bootsel 0)", {"initial_probe": st0})
        deadline = time.monotonic() + float(wait_bootsel_s)
        _emit("Waiting up to %d s for RP2350 BOOTSEL (USB 2e8a:000f)..." % wait_bootsel_s)
        while time.monotonic() < deadline:
            time.sleep(1.5)
            st = _snapshot(skip_serial=True)
            if st["state"] == "WRONG_CHIP_RP2040":
                _fail("WRONG_CHIP_RP2040", "RP2040 detected while waiting for RP2350 BOOTSEL; GA100 VFI requires RP2350.")
            if st["state"] == "MULTI_BOOTSEL_RP2350":
                _fail("MULTI_BOOTSEL_RP2350", "Multiple RP2350 BOOTSEL boards appeared; unplug extra boards.")
            if st["state"] == "FRESH_BOOTSEL_RP2350":
                _emit("Detected RP2350 BOOTSEL device.")
                break
        if st["state"] != "FRESH_BOOTSEL_RP2350":
            _fail("BOOTSEL_TIMEOUT", "timed out after %d s waiting for RP2350 BOOTSEL (2e8a:000f)" % wait_bootsel_s)

    # Re-check current card/driver state on BOTH the BOOTSEL-ready snapshot AND a fresh GPU probe
    # immediately before crossing the firmware write boundary (even if --card-parked was confirmed earlier).
    _enforce_card_safe(st, check_parked_flag=True, phase="bootsel-ready")
    _enforce_card_safe({"host_gpu": probe_host_gpu(), "state": st["state"]}, check_parked_flag=True, phase="pre-write")

    # Verify private staging directory and staged UF2 bytes UNDER the held canonical locks
    # immediately before crossing the firmware write boundary (refusing symlinks, group/world perms & wrong owner).
    if remote_stage_dir:
        try:
            dst = os.lstat(remote_stage_dir)
        except OSError as e:
            _fail("STAGED_DIR_MISSING", "REFUSED: staging directory %s unavailable (%s)" % (remote_stage_dir, e))
        if (not stat.S_ISDIR(dst.st_mode)) or dst.st_uid != os.geteuid() or (dst.st_mode & 0o077):
            _fail("STAGED_DIR_UNSAFE", "REFUSED: staging directory %s is not a private 0700 dir owned by this user" % remote_stage_dir)
    if expected_sha256:
        try:
            uf2_fd = os.open(remote_uf2, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as e:
            _fail("STAGED_UF2_MISSING", "REFUSED: staged UF2 %s cannot be opened safely (%s)" % (remote_uf2, e))
        try:
            ust = os.fstat(uf2_fd)
            if not stat.S_ISREG(ust.st_mode) or ust.st_uid != os.geteuid():
                _fail("STAGED_UF2_UNSAFE", "REFUSED: staged UF2 %s is not a regular file owned by this user" % remote_uf2)
            h_obj = hashlib.sha256()
            while True:
                blk_b = os.read(uf2_fd, 65536)
                if not blk_b:
                    break
                h_obj.update(blk_b)
            got_sha = h_obj.hexdigest().lower()
        finally:
            os.close(uf2_fd)
        if got_sha != expected_sha256:
            _fail(
                "STAGED_SHA_MISMATCH",
                "REFUSED: staged UF2 digest changed before write (got %s want %s); refusing to flash."
                % (got_sha[:16], expected_sha256[:16]),
            )

    # Flash UF2 while STILL holding both canonical locks continuously.
    if use_method == "picotool":
        _emit("Flashing via `picotool load -v -x` (load, verify every block, reboot)...")
        pf = subprocess.run(["picotool", "load", "-v", "-x", remote_uf2], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0)
        if pf.stdout.strip():
            _emit(pf.stdout.strip())
        if pf.returncode != 0:
            _fail("FLASH_FAILED", "picotool load failed (rc=%d): %s" % (pf.returncode, (pf.stderr or pf.stdout).strip()))
        time.sleep(1.5)
        st_mid = _snapshot(skip_serial=True)
        if st_mid["state"] == "FRESH_BOOTSEL_RP2350":
            _emit("Board stayed in BOOTSEL after load; issuing `picotool reboot`...")
            subprocess.run(["picotool", "reboot"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
    else:
        _emit("Flashing via verified RP2350 USB mass-storage volume...")
        pm = subprocess.run(["bash", "-c", mount_script], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0)
        if pm.stdout.strip():
            _emit(pm.stdout.strip())
        if pm.returncode != 0:
            _fail("FLASH_FAILED", "mass-storage flash failed (rc=%d): %s" % (pm.returncode, (pm.stderr or pm.stdout).strip()))

    # Post-flash CDC wait and live `v` banner verify while STILL holding both canonical locks.
    _emit("Waiting for Pico USB CDC serial re-enumeration and live `v` banner verification...")
    post = None
    deadline_post = time.monotonic() + 12.0
    while time.monotonic() < deadline_post:
        time.sleep(1.0)
        post = _snapshot(skip_serial=False)
        if post["state"] == "RUNNING_CDC" and (post.get("serial") or {}).get("banner"):
            break

    print(json.dumps({
        "ok": True,
        "already_ready": False,
        "dry_run": False,
        "method": use_method,
        "initial_probe": st0,
        "final_probe": post,
    }))
finally:
    if remote_uf2:
        try:
            os.unlink(remote_uf2)
        except OSError:
            pass
    if remote_stage_dir and remote_stage_dir.startswith("/tmp/cimp-pico-stage-"):
        try:
            os.rmdir(remote_stage_dir)
        except OSError:
            pass
    for fd_close in (pico_fd, burn_fd):
        if fd_close >= 0:
            try:
                fcntl.flock(fd_close, fcntl.LOCK_UN)
                os.close(fd_close)
            except OSError:
                pass
'''


def _build_probe_dict(exec_ctx: TargetExec, raw: dict, *, expected_board: str | None = None) -> dict:
    usb = classify_usb_inventory(
        raw.get("lsusb", ""),
        raw.get("tty_ports") or [],
        raw.get("bootsel_devs") or [],
    )
    serial_info = raw.get("serial") or {}
    fw_info = parse_pico_banner(serial_info.get("banner", ""), expected_board=expected_board) if usb["state"] == "RUNNING_CDC" else None
    gpkg = raw.get("ga100vfi") or {}
    burn_busy = bool(raw.get("burn_lock_busy"))
    pico_busy = bool(serial_info.get("locked_busy"))
    campaign_ready = bool(
        usb["state"] == "RUNNING_CDC"
        and fw_info is not None
        and fw_info["campaign_ready"]
        and not pico_busy
        and not burn_busy
    )
    return {
        "host": exec_ctx.host_label,
        "local": exec_ctx.local,
        "usb": usb,
        "device_state": usb["state"],
        "picotool": raw.get("picotool") or "",
        "serial": serial_info,
        "fw": fw_info,
        "ga100vfi": gpkg,
        "host_gpu": raw.get("host_gpu") or {},
        "burn_lock_busy": burn_busy,
        "burn_lock_error": raw.get("burn_lock_error") or "",
        "pico_lock_path": raw.get("pico_lock_path") or CANONICAL_PICO_LOCK,
        "campaign_ready": campaign_ready,
    }


def probe_target(exec_ctx: TargetExec, *, port: str | None = None, skip_serial: bool = False, expected_board: str | None = None) -> dict:
    """Run read-only Pico USB, BOOTSEL, live `v` banner (under canonical lock), picotool, and ga100vfi check."""
    use_port = port or exec_ctx.pico_port
    p = exec_ctx.run_python(_REMOTE_PROBE_PY, [use_port, "1" if skip_serial else "0"], timeout=20.0)
    if p.returncode != 0:
        err = (p.stderr or p.stdout).strip()
        raise RuntimeError("target probe failed on %s: %s" % (exec_ctx.host_label, err))
    raw = json.loads(p.stdout)
    return _build_probe_dict(exec_ctx, raw, expected_board=expected_board)


def _flash_via_mount_script(remote_uf2: str) -> str:
    """Shell snippet for zero-dependency RP2350 USB mass-storage flashing (fail-closed)."""
    q_uf2 = shlex.quote(remote_uf2)
    return (
        "set -euo pipefail\n"
        "mapfile -t DEVS < <(lsblk -nrpo NAME,LABEL,TRAN,MOUNTPOINT | awk '$2==\"RP2350\" && $3==\"usb\" {print}')\n"
        "if [ \"${#DEVS[@]}\" -ne 1 ]; then\n"
        "  echo \"ERR: expected exactly 1 USB RP2350 BOOTSEL volume, found ${#DEVS[@]}\" >&2\n"
        "  exit 2\n"
        "fi\n"
        "read -r DEV _LBL _TRAN MNT <<< \"${DEVS[0]}\"\n"
        "DID_MOUNT=0\n"
        "if [ -z \"${MNT:-}\" ]; then\n"
        "  MNT=$(mktemp -d /tmp/cimp-rp2350-mnt.XXXXXX)\n"
        "  mount -o sync \"$DEV\" \"$MNT\"\n"
        "  DID_MOUNT=1\n"
        "fi\n"
        "cleanup() {\n"
        "  if [ \"$DID_MOUNT\" -eq 1 ]; then\n"
        "    umount \"$MNT\" 2>/dev/null || true\n"
        "    rmdir \"$MNT\" 2>/dev/null || true\n"
        "  fi\n"
        "}\n"
        "trap cleanup EXIT\n"
        "if [ ! -f \"$MNT/INFO_UF2.TXT\" ] || ! grep -qi 'RP2350' \"$MNT/INFO_UF2.TXT\"; then\n"
        "  echo \"ERR: $MNT/INFO_UF2.TXT missing or not an RP2350 bootloader volume\" >&2\n"
        "  exit 2\n"
        "fi\n"
        "cp %s \"$MNT/pwmvid.uf2\"\n"
        "sync\n"
        "echo \"MOUNT_FLASH_OK dev=$DEV mnt=$MNT\"\n"
    ) % q_uf2


@contextlib.contextmanager
def _controller_flash_guard(exec_ctx: TargetExec):
    """Hold controller bench lock(s) and enforce canonical burnstate idle check (armed_boot_id, verify_required, etc.) in BOTH bench and --local modes."""
    held_fds: list[int] = []
    held_paths: set[str] = set()
    cimp_mod = getattr(exec_ctx, "cimp_mod", None)
    profile = getattr(exec_ctx, "profile", "") or ""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_update as cupd  # noqa: E402

    def _lock_path(lp: Path, *, create: bool = False) -> None:
        ap = os.path.abspath(str(lp))
        if ap in held_paths:
            return
        try:
            fd = cupd._take_nonblocking_lock(lp, create=create)
        except OSError as e:
            raise RuntimeError("REFUSED: controller lock %s is busy or inaccessible (another hunt or burn is active): %s" % (lp, e))
        held_fds.append(fd)
        held_paths.add(ap)

    try:
        if not exec_ctx.local and cimp_mod is not None and profile:
            try:
                fd = cimp_mod.acquire_controller_lock(profile)
                held_fds.append(fd)
            except SystemExit as e:
                raise RuntimeError(str(e))
            cupd.assert_bench_burnstate_idle(cimp_mod=cimp_mod, profile=profile, all_profiles=False)
        else:
            cfg_root = cupd._cimp_config_root(cimp_mod)
            if cfg_root.is_dir():
                for lp in sorted(cfg_root.rglob("*.lock")):
                    if lp.is_file():
                        _lock_path(lp, create=False)
                cfg_file = (
                    Path(cimp_mod.config_path())
                    if (cimp_mod is not None and hasattr(cimp_mod, "config_path"))
                    else (Path(os.path.expanduser(os.environ["CIMP_CONFIG"])) if os.environ.get("CIMP_CONFIG") else (cfg_root / "config.json"))
                )
                if cfg_file.is_file():
                    try:
                        cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
                    except Exception as e:
                        raise RuntimeError("REFUSED: unreadable CiMP config %s (%s); cannot confirm idle bench before flashing Pico." % (cfg_file, e))
                    profs = (cfg_data.get("profiles") or {}) if isinstance(cfg_data, dict) else {}
                    if isinstance(profs, dict):
                        for pname in sorted(profs.keys()):
                            if re.fullmatch(r"[A-Za-z0-9._-]+", str(pname)):
                                _lock_path(cfg_root / "profiles" / str(pname) / "bench.lock", create=True)
                cupd.assert_bench_burnstate_idle(cimp_mod=cimp_mod, profile=profile, all_profiles=True)
        yield
    finally:
        for fd in held_fds:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def flash_pico(
    exec_ctx: TargetExec,
    *,
    board: str,
    debug: bool = False,
    uf2_path: str | None = None,
    uf2_dir: str | None = None,
    release_url: str | None = None,
    allow_unverified: bool = False,
    allow_debug: bool = False,
    expected_sha256: str | None = None,
    auto_bootsel: bool = False,
    card_parked: bool = False,
    port: str | None = None,
    method: str = "auto",
    wait_bootsel_s: int = 60,
    if_needed: bool = False,
    dry_run: bool = False,
    log_fn=print,
) -> dict:
    """End-to-end verified fresh-Pico flash + live `v` post-flash verification under continuous exclusive locks."""
    if method not in ("auto", "picotool", "mount"):
        raise ValueError("invalid flash method %r (choose auto, picotool, or mount)" % (method,))

    uf2 = resolve_uf2(
        board,
        debug=debug,
        uf2_path=uf2_path,
        uf2_dir=uf2_dir,
        release_url=release_url,
        allow_unverified=allow_unverified,
        allow_debug=allow_debug,
        expected_sha256=expected_sha256,
    )
    spec = BOARD_SPECS[uf2["board"]]
    want_marker = uf2["fw_marker"]
    uf2_board_id = uf2.get("board_id") or ""
    if (not allow_unverified) and uf2_board_id and uf2_board_id != spec["board_id"]:
        raise ValueError(
            "resolved UF2 %s targets board=%s, not requested board %s (%s)"
            % (uf2["path"], uf2_board_id, spec["board"], spec["board_id"])
        )
    want_board_id = spec["board_id"] if (not allow_unverified and uf2_board_id) else uf2_board_id
    want_build_id = uf2.get("build_id") or ""

    log_fn("=== CiMP Pico Flash Plan ===")
    log_fn("  target host:  %s" % exec_ctx.host_label)
    log_fn("  board:        %s (%s)" % (spec["board"], spec["label"]))
    log_fn("  pinout:       I2C=%s  PEX_RST=%s  ADC=%s" % (spec["i2c_pins"], spec["pex_rst_pin"], spec["adc_pin"]))
    log_fn("  UF2 image:    %s (%d bytes, source=%s)" % (uf2["path"], uf2["size_bytes"], uf2.get("source", "")))
    log_fn("  UF2 SHA-256:  %s" % uf2["sha256"])
    log_fn("  UF2 marker:   %s (board=%s, build=%s)" % (want_marker or "(unverified)", want_board_id or "(none)", want_build_id or "(none)"))
    log_fn("  locks:        %s + %s (held exclusively across probe/reset/flash/verify)" % (CANONICAL_BURN_LOCK, CANONICAL_PICO_LOCK))
    if uf2["is_debug"]:
        log_fn("  DEBUG NOTICE: -DDEBUG=ON raises RP2350 DVDD to 1.50 V (>1.21 V max) for 400 MHz ADC trace;")
        log_fn("                use for short trough-calibration sessions only.")

    with _controller_flash_guard(exec_ctx):
        remote_stage_dir = ""
        remote_uf2 = ""
        approved_digest = str(uf2["sha256"]).lower()
        try:
            if not dry_run:
                op_token = "%d-%s" % (os.getpid(), secrets.token_hex(16))
                remote_stage_dir = "/tmp/cimp-pico-stage-%s" % op_token
                remote_uf2 = "%s/fw.uf2" % remote_stage_dir
                exec_ctx.stage_file(uf2["path"], remote_uf2, expected_sha256=approved_digest)

            req = {
                "port": port or exec_ctx.pico_port,
                "remote_uf2": remote_uf2,
                "remote_stage_dir": remote_stage_dir,
                "expected_sha256": approved_digest,
                "method": method,
                "auto_bootsel": bool(auto_bootsel),
                "wait_bootsel_s": int(wait_bootsel_s),
                "if_needed": bool(if_needed),
                "dry_run": bool(dry_run),
                "card_parked": bool(card_parked),
                "remote_bench": bool(not exec_ctx.local),
                "want_marker": want_marker,
                "want_board_id": want_board_id,
                "want_build_id": want_build_id,
                "mount_script": _flash_via_mount_script(remote_uf2) if remote_uf2 else "",
            }
            run_timeout = max(90.0, float(wait_bootsel_s) + 90.0)
            if hasattr(exec_ctx, "run_python_stream"):
                p = exec_ctx.run_python_stream(
                    _REMOTE_FLASH_PY,
                    [json.dumps(req)],
                    timeout=run_timeout,
                    on_stderr_line=log_fn,
                )
            else:
                p = exec_ctx.run_python(_REMOTE_FLASH_PY, [json.dumps(req)], timeout=run_timeout)
                if p.stderr:
                    for ln in p.stderr.splitlines():
                        if ln.strip():
                            log_fn(ln.strip())
        finally:
            if remote_stage_dir:
                try:
                    exec_ctx.run_sh("rm -rf %s" % shlex.quote(remote_stage_dir), timeout=10.0)
                except Exception:
                    pass

        if p.returncode != 0:
            err = (p.stderr or p.stdout or "remote flash runner failed").strip()
            raise RuntimeError("Pico flash runner failed on %s: %s" % (exec_ctx.host_label, err))
        try:
            res_raw = json.loads(p.stdout)
        except Exception as e:
            raise RuntimeError("invalid JSON from Pico flash runner on %s: %s" % (exec_ctx.host_label, e))

        if not res_raw.get("ok"):
            raise RuntimeError(res_raw.get("error") or ("Pico flash refused (%s)" % res_raw.get("error_code", "ERROR")))

        if res_raw.get("already_ready"):
            st0 = _build_probe_dict(exec_ctx, res_raw["initial_probe"], expected_board=uf2["board"])
            log_fn(
                "ALREADY READY on %s (%s): %s"
                % (exec_ctx.host_label, st0["serial"].get("port") or exec_ctx.pico_port, (st0["fw"] or {}).get("raw", ""))
            )
            return {"ok": True, "already_ready": True, "uf2": uf2, "status": st0}

        if res_raw.get("dry_run"):
            st0 = _build_probe_dict(exec_ctx, res_raw["initial_probe"], expected_board=uf2["board"])
            log_fn("DRY RUN: verification and lock/card safety checks passed; no flash performed.")
            return {"ok": True, "dry_run": True, "uf2": uf2, "status": st0, "method": res_raw.get("method", method)}

        post_raw = res_raw.get("final_probe")
        post = _build_probe_dict(exec_ctx, post_raw, expected_board=uf2["board"]) if isinstance(post_raw, dict) else None
        if post is None or post["device_state"] != "RUNNING_CDC":
            raise RuntimeError(
                "flash completed, but Pico did not re-enumerate on USB serial within 12 s (state=%s, serial=%s)"
                % ((post or {}).get("device_state"), (post or {}).get("serial"))
            )
        if not (post["fw"] and post["fw"]["raw"]):
            if allow_unverified and not want_marker:
                log_fn("NOTE: custom unverified firmware re-enumerated on USB CDC (%s) without a `v` status banner (not live-verified)." % (post["serial"].get("port") or exec_ctx.pico_port))
                return {"ok": True, "already_ready": False, "live_verified": False, "uf2": uf2, "status": post, "method": res_raw.get("method", method)}
            raise RuntimeError(
                "flash completed, but Pico did not answer `v` on serial within 12 s (state=%s, serial=%s)"
                % (post.get("device_state"), post.get("serial"))
            )

        live_marker = post["fw"]["fw_marker"]
        live_board = post["fw"].get("board_id") or ""
        live_build = post["fw"].get("build_id") or ""
        if want_marker and live_marker != want_marker:
            raise RuntimeError(
                "post-flash verification mismatch: live Pico reported %r (%r), expected %r"
                % (live_marker, post["fw"]["raw"], want_marker)
            )
        if want_board_id and live_board != want_board_id:
            raise RuntimeError(
                "post-flash board mismatch: live Pico reported board=%r, expected %r"
                % (live_board, want_board_id)
            )
        if want_build_id and live_build != want_build_id:
            raise RuntimeError(
                "post-flash build mismatch: live Pico reported build=%r, expected %r"
                % (live_build, want_build_id)
            )

        identity_matched = bool(
            want_marker
            and live_marker == want_marker
            and (not want_board_id or live_board == want_board_id)
            and (not want_build_id or live_build == want_build_id)
        )
        if identity_matched:
            log_fn("VERIFIED LIVE PICO: %s" % post["fw"]["raw"])
        else:
            log_fn(
                "CUSTOM FIRMWARE FLASHED (unverified banner=%r, status=%s)"
                % (post["fw"]["raw"], post["fw"].get("status", "UNKNOWN"))
            )
        if post.get("campaign_ready"):
            log_fn("PICO READY FOR CAMPAIGN on %s (%s)" % (exec_ctx.host_label, post["serial"].get("port") or exec_ctx.pico_port))
        else:
            log_fn(
                "PICO NOT CAMPAIGN-READY on %s (status=%s, campaign_ready=NO)"
                % (exec_ctx.host_label, post["fw"].get("status", "UNKNOWN"))
            )
        if not (post["ga100vfi"] or {}).get("installed"):
            log_fn("NOTE: `ga100vfi` host package is not installed on %s; run `./cimp pico setup-host`." % exec_ctx.host_label)
        elif not ((post["ga100vfi"] or {}).get("has_poison_guard") and (post["ga100vfi"] or {}).get("has_aligned_wr32")):
            log_fn("NOTE: `ga100vfi` on %s is missing patches 0002/0005/0012; run `./cimp pico setup-host`." % exec_ctx.host_label)
        return {
            "ok": True,
            "already_ready": False,
            "live_verified": identity_matched,
            "uf2": uf2,
            "status": post,
            "method": res_raw.get("method", method),
        }


# ------------------------------------------------------------------ Reproducible Source Builder



DEFAULT_PINS_BY_FAMILY = {
    "RP2350A": {"gpio_max": 29, "adc_min": 26, "adc_max": 29, "adc_base": 26,
                "pin_sda": 0, "pin_scl": 1, "pin_pex_rst": 22, "pin_adc": 26},
    "RP2350B": {"gpio_max": 47, "adc_min": 40, "adc_max": 47, "adc_base": 40,
                "pin_sda": 0, "pin_scl": 1, "pin_pex_rst": 22, "pin_adc": 42},
}


def validate_custom_pins(
    board: str,
    *,
    pin_sda: int | None = None,
    pin_scl: int | None = None,
    pin_pex_rst: int | None = None,
    pin_adc: int | None = None,
) -> dict:
    """Validate custom GPIO overrides against RP2350A / RP2350B pinout, hardware I2C mux, ADC bounds, and collisions."""
    bkey = normalize_board(board)
    spec = BOARD_SPECS[bkey]
    family = spec["chip_family"]
    lim = DEFAULT_PINS_BY_FAMILY[family]

    def _check_int(name: str, raw, default_val: int) -> int:
        if raw is None:
            return default_val
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValueError("%s must be an integer GPIO number (got %r)" % (name, raw))
        return raw

    sda = _check_int("--pin-sda", pin_sda, lim["pin_sda"])
    scl = _check_int("--pin-scl", pin_scl, lim["pin_scl"])
    rst = _check_int("--pin-pex-rst", pin_pex_rst, lim["pin_pex_rst"])
    adc = _check_int("--pin-adc", pin_adc, lim["pin_adc"])

    for label, gp in (("--pin-sda", sda), ("--pin-scl", scl), ("--pin-pex-rst", rst), ("--pin-adc", adc)):
        if gp < 0 or gp > lim["gpio_max"]:
            raise ValueError("%s GP%d is outside %s valid GPIO range GP0..GP%d" % (label, gp, family, lim["gpio_max"]))

    if (sda % 4) not in (0, 2):
        raise ValueError(
            "--pin-sda GP%d is not a hardware I2C SDA pin (must satisfy GP %% 4 == 0 for i2c0 or GP %% 4 == 2 for i2c1)"
            % sda
        )
    if (scl % 4) != ((sda % 4) + 1):
        want_bus = "i2c1" if (sda & 2) else "i2c0"
        raise ValueError(
            "--pin-scl GP%d must be a hardware I2C SCL pin on the same controller (%s) as --pin-sda GP%d (GP %% 4 == %d)"
            % (scl, want_bus, sda, (sda % 4) + 1)
        )
    if adc < lim["adc_min"] or adc > lim["adc_max"]:
        raise ValueError(
            "--pin-adc GP%d is outside %s ADC pin range GP%d..GP%d"
            % (adc, family, lim["adc_min"], lim["adc_max"])
        )

    named = [("--pin-sda", sda), ("--pin-scl", scl), ("--pin-pex-rst", rst), ("--pin-adc", adc)]
    seen: dict[int, str] = {}
    for label, gp in named:
        if gp in seen:
            raise ValueError("pin collision: %s and %s both assign GP%d" % (seen[gp], label, gp))
        seen[gp] = label

    is_custom = any(x is not None for x in (pin_sda, pin_scl, pin_pex_rst, pin_adc)) and (
        sda != lim["pin_sda"] or scl != lim["pin_scl"] or rst != lim["pin_pex_rst"] or adc != lim["pin_adc"]
    )
    return {
        "board": bkey,
        "chip_family": family,
        "pin_sda": sda,
        "pin_scl": scl,
        "i2c_bus": "i2c1" if (sda & 2) else "i2c0",
        "pin_pex_rst": rst,
        "pin_adc": adc,
        "adc_base": lim["adc_base"],
        "is_custom": is_custom,
    }


def render_custom_board_h(
    board: str,
    *,
    pin_sda: int | None = None,
    pin_scl: int | None = None,
    pin_pex_rst: int | None = None,
    pin_adc: int | None = None,
) -> str:
    """Generate a validated board.h header for custom RP2350 pin assignments."""
    pins = validate_custom_pins(
        board, pin_sda=pin_sda, pin_scl=pin_scl, pin_pex_rst=pin_pex_rst, pin_adc=pin_adc,
    )
    return (
        "// Custom pin map generated by cimp pico build (family=%s, i2c=%s)\n"
        "#ifndef BOARD_H\n"
        "#define BOARD_H\n\n"
        "#if defined(BOARD_RP2350A) && defined(BOARD_RP2350B)\n"
        "#error \"define exactly one of BOARD_RP2350A / BOARD_RP2350B\"\n"
        "#endif\n"
        "#if !defined(BOARD_RP2350A) && !defined(BOARD_RP2350B)\n"
        "#error \"define BOARD_RP2350A or BOARD_RP2350B\"\n"
        "#endif\n\n"
        "#define PIN_I2C_SDA %d\n"
        "#define PIN_I2C_SCL %d\n"
        "#define I2C_BUS     (((PIN_I2C_SDA) & 2) ? i2c1 : i2c0)\n\n"
        "#define PIN_PEX_RST %d\n\n"
        "#define PIN_NVVDD_ADC %d\n"
        "#define NVVDD_ADC_BASE %d\n"
        "#define NVVDD_ADC_CH (PIN_NVVDD_ADC - NVVDD_ADC_BASE)\n\n"
        "#if defined(BOARD_RP2350A) && (PIN_NVVDD_ADC < 26 || PIN_NVVDD_ADC > 29)\n"
        "#error \"RP2350A ADC pins are GP26-GP29\"\n"
        "#endif\n"
        "#if defined(BOARD_RP2350B) && (PIN_NVVDD_ADC < 40 || PIN_NVVDD_ADC > 47)\n"
        "#error \"RP2350B ADC pins are GP40-GP47\"\n"
        "#endif\n"
        "#if (PIN_I2C_SDA %% 4) != 0 && (PIN_I2C_SDA %% 4) != 2\n"
        "#error \"PIN_I2C_SDA must be a hardware I2C SDA pin (GP %% 4 == 0 for i2c0, GP %% 4 == 2 for i2c1)\"\n"
        "#endif\n"
        "#if (PIN_I2C_SCL %% 4) != ((PIN_I2C_SDA %% 4) + 1)\n"
        "#error \"PIN_I2C_SCL must be an SCL pin on the same hardware I2C controller as PIN_I2C_SDA\"\n"
        "#endif\n"
        "#if defined(BOARD_RP2350A) && (PIN_I2C_SDA > 29 || PIN_I2C_SCL > 29 || PIN_PEX_RST > 29)\n"
        "#error \"RP2350A GPIOs are GP0-GP29\"\n"
        "#endif\n\n"
        "#endif  // BOARD_H\n"
    ) % (
        pins["chip_family"], pins["i2c_bus"],
        pins["pin_sda"], pins["pin_scl"], pins["pin_pex_rst"],
        pins["pin_adc"], pins["adc_base"],
    )


def build_firmware(
    *,
    boards: list[str],
    variants: list[str],
    out_dir: str | Path,
    upstream_dir: str | None = None,
    pico_sdk_path: str | None = None,
    toolchain_path: str | None = None,
    build_id: str = TARGET_BUILD_ID,
    pin_sda: int | None = None,
    pin_scl: int | None = None,
    pin_pex_rst: int | None = None,
    pin_adc: int | None = None,
    log_fn=print,
) -> dict:
    """Reproducibly build lab-psr1-push3 UF2 images from dalzyu/pico-ga100vfi@e1ebd97 + firmware/00*.patch."""
    board_pins: dict[str, dict] = {}
    any_custom_pins = False
    for b_raw in boards:
        b_norm = normalize_board(b_raw)
        pins = validate_custom_pins(
            b_norm, pin_sda=pin_sda, pin_scl=pin_scl, pin_pex_rst=pin_pex_rst, pin_adc=pin_adc,
        )
        board_pins[b_norm] = pins
        if pins["is_custom"]:
            any_custom_pins = True
    if any_custom_pins and os.path.abspath(str(out_dir)) == os.path.abspath(PREBUILT_DIR):
        raise ValueError(
            "refusing to write custom-pin UF2s into auto-install firmware/prebuilt/; pass --out-dir ./fw-custom"
        )
    sdk = pico_sdk_path or os.environ.get("PICO_SDK_PATH", "")
    if not sdk or not os.path.isdir(sdk):
        raise RuntimeError("PICO_SDK_PATH not set or missing (pass --pico-sdk /path/to/pico-sdk)")
    for tool in ("git", "cmake"):
        if not shutil.which(tool):
            raise RuntimeError("required build tool %r not found in PATH" % tool)

    env = dict(os.environ)
    env["PICO_SDK_PATH"] = os.path.abspath(sdk)
    if toolchain_path:
        env["PICO_TOOLCHAIN_PATH"] = os.path.abspath(toolchain_path)
        env["PATH"] = os.path.join(env["PICO_TOOLCHAIN_PATH"], "bin") + os.pathsep + env.get("PATH", "")

    series_sha, patch_names = compute_patch_series_sha256(FW_DIR)
    patch_paths = [os.path.join(FW_DIR, n) for n in patch_names]
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    use_ninja = bool(shutil.which("ninja"))

    built: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="cimp-pico-build-") as work:
        src_dir = os.path.join(work, "src")
        clone_src = os.path.abspath(upstream_dir) if upstream_dir else UPSTREAM_REPO
        log_fn("Cloning %s -> %s..." % (clone_src, src_dir))
        subprocess.run(["git", "clone", "-q", clone_src, src_dir], check=True)
        subprocess.run(["git", "-C", src_dir, "checkout", "-q", UPSTREAM_COMMIT], check=True)
        subprocess.run(
            ["git", "-C", src_dir, "-c", "user.name=CiMP", "-c", "user.email=cimp@local", "am", "-q"] + patch_paths,
            check=True,
        )
        env["CFLAGS"] = (
            "-ffile-prefix-map=%s=/pico-ga100vfi -ffile-prefix-map=%s=/pico-sdk"
            % (src_dir, env["PICO_SDK_PATH"])
        )

        board_h_path = os.path.join(src_dir, "firmware", "board.h")
        orig_board_h = Path(board_h_path).read_text(encoding="utf-8") if os.path.isfile(board_h_path) else ""
        for b_raw in boards:
            board = normalize_board(b_raw)
            spec = BOARD_SPECS[board]
            pins = board_pins[board]
            if pins["is_custom"]:
                Path(board_h_path).write_text(
                    render_custom_board_h(
                        board, pin_sda=pin_sda, pin_scl=pin_scl, pin_pex_rst=pin_pex_rst, pin_adc=pin_adc,
                    ),
                    encoding="utf-8",
                )
            elif orig_board_h:
                Path(board_h_path).write_text(orig_board_h, encoding="utf-8")
            for variant in variants:
                is_dbg = variant == "debug"
                fname = spec["debug_file"] if is_dbg else spec["normal_file"]
                bdir = os.path.join(work, "b-%s-%s" % (board, variant))
                cfg_cmd = [
                    "cmake", "-S", os.path.join(src_dir, "firmware"), "-B", bdir,
                    "-DCMAKE_BUILD_TYPE=Release",
                ]
                if use_ninja:
                    cfg_cmd += ["-G", "Ninja"]
                if env.get("picotool_DIR"):
                    cfg_cmd.append("-Dpicotool_DIR=%s" % env["picotool_DIR"])
                if env.get("pioasm_DIR"):
                    cfg_cmd.append("-Dpioasm_DIR=%s" % env["pioasm_DIR"])
                cfg_cmd += list(spec["cmake_base"])
                cfg_cmd.append("-DFW_BUILD_ID=%s" % build_id)
                cfg_cmd.append("-DDEBUG=%s" % ("ON" if is_dbg else "OFF"))

                log_fn("Building %s (%s, %s)..." % (fname, board, variant))
                subprocess.run(cfg_cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                bld_cmd = ["ninja", "-C", bdir, "pwmvid"] if use_ninja else ["cmake", "--build", bdir, "--target", "pwmvid", "-j"]
                subprocess.run(bld_cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

                dst = out_p / fname
                shutil.copyfile(os.path.join(bdir, "pwmvid.uf2"), str(dst))
                info = inspect_uf2(dst)
                want_marker = "fw=lab-psr1-push3-debug" if is_dbg else "fw=lab-psr1-push3"
                if not info["ok"] or info["fw_marker"] != want_marker:
                    raise RuntimeError("built %s failed verification: %s" % (fname, info))
                built["%s:%s" % (board, variant)] = {
                    "board": board,
                    "board_id": spec["board_id"],
                    "build_id": info["build_id"] or build_id,
                    "program": TARGET_PROGRAM,
                    "variant": variant,
                    "debug": is_dbg,
                    "filename": fname,
                    "sha256": info["sha256"],
                    "size_bytes": info["size_bytes"],
                    "blocks": info["blocks"],
                    "family_ids": info["family_ids"],
                    "fw_marker": info["fw_marker"],
                    "chip_family": spec["chip_family"],
                    "adc_pin": ("GP%d (custom)" % pins["pin_adc"]) if pins["is_custom"] else spec["adc_pin"],
                    "pins": {
                        "sda": pins["pin_sda"],
                        "scl": pins["pin_scl"],
                        "i2c_bus": pins["i2c_bus"],
                        "pex_rst": pins["pin_pex_rst"],
                        "adc": pins["pin_adc"],
                        "custom": pins["is_custom"],
                    },
                    "cmake_args": list(spec["cmake_base"]) + ["-DFW_BUILD_ID=%s" % build_id, "-DDEBUG=%s" % ("ON" if is_dbg else "OFF")],
                }

    sums_lines = sorted(
        "%s  %s" % (v["sha256"], v["filename"]) for v in built.values()
    )
    (out_p / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": UPSTREAM_COMMIT,
        "patch_count": len(patch_names),
        "patch_series_sha256": series_sha,
        "images": built,
    }
    (out_p / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def setup_host_package(exec_ctx: TargetExec, *, upstream_dir: str | None = None, log_fn=print) -> dict:
    """Install/update the patched `ga100vfi` Python host package (0001..0012) on local host or bench."""
    _, patch_names = compute_patch_series_sha256(FW_DIR)
    patch_paths = [os.path.join(FW_DIR, n) for n in patch_names]
    with tempfile.TemporaryDirectory(prefix="cimp-ga100vfi-host-") as work:
        src_dir = os.path.join(work, "src")
        clone_src = os.path.abspath(upstream_dir) if upstream_dir else UPSTREAM_REPO
        log_fn("Preparing patched ga100vfi host package from %s@%s + %d patches..." % (clone_src, UPSTREAM_COMMIT, len(patch_paths)))
        subprocess.run(["git", "clone", "-q", clone_src, src_dir], check=True)
        subprocess.run(["git", "-C", src_dir, "checkout", "-q", UPSTREAM_COMMIT], check=True)
        subprocess.run(
            ["git", "-C", src_dir, "-c", "user.name=CiMP", "-c", "user.email=cimp@local", "am", "-q"] + patch_paths,
            check=True,
        )
        tar_path = os.path.join(work, "ga100vfi-host.tar.gz")
        subprocess.run(["tar", "-czf", tar_path, "-C", src_dir, "host"], check=True)
        tar_sha = sha256_file(tar_path)
        remote_tar = "/tmp/cimp-ga100vfi-host-%d.tar.gz" % os.getpid()
        try:
            exec_ctx.stage_file(tar_path, remote_tar, expected_sha256=tar_sha)
            py_bin = shlex.quote(exec_ctx.bench_py if not exec_ctx.local else sys.executable)
            install_sh = (
                "set -euo pipefail\n"
                "D=$(mktemp -d /tmp/cimp-ga100vfi-install.XXXXXX)\n"
                "trap 'rm -rf \"$D\"' EXIT\n"
                "tar -xzf %s -C \"$D\"\n"
                "if ! %s -c 'import importlib.util as u, sys; "
                "sys.exit(0 if (u.find_spec(\"setuptools\") and "
                "(u.find_spec(\"setuptools.command.bdist_wheel\") or u.find_spec(\"wheel\"))) else 1)' >/dev/null 2>&1; then\n"
                "  %s -m pip install -q setuptools wheel "
                "|| %s -m pip install -q --break-system-packages setuptools wheel "
                "|| { echo 'CIMP_SETUPTOOLS_INSTALL_FAILED' >&2; exit 42; }\n"
                "fi\n"
                "%s -m pip install --no-build-isolation --no-deps --force-reinstall \"$D/host\" "
                "|| %s -m pip install --break-system-packages --no-build-isolation --no-deps --force-reinstall \"$D/host\"\n"
            ) % (shlex.quote(remote_tar), py_bin, py_bin, py_bin, py_bin, py_bin)
            p = exec_ctx.run_sh(install_sh, timeout=180.0)
            if p.returncode != 0:
                detail = (p.stderr or p.stdout).strip()
                if p.returncode == 42 or "CIMP_SETUPTOOLS_INSTALL_FAILED" in detail:
                    raise RuntimeError("pip install setuptools/wheel failed: %s" % detail)
                raise RuntimeError("pip install ga100vfi failed: %s" % detail)
        finally:
            exec_ctx.run_sh("rm -f %s" % shlex.quote(remote_tar), timeout=10.0)
    post = probe_target(exec_ctx, skip_serial=True)
    g = post["ga100vfi"]
    if not (g.get("installed") and g.get("has_poison_guard") and g.get("has_aligned_wr32")):
        raise RuntimeError("ga100vfi host package verification failed after install: %s" % g)
    log_fn("VERIFIED patched ga100vfi host package on %s (%s)" % (exec_ctx.host_label, g.get("detail")))
    return g


# ------------------------------------------------------------------ Formatting & CLI


def format_status_lines(st: dict) -> list[str]:
    usb = st["usb"]
    lines = [
        "=== CiMP PICO FIRMWARE & BENCH READINESS ===",
        "target host:    %s" % st["host"],
        "USB state:      %s (rp2350_bootsel=%d, rp2040_bootsel=%d, cdc=%d)"
        % (st["device_state"], usb["rp2350_bootsel"], usb["rp2040_bootsel"], usb["cdc_serial"]),
        "serial ports:   %s" % (", ".join(usb["tty_ports"]) if usb["tty_ports"] else "(none)"),
        "picotool:       %s" % (st["picotool"] or "(not installed; RP2350 mount fallback available)"),
    ]
    if usb["rp2350_vols"]:
        vdesc = ", ".join("%s (%s)" % (v["name"], v.get("mountpoint") or "unmounted") for v in usb["rp2350_vols"])
        lines.append("RP2350 volume:  %s" % vdesc)
    ser = st.get("serial") or {}
    if ser.get("locked_busy"):
        lines.append("serial probe:   BUSY (%s)" % ser.get("error"))
    elif st.get("fw"):
        fw = st["fw"]
        lines.append("live banner:    %s" % (fw["raw"] or "(no response)"))
        lines.append(
            "firmware:       %s  board=%s  build=%s  [%s]"
            % (fw["fw_marker"] or "(none)", fw.get("board_id") or "(legacy)", fw.get("build_id") or "(legacy)", fw["status"])
        )
        lines.append("assessment:     %s" % fw["note"])
    elif st["device_state"] == "FRESH_BOOTSEL_RP2350":
        lines.append("assessment:     Fresh RP2350 in BOOTSEL mode! Ready to flash in seconds:")
        lines.append("                ./cimp pico flash --board pico2_w" + (" --local" if st["local"] else ""))
    elif st["device_state"] == "WRONG_CHIP_RP2040":
        lines.append("assessment:     RP2040 detected; GA100 VFI requires RP2350 (Pico 2 / Pico 2 W / RP2350B).")
    elif st["device_state"] == "NO_PICO":
        lines.append("assessment:     No Pico detected. Plug in a fresh Pico 2 (or hold BOOTSEL while plugging in).")

    g = st.get("ga100vfi") or {}
    if g.get("installed"):
        patches_ok = g.get("has_poison_guard") and g.get("has_aligned_wr32")
        lines.append(
            "ga100vfi host:  %s (poison_guard=%s, aligned_wr32=%s)"
            % ("PATCHED" if patches_ok else "UNPATCHED", g.get("has_poison_guard"), g.get("has_aligned_wr32"))
        )
    else:
        lines.append("ga100vfi host:  NOT INSTALLED (run `./cimp pico setup-host%s`)" % (" --local" if st["local"] else ""))
    if st.get("burn_lock_busy"):
        lines.append("bench lock:     BUSY (%s)" % (st.get("burn_lock_error") or CANONICAL_BURN_LOCK))
    gpu = st.get("host_gpu") or {}
    if gpu.get("card_present"):
        devs = ", ".join("%s(%s)" % (d.get("bdf"), d.get("driver") or "unbound") for d in gpu.get("ga100_devices", []))
        lines.append("host GPU:       %s (nvidia_loaded=%s)" % (devs, bool(gpu.get("nvidia_loaded"))))
    lines.append("campaign ready: %s" % ("YES" if st["campaign_ready"] else "NO"))
    return lines


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="cimp pico",
        description="Fresh-Pico firmware verification, flashing, reproducible building, and bench readiness.",
    )
    sub = ap.add_subparsers(dest="subcmd")

    p_st = sub.add_parser("status", help="read-only check of Pico USB state, live `v` banner, picotool, and ga100vfi")
    p_st.add_argument("--local", action="store_true", help="inspect this local machine instead of the configured SSH bench")
    p_st.add_argument("--port", default=None, help="serial port override (default: profile pico_port or /dev/ttyACM0)")
    p_st.add_argument("--board", default=None, help="expected board (pico2_w, pico2, rp2350b) to catch mismatched flashes")
    p_st.add_argument("--json", action="store_true", help="output structured JSON")

    p_ls = sub.add_parser("list", help="list supported RP2350 boards, pinouts, and prebuilt push3 UF2 verification")
    p_ls.add_argument("--json", action="store_true", help="output structured JSON")

    p_vf = sub.add_parser("verify-uf2", help="offline verification of a UF2 image (blocks, RP2350 family, push3 marker, SHA-256)")
    p_vf.add_argument("uf2", help="path to .uf2 file")
    p_vf.add_argument("--json", action="store_true", help="output structured JSON")

    p_fl = sub.add_parser("flash", help="verify and flash lab-psr1-push3 onto a fresh/BOOTSEL RP2350 Pico, then verify live `v` banner")
    p_fl.add_argument("--board", default="pico2_w", help="target board: pico2_w (default), pico2, or rp2350b")
    p_fl.add_argument("--debug", action="store_true", help="flash 400 MHz / 1.50 V DVDD + NVVDD ADC trace debug build")
    p_fl.add_argument("--uf2", default=None, help="explicit path to a local .uf2 file")
    p_fl.add_argument("--uf2-dir", default=None, help="directory containing prebuilt .uf2 + SHA256SUMS.txt")
    p_fl.add_argument("--release-url", default=None, help="HTTPS base URL containing <uf2> and SHA256SUMS.txt")
    p_fl.add_argument("--allow-unverified", action="store_true", help="allow flashing a valid RP2350 UF2 without fw=lab-psr1-push3")
    p_fl.add_argument("--allow-debug", action="store_true", help="explicitly permit flashing a 1.50 V -DDEBUG=ON UF2 supplied via --uf2")
    p_fl.add_argument("--auto-bootsel", action="store_true", help="on a running push3 Pico, try picotool reboot -f -u then 1200-baud touch before button prompt")
    p_fl.add_argument("--card-parked", action="store_true", help="confirm that any powered GA100 on the target host is parked/idle before Pico reboot/flash")
    p_fl.add_argument("--local", action="store_true", help="flash a Pico attached to this local machine instead of the SSH bench")
    p_fl.add_argument("--port", default=None, help="serial port override for post-flash live `v` check")
    p_fl.add_argument("--method", choices=("auto", "picotool", "mount"), default="auto", help="flash method (default: auto)")
    p_fl.add_argument("--wait-bootsel", type=int, default=60, help="seconds to wait for RP2350 BOOTSEL entry (default: 60)")
    p_fl.add_argument("--if-needed", action="store_true", help="skip flashing if Pico is already running the exact target firmware")
    p_fl.add_argument("--dry-run", action="store_true", help="verify UF2 and target host without flashing")
    p_fl.add_argument("--json", action="store_true", help="output structured JSON")

    p_ft = sub.add_parser("fetch", help="download and verify a push3 UF2 from an HTTPS release URL into local cache")
    p_ft.add_argument("--release-url", required=True, help="HTTPS base URL containing <uf2> and SHA256SUMS.txt")
    p_ft.add_argument("--board", default="pico2_w", help="target board: pico2_w, pico2, or rp2350b")
    p_ft.add_argument("--debug", action="store_true", help="fetch a 1.50 V DEBUG calibration build (requires --allow-debug)")
    p_ft.add_argument("--allow-debug", action="store_true", help="explicitly permit fetching a 1.50 V DEBUG build")
    p_ft.add_argument("--json", action="store_true", help="output structured JSON")

    p_bd = sub.add_parser("build", help="reproducibly build lab-psr1-push3 UF2s from dalzyu/pico-ga100vfi@e1ebd97 + firmware/00*.patch")
    p_bd.add_argument("--board", default="pico2_w", help="board: pico2_w, pico2, rp2350b, or all")
    p_bd.add_argument("--all", action="store_true", help="build all 3 board targets (pico2, pico2_w, rp2350b)")
    p_bd.add_argument("--debug", action="store_true", help="build -DDEBUG=ON (400 MHz + ADC)")
    p_bd.add_argument("--both", action="store_true", help="build both normal and debug variants")
    p_bd.add_argument("--out-dir", default=PREBUILT_DIR, help="output directory for UF2s, SHA256SUMS.txt, manifest.json")
    p_bd.add_argument("--upstream-dir", default=None, help="local clone of dalzyu/pico-ga100vfi (skips network clone)")
    p_bd.add_argument("--pico-sdk", default=None, help="path to pico-sdk (default: $PICO_SDK_PATH)")
    p_bd.add_argument("--toolchain", default=None, help="path to arm-none-eabi toolchain root")
    p_bd.add_argument("--build-id", default=TARGET_BUILD_ID, help="compile-time build ID reported in `v` (default: %s)" % TARGET_BUILD_ID)
    p_bd.add_argument("--pin-sda", type=int, default=None, help="custom hardware I2C SDA GPIO (GP %% 4 == 0 or 2; requires custom --out-dir)")
    p_bd.add_argument("--pin-scl", type=int, default=None, help="custom hardware I2C SCL GPIO on same bus as --pin-sda")
    p_bd.add_argument("--pin-pex-rst", type=int, default=None, help="custom PEX_RST GPIO (any free GPIO within board family bounds)")
    p_bd.add_argument("--pin-adc", type=int, default=None, help="custom NVVDD ADC GPIO (GP26..29 on RP2350A, GP40..47 on RP2350B)")
    p_bd.add_argument("--json", action="store_true", help="output structured JSON")

    p_sh = sub.add_parser("setup-host", help="install/verify patched ga100vfi Python host package (0001..0012) on bench or locally")
    p_sh.add_argument("--local", action="store_true", help="install on local host instead of SSH bench")
    p_sh.add_argument("--upstream-dir", default=None, help="local clone of dalzyu/pico-ga100vfi")
    p_sh.add_argument("--json", action="store_true", help="output structured JSON")

    return ap


def main(cimp_mod=None, profile: str = "", argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if not a.subcmd:
        ap.print_help()
        return 2

    try:
        if a.subcmd == "list":
            cat = verify_prebuilt_catalog()
            if a.json:
                print(json.dumps({"boards": BOARD_SPECS, "prebuilt": cat}, indent=2, sort_keys=True))
                return 0 if cat["ok"] else 1
            print("=== Supported RP2350 Boards & Prebuilt lab-psr1-push3 Catalog ===")
            for bkey in ("pico2_w", "pico2", "rp2350b"):
                sp = BOARD_SPECS[bkey]
                print("  %-8s %s" % (bkey, sp["label"]))
                print("           I2C: %s | PEX_RST: %s | ADC: %s" % (sp["i2c_pins"], sp["pex_rst_pin"], sp["adc_pin"]))
                im = (cat.get("images") or {}).get("%s:normal" % bkey)
                if im and im.get("ok"):
                    print(
                        "           prebuilt (150 MHz): %s (program=%s, %s, board=%s, build=%s, sha256=%s...)"
                        % (im["filename"], im["program"], im["fw_marker"], im["board_id"], im["build_id"], im["sha256"][:12])
                    )
                else:
                    print("           prebuilt (150 MHz): MISSING/INVALID")
            print("Catalog verified: %s" % ("PASS" if cat["ok"] else "FAIL (%s)" % "; ".join(cat["errors"])))
            return 0 if cat["ok"] else 1

        if a.subcmd == "verify-uf2":
            info = inspect_uf2(a.uf2)
            if a.json:
                print(json.dumps(info, indent=2, sort_keys=True))
            else:
                print("file:      %s" % info["path"])
                print("valid:     %s" % ("PASS" if info["ok"] else "FAIL"))
                if info.get("sha256"):
                    print("sha256:    %s" % info["sha256"])
                print("size:      %s bytes (%s blocks)" % (info.get("size_bytes", 0), info.get("blocks", 0)))
                print("families:  %s (rp2350=%s, rp2040=%s)" % (",".join(info.get("family_ids", [])), info.get("is_rp2350"), info.get("is_rp2040")))
                print("program:   %s" % info.get("program", "unknown"))
                print("fw marker: %s (push3=%s, debug=%s)" % (info.get("fw_marker") or "(none)", info.get("is_push3"), info.get("is_debug")))
                print("board/bld: board=%s  build=%s" % (info.get("board_id") or "(none)", info.get("build_id") or "(none)"))
                if info.get("errors"):
                    print("errors:    %s" % "; ".join(info["errors"]))
            return 0 if info["ok"] else 1

        if a.subcmd == "fetch":
            b = normalize_board(a.board)
            sp = BOARD_SPECS[b]
            if a.debug and not a.allow_debug:
                raise ValueError(
                    "fetching 1.50 V DEBUG firmware requires --allow-debug explicitly; normal 150 MHz builds are recommended"
                )
            fname = sp["debug_file"] if a.debug else sp["normal_file"]
            want_marker = "fw=lab-psr1-push3-debug" if a.debug else "fw=lab-psr1-push3"
            info = fetch_uf2_from_release(
                a.release_url,
                fname,
                expected_marker=want_marker,
                expected_board_id=sp["board_id"],
                allow_debug=bool(a.debug and a.allow_debug),
            )
            if a.json:
                print(json.dumps(info, indent=2, sort_keys=True))
            else:
                print("Fetched and verified %s -> %s (%s, sha256=%s)" % (fname, info["path"], info["fw_marker"], info["sha256"][:16]))
            return 0

        if a.subcmd == "build":
            boards = ["pico2", "pico2_w", "rp2350b"] if (a.all or a.board.lower() == "all") else [normalize_board(a.board)]
            variants = ["normal", "debug"] if a.both else (["debug"] if a.debug else ["normal"])
            out_dir = a.out_dir
            if ("debug" in variants) and os.path.abspath(out_dir) == os.path.abspath(PREBUILT_DIR):
                raise ValueError(
                    "refusing to write 1.50 V DEBUG UF2s into auto-install firmware/prebuilt/; pass --out-dir ./fw-debug"
                )
            man = build_firmware(
                boards=boards,
                variants=variants,
                out_dir=out_dir,
                upstream_dir=a.upstream_dir,
                pico_sdk_path=a.pico_sdk,
                toolchain_path=a.toolchain,
                build_id=a.build_id,
                pin_sda=a.pin_sda,
                pin_scl=a.pin_scl,
                pin_pex_rst=a.pin_pex_rst,
                pin_adc=a.pin_adc,
                log_fn=(lambda _m: None) if a.json else print,
            )
            if a.json:
                print(json.dumps(man, indent=2, sort_keys=True))
            else:
                print("Built %d verified UF2 image(s) into %s" % (len(man["images"]), a.out_dir))
            return 0

        exec_ctx = TargetExec(local=bool(a.local), profile=profile, cimp_mod=cimp_mod)

        if a.subcmd == "status":
            st = probe_target(exec_ctx, port=a.port, expected_board=a.board)
            if a.json:
                print(json.dumps(st, indent=2, sort_keys=True))
            else:
                print("\n".join(format_status_lines(st)))
            return 0 if st["campaign_ready"] else 1

        if a.subcmd == "flash":
            res = flash_pico(
                exec_ctx,
                board=a.board,
                debug=bool(a.debug),
                uf2_path=a.uf2,
                uf2_dir=a.uf2_dir,
                release_url=a.release_url,
                allow_unverified=bool(a.allow_unverified),
                allow_debug=bool(a.allow_debug),
                auto_bootsel=bool(a.auto_bootsel),
                card_parked=bool(a.card_parked),
                port=a.port,
                method=a.method,
                wait_bootsel_s=int(a.wait_bootsel),
                if_needed=bool(a.if_needed),
                dry_run=bool(a.dry_run),
                log_fn=(lambda _m: None) if a.json else print,
            )
            if a.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if a.subcmd == "setup-host":
            g = setup_host_package(
                exec_ctx,
                upstream_dir=a.upstream_dir,
                log_fn=(lambda _m: None) if a.json else print,
            )
            if a.json:
                print(json.dumps(g, indent=2, sort_keys=True))
            return 0

    except (ValueError, FileNotFoundError, RuntimeError, OSError, subprocess.CalledProcessError) as e:
        print("cimp pico: %s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
