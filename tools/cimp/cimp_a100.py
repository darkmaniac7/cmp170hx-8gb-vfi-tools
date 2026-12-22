"""CiMP A100 80GB rebrand preflight, SPI backup, VBIOS flash, InfoROM patch, and OC payload helper.

  cimp a100 preflight      check 64-bit MMIO (>=128 GiB), ReBAR, driverless class 0x0302, ELF64 flasher, ROM, backups
  cimp a100 backup         save stock CMP .rom and .ifr via nvflash with mode 0600 and SHA-256 manifest
  cimp a100 flash-vbios    re-verify preflight + ROM, run --protectoff and nvflashk -6, log output
  cimp a100 patch-inforom  pure-Python ROM v1.2 IFR parser/patcher (offline --input/--output or live --bdf)
  cimp a100 oc-payload     inspect 0x55AA OC payload vs full SPI ROM, refuse SPI flash, emit modprobe snippet

Standard library only. Supports both 0x20C2 (CMP 170HX 8 GB) and 0x20B5 (A100 80GB PCIe rebrand).
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import errno
import math
import mmap
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import tempfile
import urllib.error
import urllib.request

_PCI_SYSFS_DEVICES_ROOT = "/sys/bus/pci/devices"
ALLOWED_PCI_DEVICES = (0x20C2, 0x20B5)
INFOROM_SUPPORTED_DEVICES = (0x20C2, 0x20B5, 0x2082, 0x20F1)
MIN_MMIO_64BIT_BYTES = 128 * (1024 ** 3)  # 128 GiB
MIN_STOCK_ROM_BYTES = 256 * 1024
A100_KIT_DEFAULT_URL = "https://cmp.wiki/downloads/a100-kit"
A100_KIT_ROM_NAME = "A100_80GB_PCIe_P1001_SKU230_92.00.A0.00.03_full_spi.rom"
A100_KIT_OC_NAME = "a100_oc.payload.bin"
A100_KIT_FLASHER_NAME = "nvflashk-k4"
A100_KIT_NVFLASH_NAME = "nvflash"
A100_KIT_FILES: dict[str, dict] = {
    A100_KIT_ROM_NAME: {
        "sha256": "4f0e65452a5ebf5ad8c3c5f27c683ccdc52fa8bfd1330883959bbf81d6a0602c",
        "mode": 0o600,
        "role": "rom",
    },
    A100_KIT_OC_NAME: {
        "sha256": "d2816be6f95f84649491f97d5de534219c4b59549773b8d7d591b6fe984d7137",
        "mode": 0o600,
        "role": "oc_payload",
    },
    A100_KIT_FLASHER_NAME: {
        "sha256": "082f84b1c80b14c2c0eccb3c41c4bec7f8f5886fa03e533abb87d64ce0f36cfa",
        "mode": 0o700,
        "role": "flasher",
    },
    A100_KIT_NVFLASH_NAME: {
        "sha256": "754693fb8f833be75601f95cb08a6e0cf538053cce84ab69020ec74ae96a6e70",
        "mode": 0o700,
        "role": "nvflash",
    },
}


def default_cimp_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return (Path(xdg) if xdg else (Path.home() / ".config")) / "cimp"


def default_kit_dir() -> Path:
    return default_cimp_config_dir() / "a100-kit"


def default_backup_dir(profile: str = "default", card: str = "") -> Path:
    prof = re.sub(r"[^A-Za-z0-9._-]+", "-", (profile or "default").strip()).strip("-") or "default"
    c = re.sub(r"[^A-Za-z0-9._-]+", "-", (card or "default").strip()).strip("-") or "default"
    return default_cimp_config_dir() / "profiles" / prof / "a100-backups" / c


def resolve_a100_paths(
    profile: str = "default",
    card: str = "",
    *,
    flasher: str = "",
    rom: str = "",
    backup_dir: str = "",
    nvflash: str = "",
    card_cfg: dict | None = None,
    eff: dict | None = None,
    kit_dir: Path | None = None,
) -> dict[str, str]:
    """Resolve A100 flasher/ROM/nvflash/backup_dir via CLI -> card config -> profile config -> env -> autoload defaults."""
    cc = card_cfg or {}
    ef = eff or {}
    kdir = Path(kit_dir) if kit_dir is not None else default_kit_dir()

    fl = (flasher or cc.get("a100_flasher") or ef.get("a100_flasher") or os.environ.get("CIMP_A100_FLASHER", "")).strip()
    if not fl:
        cand = kdir / A100_KIT_FLASHER_NAME
        if cand.is_file():
            fl = str(cand)

    rm = (rom or cc.get("a100_rom") or ef.get("a100_rom") or os.environ.get("CIMP_A100_ROM", "")).strip()
    if not rm:
        cand = kdir / A100_KIT_ROM_NAME
        if cand.is_file():
            rm = str(cand)

    nv = (nvflash or cc.get("a100_nvflash") or ef.get("a100_nvflash") or os.environ.get("CIMP_A100_NVFLASH", "")).strip()
    if not nv:
        for cand in (kdir / A100_KIT_NVFLASH_NAME, (Path(fl).parent / A100_KIT_NVFLASH_NAME) if fl else None):
            if cand is not None and cand.is_file():
                nv = str(cand)
                break

    bk = (backup_dir or cc.get("a100_backup_dir") or ef.get("a100_backup_dir") or os.environ.get("CIMP_A100_BACKUP_DIR", "")).strip()
    if not bk and card:
        cand = default_backup_dir(profile, card)
        if (cand / "manifest.json").is_file():
            bk = str(cand)

    return {
        "flasher": fl,
        "rom": rm,
        "nvflash": nv,
        "backup_dir": bk,
        "kit_dir": str(kdir),
    }


def fetch_a100_kit(
    dest_dir: str | Path | None = None,
    *,
    base_url: str = A100_KIT_DEFAULT_URL,
    force: bool = False,
    timeout: int = 60,
    opener=None,
) -> dict:
    """Download generic A100 kit files into dest_dir and verify exact pinned SHA-256 digests."""
    url_base = (base_url or A100_KIT_DEFAULT_URL).strip().rstrip("/")
    if not (url_base.startswith("https://") or url_base.startswith("http://127.0.0.1") or url_base.startswith("http://localhost")):
        raise ValueError("REFUSED: --base-url must use https:// (or localhost for tests), got %r" % (url_base,))
    ddir = Path(os.path.abspath(os.path.expanduser(str(dest_dir)))) if dest_dir else default_kit_dir()
    ddir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(ddir), 0o700)
    results: dict[str, dict] = {}
    for fname, meta in A100_KIT_FILES.items():
        want_sha = meta["sha256"].lower()
        mode = meta["mode"]
        dst = ddir / fname
        if not force and dst.is_file():
            got = sha256_bytes(dst.read_bytes())
            if got == want_sha:
                os.chmod(str(dst), mode)
                results[fname] = {"path": str(dst), "sha256": got, "bytes": dst.stat().st_size, "status": "cached"}
                continue
        file_url = "%s/%s" % (url_base, fname)
        req = urllib.request.Request(file_url, headers={"User-Agent": "CiMP-A100-Kit/1.0"})
        try:
            resp_cm = opener(req, timeout=timeout) if opener is not None else urllib.request.urlopen(req, timeout=timeout)
            with resp_cm as resp:
                raw = resp.read()
        except (OSError, urllib.error.URLError) as e:
            raise ValueError("download failed for %s (%s): %s" % (fname, file_url, e))
        got = sha256_bytes(raw)
        if got != want_sha:
            raise ValueError("SHA-256 mismatch for %s from %s (got %s, want %s); refusing untrusted file"
                             % (fname, file_url, got[:16], want_sha[:16]))
        tmp = ddir / (".%s.tmp.%d" % (fname, os.getpid()))
        try:
            write_private_file(tmp, raw, mode=mode, overwrite=True)
            os.replace(str(tmp), str(dst))
            os.chmod(str(dst), mode)
        finally:
            if tmp.exists():
                tmp.unlink()
        results[fname] = {"path": str(dst), "sha256": got, "bytes": len(raw), "status": "downloaded"}
    return {
        "ok": True,
        "kit_dir": str(ddir),
        "base_url": url_base,
        "files": results,
        "flasher": str(ddir / A100_KIT_FLASHER_NAME),
        "nvflash": str(ddir / A100_KIT_NVFLASH_NAME),
        "rom": str(ddir / A100_KIT_ROM_NAME),
        "oc_payload": str(ddir / A100_KIT_OC_NAME),
    }          # 256 KiB
SPI_PAYLOAD_OFFSET = 0x5E00
OC_OFFSET_LIMITS_POS = 0x041D67

# Native NVFlash InfoROM ROM v1.2 constants
IFR_ROM_SIZE = 112
IFR_DIRECTORY = range(14, 109, 5)
IFR_MAX_SIZE = 0x20000
IFR_DEFAULTS = {
    b"EEN": b"EEN\x01\x00\x70\x00\x03" + b"\xff" * 104,
    b"ECC": b"ECC\x06\x10\xe0\x4d\x01" + bytes(19928),
}

_BDF_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IOMEM_RE = re.compile(r"^(\s*)([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*(.+?)\s*$")


def normalize_bdf(raw: str) -> str:
    s = (raw or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", s):
        s = "0000:" + s
    if not _BDF_RE.fullmatch(s):
        raise ValueError("invalid PCI address %r (want dddd:bb:dd.f)" % (raw,))
    return s


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _sync_dir(path: Path) -> None:
    dfd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_private_file(path: Path, data: bytes, *, mode: int = 0o600, overwrite: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL) | os.O_NOFOLLOW
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    _sync_dir(path.parent)


# ------------------------------------------------------------------ Check 1: 64-bit MMIO & ReBAR

def parse_iomem_max_pci_64bit(text: str) -> tuple[int, list[dict]]:
    """Parse /proc/iomem and return (largest_64bit_pci_window_bytes, matched_windows)."""
    windows: list[dict] = []
    largest = 0
    for ln in (text or "").splitlines():
        m = _IOMEM_RE.match(ln)
        if not m:
            continue
        indent, s_hex, e_hex, desc = m.groups()
        start = int(s_hex, 16)
        end = int(e_hex, 16)
        if end < start or start < 0x100000000:
            continue
        desc_l = desc.lower()
        if "pci bus" in desc_l or (len(indent) == 0 and ("pci" in desc_l or "mmio" in desc_l)):
            size = end - start + 1
            windows.append({"start": start, "end": end, "size": size, "desc": desc})
            if size > largest:
                largest = size
    return largest, windows


def check_mmio_and_rebar(iomem_text: str, lspci_vv_text: str) -> tuple[bool, str, dict]:
    largest, windows = parse_iomem_max_pci_64bit(iomem_text)
    gib = largest / float(1024 ** 3)
    has_rebar = "physical resizable bar" in (lspci_vv_text or "").lower()
    details = {"largest_64bit_bytes": largest, "largest_64bit_gib": round(gib, 2),
               "window_count": len(windows), "physical_rebar": has_rebar}
    errs = []
    if largest < MIN_MMIO_64BIT_BYTES:
        errs.append(
            "largest 64-bit PCI MMIO window is %.1f GiB (need >= 128 GiB; enable Above 4G Decoding, "
            "disable CSM, enable ReBAR, and set MMIO High Size >= 128 GB in BIOS)" % gib
        )
    if not has_rebar:
        errs.append("Physical Resizable BAR capability not found in lspci -vv for target BDF")
    if errs:
        return False, "; ".join(errs), details
    return True, "64-bit PCI MMIO %.1f GiB >= 128 GiB and Physical Resizable BAR present" % gib, details


# ------------------------------------------------------------------ Check 2: Driverless & PCI class 0x0302

def check_driverless(modules_text: str, sys_module_nvidia: bool = False, bound_driver: str | None = None) -> tuple[bool, str]:
    loaded = []
    for ln in (modules_text or "").splitlines():
        parts = ln.split()
        if not parts:
            continue
        mod = parts[0].strip()
        if mod == "nvidia" or mod.startswith("nvidia_") or mod == "nouveau":
            loaded.append(mod)
    if sys_module_nvidia and "nvidia" not in loaded:
        loaded.append("nvidia")
    if loaded:
        return False, "GPU driver module(s) loaded (%s); boot headless without nvidia/nouveau" % ", ".join(sorted(set(loaded)))
    if bound_driver and bound_driver not in ("pci-stub",):
        return False, "target GPU is bound to driver %r (must be unbound or pci-stub)" % bound_driver
    return True, "driverless (no nvidia/nouveau loaded)"


def check_pci_class_headless(class_raw: str) -> tuple[bool, str]:
    s = (class_raw or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9a-f]{4,6}", s):
        return False, "unreadable PCI class %r (expected 0x0302xx)" % (class_raw,)
    val = int(s, 16)
    cls_sub = (val >> 8) if len(s) == 6 else val
    if cls_sub != 0x0302:
        return False, "PCI class is %#06x, not 0x0302 (3D controller / headless compute)" % cls_sub
    return True, "PCI class 0x0302 (3D controller)"


# ------------------------------------------------------------------ Check 3: Flasher ELF64 x86-64 & --list

def verify_flasher_elf(path: str | Path, *, require_exec: bool = False) -> tuple[bool, str]:
    p = Path(path)
    if not p.is_file():
        return False, "flasher binary not found: %s" % p
    try:
        with p.open("rb") as f:
            hdr = f.read(64)
    except OSError as e:
        return False, "cannot read flasher %s: %s" % (p, e)
    if len(hdr) < 20:
        return False, "flasher %s is too small (%d bytes) to be an ELF64 binary" % (p, len(hdr))
    if hdr[:2] == b"MZ":
        return False, "flasher %s is a Windows PE/MZ executable (.exe); Linux x86-64 ELF nvflashk/nvflash is required" % p
    if hdr[:4] != b"\x7fELF":
        return False, "flasher %s is not an ELF binary (magic %s)" % (p, hdr[:4].hex())
    ei_class = hdr[4]
    ei_data = hdr[5]
    if ei_class != 2 or ei_data != 1:
        return False, "flasher %s is not 64-bit little-endian ELF (class=%d data=%d)" % (p, ei_class, ei_data)
    e_machine = struct.unpack_from("<H", hdr, 18)[0]
    if e_machine != 62:
        return False, "flasher %s e_machine=%d, expected 62 (x86-64)" % (p, e_machine)
    if require_exec and not os.access(str(p), os.X_OK):
        return False, "flasher %s is not executable (chmod +x required)" % p
    return True, "Linux x86-64 ELF64 binary verified (%s)" % p.name


def check_flasher_list(flasher: str | Path, bdf: str, *, list_output: str | None = None) -> tuple[bool, str]:
    norm_bdf = normalize_bdf(bdf)
    short_bdf = norm_bdf[5:]  # bb:dd.f
    bus_hex = norm_bdf.split(":")[1]
    dev_fn = norm_bdf.split(":")[2]
    dev_hex, fn_hex = dev_fn.split(".")
    nv_sbdf_1 = "b:%s,d:%s,f:%s" % (bus_hex, dev_hex, fn_hex.zfill(2))
    nv_sbdf_2 = "b:%s,d:%s,f:%s" % (bus_hex, dev_hex, fn_hex)
    if list_output is None:
        try:
            r = subprocess.run([str(flasher), "--list"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=30)
            list_output = (r.stdout or "") + "\n" + (r.stderr or "")
        except (OSError, subprocess.SubprocessError) as e:
            return False, "flasher --list failed: %s" % e
    out_l = list_output.lower()
    if norm_bdf in out_l or short_bdf in out_l or nv_sbdf_1 in out_l or nv_sbdf_2 in out_l or ("b:%s" % bus_hex in out_l and dev_fn in out_l):
        return True, "flasher --list detected target %s" % norm_bdf
    return False, "flasher --list did not detect target %s" % norm_bdf


# ------------------------------------------------------------------ Check 4: Target SPI ROM --version

def parse_nvflash_version_output(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for ln in (text or "").splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k_clean = k.strip()
        if k_clean:
            fields[k_clean] = v.strip()
    return fields


def verify_target_rom(flasher: str | Path, rom_path: str | Path, *, version_output: str | None = None) -> dict:
    rp = Path(rom_path)
    if not rp.is_file():
        return {"ok": False, "error": "target ROM not found: %s" % rp}
    try:
        raw = rp.read_bytes()
    except OSError as e:
        return {"ok": False, "error": "cannot read target ROM %s: %s" % (rp, e)}
    if len(raw) < 16:
        return {"ok": False, "error": "target ROM %s is too small (%d bytes)" % (rp, len(raw))}
    if raw[:2] == b"\x55\xaa":
        return {
            "ok": False,
            "error": "REFUSED: %s starts with 0x55AA (raw option-ROM / OC payload, NOT a full SPI image); "
                     "never flash OC payload to SPI (use full_spi.rom for SPI and nvidia-vbios-override for OC)"
                     % rp.name,
        }
    if version_output is None:
        ok_elf, elf_msg = verify_flasher_elf(flasher, require_exec=True)
        if not ok_elf:
            return {"ok": False, "error": elf_msg}
        try:
            r = subprocess.run([str(flasher), "--version", str(rp)], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            return {"ok": False, "error": "flasher --version failed: %s" % e}
        version_output = (r.stdout or "") + "\n" + (r.stderr or "")
    out_l = version_output.lower()
    if "cannot recognize the image" in out_l or "unsupported bin file format" in out_l:
        return {"ok": False, "error": "REFUSED: flasher rejected %s as unrecognizable or unsupported image format" % rp.name}
    kv = parse_nvflash_version_output(version_output)
    did = kv.get("Device ID", "")
    lic = kv.get("License Placeholder", "")
    ver = kv.get("Version", "")
    errs = []
    if did.lower() != "0x20b5":
        errs.append("Device ID is %r (expected 0x20B5)" % (did or "missing"))
    if lic.lower() != "present":
        errs.append("License Placeholder is %r (expected Present)" % (lic or "missing"))
    if not ver or ver.upper() == "N/A":
        errs.append("Version is missing or N/A")
    if errs:
        return {"ok": False, "error": "REFUSED: target ROM %s failed --version checks: %s" % (rp.name, "; ".join(errs)),
                "fields": kv}
    return {
        "ok": True,
        "rom": str(rp),
        "sha256": sha256_bytes(raw),
        "bytes": len(raw),
        "device_id": did,
        "version": ver,
        "license_placeholder": lic,
        "inforom_version": kv.get("InfoROM Version", ""),
        "project": kv.get("Project", ""),
        "fields": kv,
    }


# ------------------------------------------------------------------ Pure-Python InfoROM (ROM v1.2) parser/patcher

def parse_ifr(data: bytes) -> dict[bytes, bytes]:
    """Parse a native NVFlash IFR image (ROM directory v1.2) -> {tag: raw_object_bytes}."""
    if not (IFR_ROM_SIZE <= len(data) <= IFR_MAX_SIZE):
        raise ValueError("Invalid IFR length (%d bytes)" % len(data))
    if data[:8] != b"ROM\x01\x02\x70\x00\x00":
        raise ValueError("Expected a native NVFlash IFR with ROM directory v1.2")
    objects: dict[bytes, bytes] = {b"ROM": data[:IFR_ROM_SIZE]}
    spans = [(0, IFR_ROM_SIZE)]
    empty = False
    for slot in IFR_DIRECTORY:
        entry = data[slot:slot + 5]
        if entry == bytes(5):
            empty = True
            continue
        tag, offset = struct.unpack("<3sH", entry)
        if empty or not re.fullmatch(rb"[A-Z0-9]{3}", tag) or tag in objects:
            raise ValueError("Invalid, duplicate, or noncontiguous IFR directory entry")
        if offset < IFR_ROM_SIZE or offset + 8 > len(data):
            raise ValueError("Invalid offset %d for %r" % (offset, tag))
        size = struct.unpack_from("<H", data, offset + 5)[0]
        end = offset + size
        if data[offset:offset + 3] != tag or size < 8 or end > len(data):
            raise ValueError("Invalid object header/length for %r" % (tag,))
        if any(offset < stop and end > start for start, stop in spans):
            raise ValueError("Overlapping object %r" % (tag,))
        spans.append((offset, end))
        objects[tag] = data[offset:end]
    return objects


def een_is_enabled(een: bytes) -> bool:
    """Return True if EEN's first nonzero dword has odd parity (ECC enabled request)."""
    if len(een) != 112 or een[:8] != IFR_DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        return bool(word.bit_count() & 1)
    raise ValueError("EEN journal is exhausted")


def enable_een(een: bytes) -> bytes:
    """Clear one bit in the first nonzero EEN dword when parity is even, enabling ECC."""
    if len(een) != 112 or een[:8] != IFR_DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format; refusing to enable ECC")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        if word.bit_count() & 1:
            return een
        enabled = bytearray(een)
        struct.pack_into("<I", enabled, offset, word & (word - 1))
        out = bytes(enabled)
        if not een_is_enabled(out):
            raise ValueError("EEN journal post-toggle verification failed (not enabled); refusing to enable ECC")
        return out
    raise ValueError("EEN journal is exhausted; refusing to enable ECC")


def disable_een(een: bytes) -> bytes:
    """Clear one bit in the first nonzero EEN dword when parity is odd, disabling ECC."""
    if len(een) != 112 or een[:8] != IFR_DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format; refusing to disable ECC")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        if not (word.bit_count() & 1):
            return een
        disabled = bytearray(een)
        struct.pack_into("<I", disabled, offset, word & (word - 1))
        out = bytes(disabled)
        if een_is_enabled(out):
            raise ValueError("EEN journal post-toggle verification failed (still enabled); refusing to disable ECC")
        return out
    raise ValueError("EEN journal is exhausted; refusing to disable ECC")


def patch_ifr(
    data: bytes,
    *,
    enable_ecc: bool = False,
    disable_ecc: bool = False,
    target_pci_did: int | None = None,
) -> tuple[bytes, list[str]]:
    """Preserve existing IFR objects byte-for-byte, append missing EEN/ECC, optionally toggle ECC and sync IMG pciDeviceId."""
    if enable_ecc and disable_ecc:
        raise ValueError("Cannot set both enable_ecc and disable_ecc")
    if target_pci_did is not None and target_pci_did not in INFOROM_SUPPORTED_DEVICES:
        raise ValueError("Unsupported target_pci_did %#06x for IFR IMG sync" % target_pci_did)
    objects = parse_ifr(data)
    orig_objects = dict(objects)
    missing = [tag for tag in (b"EEN", b"ECC") if tag not in objects]
    changes: list[str] = [tag.decode("ascii") for tag in missing]
    if missing and data[8:10] != bytes(2):
        raise ValueError("Unvalidated nonzero ROM totalDataSize; refusing to modify")
    if len(objects) - 1 + len(missing) > len(IFR_DIRECTORY):
        raise ValueError("No room in IFR directory for missing objects")
    patched = bytearray(data)
    for tag in missing:
        offset = len(patched)
        if offset > 0xFFFF or offset + len(IFR_DEFAULTS[tag]) > IFR_MAX_SIZE:
            raise ValueError("Patched IFR exceeds native directory/file limits")
        slot = 14 + 5 * (len(objects) - 1)
        patched[slot:slot + 5] = struct.pack("<3sH", tag, offset)
        patched.extend(IFR_DEFAULTS[tag])
        objects[tag] = IFR_DEFAULTS[tag]
    img_updated = False
    if target_pci_did is not None and b"IMG" in objects:
        img = bytearray(objects[b"IMG"])
        if len(img) != 64 or img[:8] != b"IMG\x01\x00\x40\x00\x00":
            raise ValueError("Unvalidated IMG object format; refusing to update IMG.pciDeviceId")
        cur_did, cur_vid = struct.unpack_from("<HH", img, 24)
        if cur_did not in (0x20C2, 0x20B5, 0x2082, 0x20F1) or cur_vid != 0x10DE:
            raise ValueError(
                "Unvalidated IMG PCI ID fields at +24/+26 (did=%#06x vid=%#06x); refusing to update IMG.pciDeviceId"
                % (cur_did, cur_vid)
            )
        if cur_did != target_pci_did:
            struct.pack_into("<H", img, 24, target_pci_did)
            # Preserve existing IMG subsystem ID (0x1557 on 10GB -> 0x20F1 matches lab-proven Pass-1 IFR byte-for-byte).
            img_off = next(
                struct.unpack_from("<H", patched, slot + 3)[0]
                for slot in IFR_DIRECTORY if patched[slot:slot + 3] == b"IMG"
            )
            patched[img_off:img_off + len(img)] = img
            objects[b"IMG"] = bytes(img)
            img_updated = True
            changes.append("IMG(did->0x%04x)" % target_pci_did)
    een_updated = False
    if enable_ecc:
        een = enable_een(objects[b"EEN"])
        if een != objects[b"EEN"]:
            offset = next(
                struct.unpack_from("<H", patched, slot + 3)[0]
                for slot in IFR_DIRECTORY if patched[slot:slot + 3] == b"EEN"
            )
            patched[offset:offset + len(een)] = een
            objects[b"EEN"] = een
            een_updated = True
    elif disable_ecc:
        een = disable_een(objects[b"EEN"])
        if een != objects[b"EEN"]:
            offset = next(
                struct.unpack_from("<H", patched, slot + 3)[0]
                for slot in IFR_DIRECTORY if patched[slot:slot + 3] == b"EEN"
            )
            patched[offset:offset + len(een)] = een
            objects[b"EEN"] = een
            een_updated = True
            changes.append("EEN(disabled)")
    result = bytes(patched)
    verified = parse_ifr(result)
    for tag, obj in orig_objects.items():
        if tag == b"ROM":
            continue
        if tag == b"EEN" and (enable_ecc or een_updated):
            continue
        if tag == b"IMG" and img_updated:
            continue
        if verified.get(tag) != obj:
            raise ValueError("Internal error: patch altered existing object %r" % (tag,))
    for tag, obj in objects.items():
        if tag != b"ROM" and verified.get(tag) != obj:
            raise ValueError("Internal error: patched object %r failed round-trip check" % (tag,))
    if enable_ecc and not een_is_enabled(verified[b"EEN"]):
        raise ValueError("Internal error: patched EEN did not verify as enabled")
    if disable_ecc and een_is_enabled(verified[b"EEN"]):
        raise ValueError("Internal error: patched EEN did not verify as disabled")
    return result, changes


# ------------------------------------------------------------------ Check 5: Stock backup manifest verification

def die_id_sha256_from_rows(words: list[int]) -> str:
    """Hash canonical die-ID fuse rows 8..15 (8 x 32-bit words) -> 64 lowercase hex digest."""
    if not isinstance(words, (list, tuple)) or len(words) != 8:
        raise ValueError("die-ID requires exactly 8 fuse words (rows 8..15)")
    clean: list[int] = []
    for i, w in enumerate(words):
        if isinstance(w, bool):
            raise ValueError("die-ID row %d is invalid" % (8 + i))
        val = int(w, 0) if isinstance(w, str) else int(w)
        if not (0 <= val <= 0xFFFFFFFF):
            raise ValueError("die-ID row %d out of 32-bit range" % (8 + i))
        if val == 0xFFFFFFFF:
            raise ValueError("die-ID row %d is poisoned (0xffffffff)" % (8 + i))
        clean.append(val)
    if all(v == 0 for v in clean):
        raise ValueError("die-ID rows 8..15 are all zero")
    material = ",".join("%08x" % v for v in clean).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def die_id_sha256_from_snapshot(snap_or_path) -> str:
    """Extract canonical 64-hex die_id_sha256 from a snapshot dict or JSON path."""
    if not snap_or_path:
        return ""
    if isinstance(snap_or_path, (str, os.PathLike)):
        p = Path(snap_or_path)
        if not p.is_file():
            raise ValueError("snapshot file not found: %s" % p)
        obj = json.loads(p.read_text(encoding="utf-8"))
    elif isinstance(snap_or_path, dict):
        obj = snap_or_path
    else:
        raise ValueError("invalid snapshot object")
    if not isinstance(obj, dict):
        raise ValueError("snapshot JSON must be an object")
    rows = obj.get("rows")
    if rows is None and isinstance(obj.get("ff_rows"), dict):
        rows = obj["ff_rows"]
    if isinstance(rows, list) and len(rows) >= 16:
        words = [rows[i] for i in range(8, 16)]
    elif isinstance(rows, dict):
        words = []
        for i in range(8, 16):
            if i in rows:
                words.append(rows[i])
            elif str(i) in rows:
                words.append(rows[str(i)])
            else:
                raise ValueError("snapshot missing die-ID fuse row %d" % i)
    else:
        raise ValueError("snapshot missing fuse rows 8..15")
    return die_id_sha256_from_rows(words)


def read_live_die_id_sha256(bdf: str, *, _locked: bool = False) -> str:
    """Read live die-ID fuse rows 8..15 via BAR0 under cardlock if memory decode is enabled; returns '' if decode is off.

    Uses cardlock/vfi_common/vfi_snap when already available on PYTHONPATH, and falls
    back to self-contained stdlib BAR0 reads on freshly staged benches where only cimp_a100.py is present.
    """
    norm = normalize_bdf(bdf)
    # Never insert parent/wildcard burn-* directories at sys.path[0] (would shadow stdlib or pick stale pins).
    # Use already-configured PYTHONPATH when present, otherwise fall back to the strict stdlib BAR0 reader below.
    try:
        import cardlock
        import vfi_common as vc
        import vfi_snap as vs
        has_vfi = True
    except (ImportError, SystemExit):
        has_vfi = False

    if has_vfi:
        lock_fd = None if _locked else cardlock.take(cardlock.LOCK_PATH)
        try:
            cmd = vc.cfg_dword(norm, 4) & 0xFFFF
            if not (cmd & 2):
                return ""
            with vc.Bar0(norm) as bar:
                mv32 = memoryview(bar.mm).cast("I")
                try:
                    gate = vs.Gate(mv32, allow_rows=True)
                    if not vs.ctrl_idle(gate.rd(vs.CTRL)):
                        raise RuntimeError("fuse controller is not idle before live die-ID read")
                    got = vs.read_fuse_rows(
                        gate.rd, gate.wr, lambda: vs.ctrl_idle(gate.rd(vs.CTRL)), vs.DIE_ID_ROWS, stop=gate.stop,
                    )
                finally:
                    mv32.release()
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
        words = [got[r] for r in range(8, 16)]
        return die_id_sha256_from_rows(words)

    # Self-contained stdlib fallback for freshly staged benches without cardlock/vfi_snap on PYTHONPATH.
    lock_cm = contextmanager(lambda: (yield))() if _locked else _cardlock_flock()
    with lock_cm:
        dev_dir = Path(_PCI_SYSFS_DEVICES_ROOT) / norm
        cfg_p = dev_dir / "config"
        if cfg_p.is_file():
            with cfg_p.open("rb") as fh:
                hdr = fh.read(6)
            if len(hdr) >= 6:
                cfg_vid, _cfg_did, cfg_cmd = struct.unpack_from("<HHH", hdr, 0)
                if cfg_vid == 0xFFFF or cfg_cmd == 0xFFFF:
                    raise RuntimeError("PCIe link to %s is down (config reads 0xFFFF)" % norm)
                if (cfg_cmd & 0x2) == 0:
                    return ""
        res0 = dev_dir / "resource0"
        if not res0.exists():
            raise RuntimeError("BAR0 resource0 missing for %s" % norm)
        fd = os.open(str(res0), os.O_RDWR | os.O_SYNC)
        mm = None
        try:
            mm = mmap.mmap(fd, _BAR0_SPAN_A100, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)

            def _rd_raw(off: int) -> int:
                return struct.unpack_from("<I", mm, off)[0]

            def _rd_chk(off: int) -> int:
                v = _rd_raw(off)
                if _is_bar0_poison(v):
                    raise RuntimeError("BAR0 poisoned read at 0x%06x: 0x%08x" % (off, v))
                return v

            def _wr(off: int, val: int) -> None:
                struct.pack_into("<I", mm, off, val & 0xFFFFFFFF)

            def _idle() -> bool:
                c = _rd_chk(_REG_FUSECTRL)
                return ((c >> 16) & 0x1F) == 4 and (c & 3) == 0

            def _wait_idle() -> None:
                dl = time.monotonic() + 0.25
                while not _idle():
                    if time.monotonic() >= dl:
                        raise RuntimeError("fuse controller timed out waiting for idle during live die-ID read")
                    time.sleep(0.001)

            _wait_idle()
            dc = _rd_chk(_REG_DEBUGCTRL)
            if dc != 0:
                raise RuntimeError("DEBUGCTRL=0x%08x != 0 before live die-ID read" % dc)
            orig_addr = _rd_raw(_REG_FUSEADDR)
            words = []
            try:
                for row in range(8, 16):
                    _wait_idle()
                    _wr(_REG_FUSEADDR, row)
                    if _rd_chk(_REG_FUSEADDR) != row:
                        raise RuntimeError("FUSEADDR failed to latch row %d" % row)
                    _wr(_REG_FUSECTRL, 0x1)
                    _wait_idle()
                    words.append(_rd_raw(_REG_FUSERDATA))
            finally:
                try:
                    if 0 <= orig_addr < 512 and _idle():
                        _wr(_REG_FUSEADDR, orig_addr)
                except Exception:
                    pass
        finally:
            if mm is not None:
                mm.close()
            os.close(fd)
        return die_id_sha256_from_rows(words)


def create_backup_manifest(backup_dir: str | Path, rom_name: str, ifr_name: str,
                           *, card: str = "", bdf: str = "", pci_did: str = "",
                           die_id_sha256: str = "") -> Path:
    bdir = Path(backup_dir)
    rom_p = bdir / os.path.basename(rom_name)
    ifr_p = bdir / os.path.basename(ifr_name)
    if not rom_p.is_file():
        raise ValueError("stock ROM missing: %s" % rom_p)
    if not ifr_p.is_file():
        raise ValueError("stock IFR missing: %s" % ifr_p)
    rom_raw = rom_p.read_bytes()
    ifr_raw = ifr_p.read_bytes()
    if len(rom_raw) < MIN_STOCK_ROM_BYTES:
        raise ValueError("stock ROM %s is smaller than 256 KiB (%d bytes)" % (rom_p.name, len(rom_raw)))
    parse_ifr(ifr_raw)
    did_clean = (die_id_sha256 or "").strip().lower()
    if did_clean and not _SHA256_RE.fullmatch(did_clean):
        raise ValueError("invalid die_id_sha256 for backup manifest")
    manifest = {
        "schema": "cimp-a100-backup-v1",
        "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "card": card,
        "bdf": bdf,
        "pci_did": pci_did,
        "files": {
            "stock_rom": {"filename": rom_p.name, "sha256": sha256_bytes(rom_raw), "bytes": len(rom_raw)},
            "stock_ifr": {"filename": ifr_p.name, "sha256": sha256_bytes(ifr_raw), "bytes": len(ifr_raw)},
        },
    }
    if did_clean:
        manifest["die_id_sha256"] = did_clean
    mpath = bdir / "manifest.json"
    write_private_file(mpath, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                       mode=0o600, overwrite=True)
    return mpath


def verify_backup_dir(backup_dir: str | Path, *, card: str = "", expected_die_id_sha256: str = "") -> dict:
    bdir = Path(backup_dir)
    if not bdir.is_dir():
        return {"ok": False, "error": "backup directory does not exist: %s (run `cimp a100 backup` first)" % bdir}
    mpath = bdir / "manifest.json"
    if not mpath.is_file():
        return {"ok": False, "error": "backup manifest missing: %s (run `cimp a100 backup` first)" % mpath}
    try:
        m = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return {"ok": False, "error": "backup manifest unreadable (%s): %s" % (mpath, e)}
    if not isinstance(m, dict) or not isinstance(m.get("files"), dict):
        return {"ok": False, "error": "backup manifest has invalid shape"}
    if card and m.get("card") and m["card"] != card:
        return {"ok": False, "error": "backup manifest card %r does not match target card %r" % (m["card"], card)}
    got_did = str(m.get("die_id_sha256") or "").strip().lower()
    if got_did and not _SHA256_RE.fullmatch(got_did):
        return {"ok": False, "error": "backup manifest has invalid die_id_sha256"}
    want_did = (expected_die_id_sha256 or "").strip().lower()
    if want_did:
        if not _SHA256_RE.fullmatch(want_did):
            return {"ok": False, "error": "expected_die_id_sha256 is invalid"}
        if not got_did:
            return {"ok": False, "error": "backup manifest is missing die_id_sha256; bind backup to this GPU die ID (rows 8..15) before proceeding"}
        if got_did != want_did:
            return {"ok": False, "error": "backup manifest die_id_sha256 (%s...) does not match target GPU (%s...); refusing another card's backup" % (got_did[:12], want_did[:12])}
    files = m["files"]
    out_files = {}
    for key, ext in (("stock_rom", ".rom"), ("stock_ifr", ".ifr")):
        entry = files.get(key)
        if not isinstance(entry, dict):
            return {"ok": False, "error": "backup manifest missing %s entry" % key}
        fname = entry.get("filename")
        want_sha = str(entry.get("sha256") or "").lower()
        if not isinstance(fname, str) or not fname or os.path.basename(fname) != fname or not fname.lower().endswith(ext):
            return {"ok": False, "error": "backup manifest %s has invalid filename %r (want *%s)" % (key, fname, ext)}
        if not _SHA256_RE.fullmatch(want_sha):
            return {"ok": False, "error": "backup manifest %s has invalid sha256" % key}
        fpath = bdir / fname
        if not fpath.is_file():
            return {"ok": False, "error": "backup file missing: %s" % fpath}
        raw = fpath.read_bytes()
        got_sha = sha256_bytes(raw)
        if got_sha != want_sha:
            return {"ok": False, "error": "backup %s SHA-256 mismatch (%s != %s)" % (fname, got_sha[:12], want_sha[:12])}
        if key == "stock_rom" and len(raw) < MIN_STOCK_ROM_BYTES:
            return {"ok": False, "error": "stock ROM backup %s is too small (%d bytes)" % (fname, len(raw))}
        if key == "stock_ifr":
            try:
                parse_ifr(raw)
            except ValueError as e:
                return {"ok": False, "error": "stock IFR backup %s failed ROM v1.2 parse: %s" % (fname, e)}
        out_files[key] = {"path": str(fpath), "sha256": got_sha, "bytes": len(raw)}
    return {"ok": True, "manifest": str(mpath), "files": out_files, "card": m.get("card", ""), "die_id_sha256": got_did}


# ------------------------------------------------------------------ Unified Preflight Gate

def run_preflight(
    *,
    bdf: str = "",
    flasher: str = "",
    rom: str = "",
    backup_dir: str = "",
    card: str = "",
    expected_die_id_sha256: str = "",
    iomem_text: str | None = None,
    lspci_vv_text: str | None = None,
    modules_text: str | None = None,
    sys_module_nvidia: bool | None = None,
    bound_driver: str | None = None,
    class_hex: str | None = None,
    list_output: str | None = None,
    version_output: str | None = None,
    check_list: bool = False,
) -> dict:
    """Run all 5 A100 rebrand preflight checks. Returns {ok, checks, errors}."""
    checks: list[dict] = []
    errors: list[str] = []

    def add(name: str, ok: bool, detail: str, extra: dict | None = None):
        rec = {"name": name, "ok": ok, "detail": detail}
        if extra:
            rec["meta"] = extra
        checks.append(rec)
        if not ok:
            errors.append("%s: %s" % (name, detail))

    norm_bdf = ""
    if bdf:
        try:
            norm_bdf = normalize_bdf(bdf)
        except ValueError as e:
            add("bdf", False, str(e))

    # 1. Host 64-bit MMIO window (>=128 GiB) + Physical Resizable BAR
    if iomem_text is None:
        try:
            iomem_text = Path("/proc/iomem").read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            iomem_text = ""
            add("mmio_rebar", False, "cannot read /proc/iomem: %s" % e)
    if lspci_vv_text is None and norm_bdf:
        try:
            r = subprocess.run(["lspci", "-vv", "-s", norm_bdf], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=15)
            lspci_vv_text = r.stdout or ""
        except (OSError, subprocess.SubprocessError) as e:
            lspci_vv_text = ""
            add("mmio_rebar", False, "lspci -vv -s %s failed: %s" % (norm_bdf, e))
    if not any(c["name"] == "mmio_rebar" for c in checks):
        ok_mmio, mmio_msg, mmio_meta = check_mmio_and_rebar(iomem_text or "", lspci_vv_text or "")
        add("mmio_rebar", ok_mmio, mmio_msg, mmio_meta)

    # 2. Driverless + headless PCI class 0x0302
    remote_probe = modules_text is not None
    if modules_text is None:
        try:
            modules_text = Path("/proc/modules").read_text(encoding="utf-8", errors="replace")
        except OSError:
            modules_text = ""
    if sys_module_nvidia is None:
        sys_module_nvidia = False if remote_probe else Path("/sys/module/nvidia").exists()
    if bound_driver is None and norm_bdf and not remote_probe:
        drv_link = Path(_PCI_SYSFS_DEVICES_ROOT) / norm_bdf / "driver"
        bound_driver = drv_link.resolve().name if drv_link.is_symlink() else None
    ok_drv, drv_msg = check_driverless(modules_text, sys_module_nvidia=bool(sys_module_nvidia), bound_driver=bound_driver)
    if class_hex is None and norm_bdf and not remote_probe:
        cls_p = Path(_PCI_SYSFS_DEVICES_ROOT) / norm_bdf / "class"
        try:
            class_hex = cls_p.read_text(encoding="utf-8").strip()
        except OSError:
            class_hex = ""
    ok_cls, cls_msg = check_pci_class_headless(class_hex or "")
    add("driverless_headless", ok_drv and ok_cls,
        "; ".join(x for x in (drv_msg, cls_msg) if x))

    # 3. Flasher Linux x86-64 ELF64 binary (+ optional --list detection)
    if not flasher:
        add("flasher", False, "no nvflashk/nvflash binary specified (--flasher)")
    else:
        ok_elf, elf_msg = verify_flasher_elf(flasher, require_exec=(version_output is None or check_list))
        if not ok_elf:
            add("flasher", False, elf_msg)
        elif check_list or list_output is not None:
            if not norm_bdf:
                add("flasher", False, "target --bdf required for flasher --list check")
            else:
                ok_lst, lst_msg = check_flasher_list(flasher, norm_bdf, list_output=list_output)
                add("flasher", ok_lst, "%s; %s" % (elf_msg, lst_msg))
        else:
            add("flasher", True, elf_msg)

    # 4. Target ROM offline --version check
    if not rom:
        add("target_rom", False, "no target A100 SPI ROM specified (--rom)")
    else:
        rom_res = verify_target_rom(flasher, rom, version_output=version_output)
        if rom_res["ok"]:
            add("target_rom", True,
                "Device ID=%s Version=%s License Placeholder=%s (sha256 %s)"
                % (rom_res["device_id"], rom_res["version"], rom_res["license_placeholder"], rom_res["sha256"][:12]),
                rom_res)
        else:
            add("target_rom", False, rom_res["error"])

    # 5. Stock CMP .rom + .ifr backup manifest check
    if not backup_dir:
        add("backups", False, "no stock backup directory specified (--backup-dir; run `cimp a100 backup` first)")
    else:
        bk = verify_backup_dir(backup_dir, card=card, expected_die_id_sha256=expected_die_id_sha256)
        if bk["ok"]:
            did_note = (", die_id %s" % bk["die_id_sha256"][:12]) if bk.get("die_id_sha256") else ""
            add("backups", True,
                "manifest verified: stock .rom (%s) + stock .ifr (%s)%s"
                % (bk["files"]["stock_rom"]["sha256"][:12], bk["files"]["stock_ifr"]["sha256"][:12], did_note),
                bk)
        else:
            add("backups", False, bk["error"])

    return {"ok": len(errors) == 0, "checks": checks, "errors": errors}


# ------------------------------------------------------------------ OC Payload inspection & modprobe snippet

def inspect_oc_payload(payload_path: str | Path, spi_rom_path: str | Path | None = None,
                       *, firmware_name: str = "a100_oc.payload.bin") -> dict:
    pp = Path(payload_path)
    if not pp.is_file():
        return {"ok": False, "error": "OC payload file not found: %s" % pp}
    payload = pp.read_bytes()
    if len(payload) < 0x1000:
        return {"ok": False, "error": "OC payload %s is too small (%d bytes)" % (pp.name, len(payload))}
    if payload[:4] == b"NVGI":
        return {"ok": False, "error": "%s starts with NVGI (full SPI image, not a 0x55AA runtime OC payload)" % pp.name}
    if payload[:2] != b"\x55\xaa":
        return {"ok": False, "error": "%s does not start with 0x55AA option ROM signature (got %s)" % (pp.name, payload[:4].hex())}

    result: dict = {
        "ok": True,
        "payload": str(pp),
        "bytes": len(payload),
        "sha256": sha256_bytes(payload),
        "spi_flash_allowed": False,
        "spi_refusal": "NEVER flash a 0x55AA OC payload to SPI flash; load it via driver VBIOS override only.",
    }
    if len(payload) >= OC_OFFSET_LIMITS_POS + 4:
        min_off, max_off = struct.unpack_from("<hh", payload, OC_OFFSET_LIMITS_POS)
        result["clock_offset_limits_mhz"] = {"min": min_off, "max": max_off}

    if spi_rom_path:
        sp = Path(spi_rom_path)
        if not sp.is_file():
            return {"ok": False, "error": "full SPI ROM not found: %s" % sp}
        full = sp.read_bytes()
        if full[:4] != b"NVGI":
            return {"ok": False, "error": "SPI ROM %s does not start with NVGI header" % sp.name}
        end = SPI_PAYLOAD_OFFSET + len(payload)
        if end > len(full):
            return {"ok": False, "error": "SPI ROM %s (%d bytes) is shorter than 0x%x + payload (%d bytes)"
                    % (sp.name, len(full), SPI_PAYLOAD_OFFSET, len(payload))}
        base_slice = full[SPI_PAYLOAD_OFFSET:end]
        if base_slice[:2] != b"\x55\xaa":
            return {"ok": False, "error": "SPI ROM slice at 0x%x does not start with 0x55AA" % SPI_PAYLOAD_OFFSET}
        diffs = [
            {"offset": "0x%06x" % i, "spi": "0x%02x" % base_slice[i], "oc": "0x%02x" % payload[i]}
            for i in range(len(payload)) if base_slice[i] != payload[i]
        ]
        result["spi_rom"] = str(sp)
        result["spi_rom_sha256"] = sha256_bytes(full)
        result["spi_slice_offset"] = "0x%x" % SPI_PAYLOAD_OFFSET
        result["diff_count"] = len(diffs)
        result["diffs"] = diffs
        diff_offsets = {int(d["offset"], 16) for d in diffs}
        has_offset_patch = all((OC_OFFSET_LIMITS_POS + k) in diff_offsets for k in range(4))
        has_boost_patch = any(0x03EB00 <= o <= 0x03ED00 for o in diff_offsets)
        result["expected_patch_verified"] = bool(diffs) and has_offset_patch and has_boost_patch
        if not result["expected_patch_verified"]:
            result["ok"] = False
            result["error"] = (
                "OC payload diff vs full SPI slice at 0x5e00 did not match expected boost + clock-offset patch bytes "
                "(diff_count=%d, offset_patch=%s, boost_patch=%s)" % (len(diffs), has_offset_patch, has_boost_patch)
            )
            return result

    fw_dst = "/lib/firmware/nvidia/%s" % os.path.basename(firmware_name)
    modprobe_path = "/etc/modprobe.d/nvidia-vbios-override.conf"
    snippet = "\n".join([
        "# Install runtime A100 OC VBIOS payload (DO NOT flash this file to SPI!)",
        "sudo install -d -m 0755 /lib/firmware/nvidia",
        "sudo install -m 0644 %s %s" % (shlex.quote(str(pp)), shlex.quote(fw_dst)),
        "cat <<'CONF' | sudo tee %s" % modprobe_path,
        "# Runtime VBIOS override for A100 80GB PCIe (10de:20b5)",
        "options nvidia NVreg_EnableGpuFirmware=1",
        "options nvidia NVreg_RegistryDwords=\"RmVbiosOverride=%s\"" % os.path.basename(firmware_name),
        "CONF",
        "# Then update initramfs if nvidia loads early and reload nvidia module.",
    ])
    result["install_snippet"] = snippet
    result["firmware_target"] = fw_dst
    result["modprobe_conf"] = modprobe_path
    return result


# ------------------------------------------------------------------ Live NVFlash wrappers (backup / flash / patch-inforom)

_UNINTERRUPTED_SIGNALS = tuple(
    getattr(signal, name)
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGTSTP")
    if hasattr(signal, name)
)


@contextmanager
def _uninterrupted_write():
    prev = {sig: signal.signal(sig, signal.SIG_IGN) for sig in _UNINTERRUPTED_SIGNALS}
    try:
        yield
    finally:
        for sig, h in prev.items():
            signal.signal(sig, h)


def _run_nvflash(executable: str, bdf: str, log: Path, *arguments: str | Path) -> int:
    cmd = [executable, "--pcisegbus", bdf, "--auto", "--noconfirm", *map(str, arguments)]
    with log.open("a", encoding="utf-8") as output:
        output.write("\n$ " + shlex.join(cmd) + "\n")
        output.flush()
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, check=False)
        output.flush()
        os.fsync(output.fileno())
    return r.returncode


def _check_live_device(bdf: str, allowed_devices=ALLOWED_PCI_DEVICES) -> dict:
    norm = normalize_bdf(bdf)
    dev_dir = Path(_PCI_SYSFS_DEVICES_ROOT) / norm
    if not dev_dir.is_dir():
        raise ValueError("PCI device %s not found in sysfs" % norm)
    cfg_p = dev_dir / "config"
    if cfg_p.is_file():
        try:
            with cfg_p.open("rb") as fh:
                hdr = fh.read(6)
            if len(hdr) >= 6:
                cfg_vid, _cfg_did, cfg_cmd = struct.unpack_from("<HHH", hdr, 0)
                if cfg_vid == 0xFFFF or cfg_cmd == 0xFFFF:
                    raise ValueError(
                        "PCIe link to %s is down (config reads 0xFFFF, likely after a crashed glitch shot); "
                        "run Stage 7 [C] Cold Cycle first" % norm
                    )
        except OSError:
            pass
    vendor = int((dev_dir / "vendor").read_text(encoding="utf-8"), 16)
    chip = int((dev_dir / "device").read_text(encoding="utf-8"), 16)
    if vendor != 0x10DE or chip not in allowed_devices:
        raise ValueError("Unsupported device %04x:%04x (allowed: %s)"
                         % (vendor, chip, ", ".join("10de:%04x" % d for d in allowed_devices)))
    drv_link = dev_dir / "driver"
    bound = drv_link.resolve().name if drv_link.is_symlink() else None
    mods = Path("/proc/modules").read_text(encoding="utf-8", errors="replace") if Path("/proc/modules").exists() else ""
    ok_d, msg_d = check_driverless(mods, sys_module_nvidia=Path("/sys/module/nvidia").exists(), bound_driver=bound)
    if not ok_d:
        raise ValueError(msg_d)
    return {
        "bdf": norm,
        "vendor": "0x%04x" % vendor,
        "device": "0x%04x" % chip,
        "subsystem_vendor": (dev_dir / "subsystem_vendor").read_text(encoding="utf-8").strip(),
        "subsystem_device": (dev_dir / "subsystem_device").read_text(encoding="utf-8").strip(),
    }


def _cmd_preflight(a, cimp_mod=None, profile: str = "default") -> int:
    eff_cfg, card_cfg = {}, {}
    if cimp_mod is not None:
        try:
            eff_cfg, _src, cards_map = cimp_mod.resolve(profile)
            if a.card:
                card_cfg = dict(cards_map.get(a.card, {}))
                if not getattr(a, "bdf", "") and card_cfg.get("bdf"):
                    a.bdf = str(card_cfg["bdf"]).strip()
        except Exception:
            pass
    rp = resolve_a100_paths(
        profile, a.card or "",
        flasher=a.flasher or "", rom=a.rom or "", backup_dir=a.backup_dir or "",
        card_cfg=card_cfg, eff=eff_cfg,
    )
    a.flasher = rp["flasher"]
    a.rom = rp["rom"]
    a.backup_dir = rp["backup_dir"]
    iomem_text = Path(a.iomem_file).read_text(encoding="utf-8", errors="replace") if a.iomem_file else None
    lspci_text = Path(a.lspci_file).read_text(encoding="utf-8", errors="replace") if a.lspci_file else None
    mods_text = Path(a.modules_file).read_text(encoding="utf-8", errors="replace") if a.modules_file else None
    list_text = Path(a.list_file).read_text(encoding="utf-8", errors="replace") if a.list_file else None
    cls_text = a.class_hex or None
    bound_drv = "" if a.modules_file else None
    sys_nv = False if a.modules_file else None
    if (cimp_mod is not None and not getattr(a, "local", False)
            and iomem_text is None and lspci_text is None and mods_text is None
            and cls_text is None and (a.bdf or "")):
        eff, _src, cards = cimp_mod.resolve(profile)
        bhost = (eff.get("bench_host") or "").strip()
        if bhost and bhost not in ("127.0.0.1", "localhost", "::1"):
            import cimp_burn as cb
            _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
            tel = cb._probe_bench_a100_telemetry(cimp_mod, env, batch, a.bdf)
            if not tel.get("ok"):
                msg = "remote bench A100 telemetry probe failed on %s (rc=%s%s)" % (
                    bhost, tel.get("returncode"),
                    (": " + tel["stderr"]) if tel.get("stderr") else "",
                )
                if a.json:
                    print(json.dumps({"ok": False, "errors": [msg], "checks": []}, indent=2, sort_keys=True))
                else:
                    print("REFUSED: %s" % msg, file=sys.stderr)
                return 1
            iomem_text = tel["iomem_text"]
            lspci_text = tel["lspci_vv_text"]
            mods_text = tel["modules_text"]
            cls_text = tel["pci_class_text"]
            bound_drv = tel.get("bound_driver", "")
            sys_nv = bool(tel.get("sys_module_nvidia", False))
    exp_did = ""
    if getattr(a, "snapshot", ""):
        try:
            exp_did = die_id_sha256_from_snapshot(a.snapshot)
        except ValueError as e:
            msg = "invalid --snapshot for die-ID verification: %s" % e
            if a.json:
                print(json.dumps({"ok": False, "errors": [msg], "checks": []}, indent=2, sort_keys=True))
            else:
                print("REFUSED: %s" % msg, file=sys.stderr)
            return 1
    res = run_preflight(
        bdf=a.bdf or "",
        flasher=a.flasher or "",
        rom=a.rom or "",
        backup_dir=a.backup_dir or "",
        card=a.card or "",
        expected_die_id_sha256=exp_did,
        iomem_text=iomem_text,
        lspci_vv_text=lspci_text,
        modules_text=mods_text,
        sys_module_nvidia=sys_nv,
        bound_driver=bound_drv,
        class_hex=cls_text,
        list_output=list_text,
        check_list=bool(a.check_list),
    )
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        for c in res["checks"]:
            tag = "PASS" if c["ok"] else "FAIL"
            print("  %-4s  %-20s  %s" % (tag, c["name"], c["detail"]))
        print("A100 preflight: %s" % ("PASS" if res["ok"] else "REFUSED (%d failure(s))" % len(res["errors"])))
    return 0 if res["ok"] else 1


def _cmd_backup(a, profile: str = "default") -> int:
    rp = resolve_a100_paths(profile, a.card or "", nvflash=(a.flasher if a.flasher != "nvflash" else ""), backup_dir=a.backup_dir or "")
    if a.flasher == "nvflash" and rp["nvflash"]:
        a.flasher = rp["nvflash"]
    if not a.backup_dir:
        a.backup_dir = str(default_backup_dir(profile, a.card or "card"))
    ok_elf, elf_msg = verify_flasher_elf(a.flasher, require_exec=True)
    if not ok_elf:
        print("REFUSED: %s" % elf_msg, file=sys.stderr)
        return 1
    bdir = Path(os.path.abspath(os.path.expanduser(a.backup_dir)))
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "-", a.card or "card").strip("-") or "card"
    rom_path = bdir / ("%s-stock.rom" % prefix)
    ifr_path = bdir / ("%s-stock.ifr" % prefix)
    log_path = bdir / ("%s-backup.log" % prefix)
    snap_did = ""
    if getattr(a, "snapshot", ""):
        try:
            snap_did = die_id_sha256_from_snapshot(a.snapshot)
        except ValueError as e:
            print("REFUSED: invalid --snapshot for backup die-ID binding: %s" % e, file=sys.stderr)
            return 1
    try:
        with _cardlock_flock():
            if rom_path.exists() or ifr_path.exists():
                print("REFUSED: backup file(s) already exist in %s; use a fresh backup directory" % bdir, file=sys.stderr)
                return 1
            ident = _check_live_device(a.bdf, ALLOWED_PCI_DEVICES)
            bdir.mkdir(parents=True, exist_ok=True)
            os.chmod(str(bdir), 0o700)
            try:
                rc_rom = _run_nvflash(a.flasher, ident["bdf"], log_path, "--save", rom_path)
            except OSError as e:
                print("REFUSED: nvflash --save .rom exec failed (%s)" % e, file=sys.stderr)
                return 1
            if rc_rom != 0 or not rom_path.is_file():
                print("REFUSED: nvflash --save .rom failed; see %s" % log_path, file=sys.stderr)
                return 1
            os.chmod(str(rom_path), 0o600)
            try:
                rc_ifr = _run_nvflash(a.flasher, ident["bdf"], log_path, "--save", ifr_path)
            except OSError as e:
                print("REFUSED: nvflash --save .ifr exec failed (%s)" % e, file=sys.stderr)
                return 1
            if rc_ifr != 0 or not ifr_path.is_file():
                print("REFUSED: nvflash --save .ifr failed; see %s" % log_path, file=sys.stderr)
                return 1
            os.chmod(str(ifr_path), 0o600)
            try:
                live_did = read_live_die_id_sha256(ident["bdf"], _locked=True)
            except Exception as e:
                print("REFUSED: live die-ID read failed (%s); refusing to skip live card identity check" % e, file=sys.stderr)
                return 1
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    if snap_did and live_did and snap_did != live_did:
        print("REFUSED: --snapshot die_id_sha256 (%s...) does not match live GPU (%s...)" % (snap_did[:12], live_did[:12]), file=sys.stderr)
        return 1
    bound_did = live_did or snap_did
    if not bound_did:
        print("REFUSED: backup requires die-ID rows 8..15 (enable BAR0 memory decode or pass --snapshot <cold-snap.json>)", file=sys.stderr)
        return 1
    try:
        mpath = create_backup_manifest(bdir, rom_path.name, ifr_path.name,
                                       card=a.card or "", bdf=ident["bdf"], pci_did=ident["device"],
                                       die_id_sha256=bound_did)
    except ValueError as e:
        print("REFUSED: backup validation failed: %s" % e, file=sys.stderr)
        return 1
    print("Stock backups saved (0600): %s, %s" % (rom_path, ifr_path))
    print("SHA-256 manifest written: %s" % mpath)
    return 0


def _cmd_flash_vbios(a, profile: str = "default", *, _locked: bool = False) -> int:
    rp = resolve_a100_paths(profile, a.card or "", flasher=a.flasher or "", rom=a.rom or "", backup_dir=a.backup_dir or "")
    a.flasher = rp["flasher"]
    a.rom = rp["rom"]
    a.backup_dir = rp["backup_dir"]
    override_flags = [
        flag for flag, val in (
            ("--iomem-file", a.iomem_file),
            ("--lspci-file", a.lspci_file),
            ("--modules-file", a.modules_file),
            ("--class-hex", a.class_hex),
            ("--device-hex", getattr(a, "device_hex", "")),
        ) if val
    ]
    if override_flags and not a.dry_run:
        print("REFUSED: offline test override flag(s) (%s) are forbidden without --dry-run" % ", ".join(override_flags),
              file=sys.stderr)
        return 1
    iomem_text = Path(a.iomem_file).read_text(encoding="utf-8", errors="replace") if a.iomem_file else None
    lspci_text = Path(a.lspci_file).read_text(encoding="utf-8", errors="replace") if a.lspci_file else None
    mods_text = Path(a.modules_file).read_text(encoding="utf-8", errors="replace") if a.modules_file else None
    offline_mode = bool(a.modules_file)
    if offline_mode or _locked:
        return _cmd_flash_vbios_inner(a, iomem_text, lspci_text, mods_text, offline_mode)
    try:
        with _cardlock_flock():
            return _cmd_flash_vbios_inner(a, iomem_text, lspci_text, mods_text, offline_mode)
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1


def _cmd_flash_vbios_inner(a, iomem_text, lspci_text, mods_text, offline_mode: bool) -> int:
    # Require live PCI device 10de:20b5 before -6 (never flash A100 ROM onto an un-flipped 0x20C2 card).
    if offline_mode:
        if getattr(a, "device_hex", ""):
            try:
                dev_id = int(a.device_hex, 0)
            except ValueError:
                print("REFUSED: invalid --device-hex %r" % (a.device_hex,), file=sys.stderr)
                return 1
            if dev_id != 0x20B5:
                print("REFUSED: flash-vbios requires PCI device 10de:20b5 (A100), got 10de:%04x; burn a100_devid first" % dev_id, file=sys.stderr)
                return 1
    else:
        try:
            _check_live_device(a.bdf, allowed_devices=(0x20B5,))
        except ValueError as e:
            print("REFUSED: flash-vbios requires live PCI device 10de:20b5: %s" % e, file=sys.stderr)
            return 1
    snap_did = ""
    if getattr(a, "snapshot", ""):
        try:
            snap_did = die_id_sha256_from_snapshot(a.snapshot)
        except ValueError as e:
            print("REFUSED: invalid --snapshot for die-ID verification: %s" % e, file=sys.stderr)
            return 1
    live_did = ""
    if not offline_mode:
        try:
            live_did = read_live_die_id_sha256(a.bdf, _locked=True)
        except Exception as e:
            print("REFUSED: live die-ID read failed (%s); refusing to skip live card identity check" % e, file=sys.stderr)
            return 1
    if snap_did and live_did and snap_did != live_did:
        print("REFUSED: --snapshot die_id_sha256 (%s...) does not match live GPU (%s...)" % (snap_did[:12], live_did[:12]), file=sys.stderr)
        return 1
    exp_did = live_did or snap_did
    if not offline_mode and not exp_did:
        print("REFUSED: flash-vbios requires card die-ID verification against backup manifest (enable BAR0 memory decode or pass --snapshot <cold-snap.json>)", file=sys.stderr)
        return 1
    pf = run_preflight(
        bdf=a.bdf,
        flasher=a.flasher,
        rom=a.rom,
        backup_dir=a.backup_dir,
        card=a.card or "",
        expected_die_id_sha256=exp_did,
        iomem_text=iomem_text,
        lspci_vv_text=lspci_text,
        modules_text=mods_text,
        sys_module_nvidia=False if a.modules_file else None,
        bound_driver="" if a.modules_file else None,
        class_hex=a.class_hex or None,
        check_list=not a.dry_run,
    )
    if not pf["ok"]:
        for err in pf["errors"]:
            print("REFUSED: %s" % err, file=sys.stderr)
        return 1
    norm_bdf = normalize_bdf(a.bdf)
    cmd_prot = [a.flasher, "--pcisegbus", norm_bdf, "--auto", "--noconfirm", "--protectoff"]
    cmd_flash = [a.flasher, "--pcisegbus", norm_bdf, "--auto", "--noconfirm", "-6", a.rom]
    if a.dry_run:
        print("DRY RUN OK (preflight + ROM --version passed):")
        print("  1. " + shlex.join(cmd_prot))
        print("  2. " + shlex.join(cmd_flash))
        return 0
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("REFUSED: flash-vbios requires an interactive TTY confirmation", file=sys.stderr)
        return 1
    want = "FLASH VBIOS %s" % norm_bdf
    ans = input("Type exact '%s' to flash %s onto %s (anything else aborts): " % (want, Path(a.rom).name, norm_bdf))
    if ans.strip() != want:
        print("Aborted; nothing flashed.")
        return 2
    log_dir = Path(os.path.abspath(os.path.expanduser(a.backup_dir)))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = log_dir / ("flash-vbios-%s.log" % stamp)
    with _uninterrupted_write():
        rc1 = _run_nvflash(a.flasher, norm_bdf, log_path, "--protectoff")
        if rc1 != 0:
            print("ERROR: --protectoff failed (rc=%d); see %s" % (rc1, log_path), file=sys.stderr)
            return 1
        rc2 = _run_nvflash(a.flasher, norm_bdf, log_path, "-6", a.rom)
    os.chmod(str(log_path), 0o600)
    if rc2 != 0:
        print("ERROR: VBIOS flash failed (rc=%d); DO NOT power off blindly; inspect %s" % (rc2, log_path), file=sys.stderr)
        return 1
    print("VBIOS flash complete (log: %s)." % log_path)
    print("Next step: full cold power cycle (45s OFFWAIT), confirm lspci shows the target A100 device ID "
          "(10de:20b5 / 128 GiB BAR1 or 10de:20f1 / 64 GiB BAR1); run `cimp a100 patch-inforom` if needed.")
    return 0



_A100_SHARED_LOCK_PATH = Path("/run/lock/vfi-burn.lock")
_A100_40G_SUBSYS_ALLOWLIST = frozenset({0x145F})
_BAR0_SPAN_A100 = 0x01000000
_REG_GFW_BOOT = 0x118234
_REG_FUSECTRL = 0x820000
_REG_FUSEADDR = 0x820004
_REG_FUSERDATA = 0x820008
_REG_EN_SW_OVERRIDE = 0x820040
_REG_IFF_RECORD = 0x820050
_REG_DEBUGCTRL = 0x820060
_REG_IFF_SW_FUSING = 0x820088
_REG_OPT_ECC_EN = 0x820228
_IFF_RECORD_FACTORY = 0x01FB01E8
_ECID_REG_OFFS = (
    ("vendor", 0x82025C),
    ("fab", 0x820260),
    ("lot0", 0x820264),
    ("lot1", 0x820268),
    ("wafer", 0x82026C),
    ("x", 0x820270),
    ("y", 0x820274),
)


def _is_repo_ten_gb_module(mod, expected_rel: str) -> bool:
    """Return True ONLY when mod.__spec__.origin and mod.__file__ are the exact non-symlinked repo tools/ten_gb/<expected_rel>."""
    if mod is None:
        return False
    spec = getattr(mod, "__spec__", None)
    origin = getattr(spec, "origin", None) if spec is not None else None
    mod_file = getattr(mod, "__file__", None)
    if not origin or not isinstance(origin, str) or origin in ("built-in", "frozen"):
        return False
    if not mod_file or not isinstance(mod_file, str):
        return False
    try:
        here_p = Path(__file__).resolve()
        if not (here_p.parent.name == "cimp" and len(here_p.parents) > 1 and here_p.parents[1].name == "tools"):
            return False
        tools_dir = here_p.parents[1]
        tgb_dir = tools_dir / "ten_gb"
        expected_raw = tgb_dir / expected_rel
        if tgb_dir.is_symlink() or expected_raw.is_symlink() or not expected_raw.is_file():
            return False
        raw_p = Path(origin)
        file_p = Path(mod_file)
        if raw_p.is_symlink() or raw_p.parent.is_symlink() or file_p.is_symlink() or file_p.parent.is_symlink():
            return False
        exp_res = expected_raw.resolve()
        return raw_p.resolve() == exp_res and file_p.resolve() == exp_res
    except OSError:
        return False


def _is_valid_repo_ten_gb_entry(mod_name: str, mod) -> bool:
    """Return True ONLY when a sys.modules entry for ten_gb or ten_gb.* belongs to this repo's tools/ten_gb."""
    if mod_name == "ten_gb":
        if not _is_repo_ten_gb_module(mod, "__init__.py"):
            return False
        try:
            exp_dir = Path(mod.__spec__.origin).resolve().parent
            return [Path(p).resolve() for p in list(getattr(mod, "__path__", []))] == [exp_dir]
        except (OSError, TypeError, AttributeError):
            return False
    if not mod_name.startswith("ten_gb."):
        return False
    sub = mod_name[len("ten_gb."):]
    parts = sub.split(".")
    if not sub or any(not p or p in (".", "..") or "/" in p or "\\" in p for p in parts):
        return False
    rel_base = "/".join(parts)
    return _is_repo_ten_gb_module(mod, rel_base + ".py") or _is_repo_ten_gb_module(mod, rel_base + "/__init__.py")


def _is_valid_repo_ten_gb_spec(mod_name: str, spec) -> bool:
    if spec is None:
        return False
    origin = getattr(spec, "origin", None)
    if not origin:
        return False
    import importlib.machinery as _im
    loader = getattr(spec, "loader", None)
    if type(loader) is not _im.SourceFileLoader or getattr(loader, "path", None) != origin:
        return False
    if mod_name == "ten_gb":
        rel_cands = ("__init__.py",)
    elif mod_name.startswith("ten_gb."):
        sub = mod_name[len("ten_gb."):]
        parts = sub.split(".")
        if not sub or any(not p or p in (".", "..") or "/" in p or "\\" in p for p in parts):
            return False
        rel_base = "/".join(parts)
        rel_cands = (rel_base + ".py", rel_base + "/__init__.py")
    else:
        return False
    try:
        here_p = Path(__file__).resolve()
        if not (here_p.parent.name == "cimp" and len(here_p.parents) > 1 and here_p.parents[1].name == "tools"):
            return False
        tools_dir = here_p.parents[1]
        ten_gb_dir = tools_dir / "ten_gb"
        if ten_gb_dir.is_symlink():
            return False
        raw_p = Path(origin)
        if raw_p.is_symlink() or raw_p.parent.is_symlink():
            return False
        raw_res = raw_p.resolve()
        matched_exp = None
        for rel_file in rel_cands:
            exp_raw = ten_gb_dir / rel_file
            if exp_raw.is_symlink() or exp_raw.parent.is_symlink():
                continue
            if raw_res == exp_raw.resolve():
                matched_exp = exp_raw.resolve()
                break
        if matched_exp is None:
            return False
        if mod_name == "ten_gb":
            locs = list(getattr(spec, "submodule_search_locations", None) or ())
            if [Path(p).resolve() for p in locs] != [matched_exp.parent]:
                return False
        return True
    except (OSError, TypeError, ValueError):
        return False


def _load_validated_spec(mod_name: str, spec) -> None:
    """Bind and execute an already-validated repo SourceFileLoader spec directly (prevents meta_path TOCTOU)."""
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        if sys.modules.get(mod_name) is mod:
            sys.modules.pop(mod_name, None)
        raise
    if "." in mod_name:
        parent_name, attr = mod_name.rsplit(".", 1)
        parent_mod = sys.modules.get(parent_name)
        if parent_mod is not None:
            setattr(parent_mod, attr, mod)


def _assert_repo_ten_gb_specs(names: tuple[str, ...]) -> None:
    """Verify and directly load repo tools/ten_gb specs via exact SourceFileLoader before callers import them.
    Blocks SourceFileLoader subclasses and honest-then-foreign meta_path TOCTOU finders (does not isolate
    malicious code inside a third-party finder's find_spec body already registered on sys.meta_path)."""
    _assert_repo_ten_gb_modules()
    if "ten_gb" not in sys.modules:
        pkg_spec = importlib.util.find_spec("ten_gb")
        if not _is_valid_repo_ten_gb_spec("ten_gb", pkg_spec):
            orig = getattr(pkg_spec, "origin", None)
            raise ValueError("refusing externally resolved or symlinked module ten_gb (%s)" % (orig,))
        _load_validated_spec("ten_gb", pkg_spec)
        _assert_repo_ten_gb_modules(("ten_gb",))
    for req in names:
        if req == "ten_gb":
            continue
        if req in sys.modules:
            if not _is_valid_repo_ten_gb_entry(req, sys.modules[req]):
                orig = getattr(getattr(sys.modules[req], "__spec__", None), "origin", None) or getattr(sys.modules[req], "__file__", None)
                raise ValueError("refusing externally loaded or symlinked module %s (%s)" % (req, orig))
            continue
        spec = importlib.util.find_spec(req)
        if not _is_valid_repo_ten_gb_spec(req, spec):
            orig = getattr(spec, "origin", None)
            raise ValueError("refusing externally resolved or symlinked module %s (%s)" % (req, orig))
        _load_validated_spec(req, spec)
        _assert_repo_ten_gb_modules((req,))


def _assert_repo_ten_gb_modules(required_names: tuple[str, ...] = ()) -> None:
    """Raise ValueError if ANY loaded ten_gb / ten_gb.* module in sys.modules is outside this repo's tools/ten_gb."""
    for name, mod in list(sys.modules.items()):
        if name == "ten_gb" or name.startswith("ten_gb."):
            if not _is_valid_repo_ten_gb_entry(name, mod):
                orig = getattr(getattr(mod, "__spec__", None), "origin", None) or getattr(mod, "__file__", None)
                raise ValueError("refusing externally loaded or symlinked module %s (%s)" % (name, orig))
    for req in required_names:
        mod = sys.modules.get(req)
        if not _is_valid_repo_ten_gb_entry(req, mod):
            orig = getattr(getattr(mod, "__spec__", None), "origin", None) or getattr(mod, "__file__", None)
            raise ValueError("refusing missing or externally loaded module %s (%s)" % (req, orig))


def _resolve_cardlock_path() -> Path:
    """Resolve /run/lock/vfi-burn.lock without importing ten_gb (honors already-loaded repo sim/test hook only)."""
    b0 = sys.modules.get("ten_gb.bar0")
    if _is_repo_ten_gb_module(b0, "bar0.py"):
        ov = getattr(b0, "_TEST_LOCK_PATH_OVERRIDE", None)
        if ov is not None:
            return Path(ov)
    sim_mod = sys.modules.get("ten_gb.sim")
    if _is_repo_ten_gb_module(sim_mod, "sim.py"):
        active = sim_mod.active_sim()
        if active is not None:
            return Path(active.root) / "sim_hardware.lock"
    return _A100_SHARED_LOCK_PATH


@contextmanager
def _cardlock_flock():
    """Self-contained non-reentrant stdlib exclusive flock on /run/lock/vfi-burn.lock (compatible with cardlock.py and ten_gb)."""

    p = _resolve_cardlock_path()
    parent = p.parent
    if parent.is_symlink():
        raise ValueError("Refusing symlinked hardware lock directory: %s" % parent)
    if not parent.exists():
        os.makedirs(str(parent), mode=0o700, exist_ok=True)
    pst = os.lstat(str(parent))
    if not stat.S_ISDIR(pst.st_mode):
        raise ValueError("Hardware lock parent is not a directory: %s" % parent)
    uid = os.geteuid()
    if uid == 0 and pst.st_uid != 0:
        raise ValueError("Hardware lock directory %s is owned by uid %d, expected root (0)" % (parent, pst.st_uid))
    oflags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        fd = os.open(str(p), oflags, 0o600)
    except OSError as exc:
        raise ValueError("Cannot open hardware lock %s safely: %s" % (p, exc)) from exc
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
            raise ValueError("Hardware lock %s is not a regular file owned by uid %d" % (p, uid))
        if (st.st_mode & 0o777) != 0o600:
            os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise ValueError("Another hardware operation holds %s" % p) from None
            raise ValueError("Hardware lock %s failed: %s" % (p, exc)) from exc
        yield
    finally:
        try:
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _is_bar0_poison(val: int) -> bool:
    return val == 0xFFFFFFFF or (val & 0xFFFF0000) in (0xBADF0000, 0xBAD00000)


def _decode_ecid_words_stdlib(words: dict[str, int]) -> str:
    raw = [words[k] for k, _ in _ECID_REG_OFFS]
    if not any(raw) or any(_is_bar0_poison(w) for w in raw):
        raise ValueError("Invalid ECID register words: %s" % [hex(w) for w in raw])
    lot = (words["lot1"] << 32) | words["lot0"]
    return "L%X-W%d-X%d-Y%d" % (lot, words["wafer"], words["x"], words["y"])


def _wake_pci_device_stdlib(norm_bdf: str) -> None:
    """Wake runtime PM and enable PCI BAR0 memory decode (bootrun.sh:455 / cimp_plan.py:8526 recipe).

    Always checks config space for link-down (0xFFFF) before issuing any wake writes so a crashed card
    is never probed. If PCI COMMAND bit 1 is still clear, invokes setpci COMMAND=0x0002:0x0002.
    """
    dev_dir = Path(_PCI_SYSFS_DEVICES_ROOT) / norm_bdf
    if not dev_dir.is_dir():
        raise ValueError("PCI device %s not found in sysfs" % norm_bdf)
    cfg_p = dev_dir / "config"
    if cfg_p.is_file():
        with cfg_p.open("rb") as fh:
            hdr = fh.read(6)
        if len(hdr) >= 6:
            cfg_vid, _cfg_did, cfg_cmd = struct.unpack_from("<HHH", hdr, 0)
            if cfg_vid == 0xFFFF or cfg_cmd == 0xFFFF:
                raise ValueError("PCIe link to %s is down (config reads 0xFFFF)" % norm_bdf)
    pwr_ctrl = dev_dir / "power" / "control"
    if pwr_ctrl.exists():
        try:
            pwr_ctrl.write_text("on\n", encoding="utf-8")
        except OSError:
            pass
    rt_stat = dev_dir / "power" / "runtime_status"
    if rt_stat.is_file():
        dl = time.monotonic() + 0.05
        while time.monotonic() < dl:
            try:
                if rt_stat.read_text(encoding="utf-8", errors="ignore").strip() != "suspended":
                    break
            except OSError:
                break
            time.sleep(0.005)
    en_p = dev_dir / "enable"
    if en_p.is_file():
        try:
            if en_p.read_text(encoding="utf-8", errors="ignore").strip() == "0":
                en_p.write_text("1\n", encoding="utf-8")
        except OSError:
            pass
    if cfg_p.is_file():
        with cfg_p.open("rb") as fh:
            hdr = fh.read(6)
        if len(hdr) >= 6:
            cfg_vid, _cfg_did, cfg_cmd = struct.unpack_from("<HHH", hdr, 0)
            if cfg_vid == 0xFFFF or cfg_cmd == 0xFFFF:
                raise ValueError("PCIe link to %s is down (config reads 0xFFFF)" % norm_bdf)
            if (cfg_cmd & 0x2) == 0:
                try:
                    subprocess.run(
                        ["setpci", "-s", norm_bdf, "COMMAND=0x0002:0x0002"],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                except OSError:
                    pass


def _read_bar0_inforom_guard(bdf: str, *, need_ecid: bool = False) -> dict:
    """Read live SW-IFF, GFW, OPT_ECC_EN, and OTP rows 6/7 via BAR0 (stdlib-only on real hardware).

    Zero ten_gb dependency on real 8 GB benches (works standalone when only cimp_a100.py is staged,
    allows pci-stub or unbound devices, and wakes cold-boot PCI memory decode before BAR0 mmap).
    When ten_gb.bar0 is already loaded in-process with an active simulator or mocked FuseBank,
    delegates to that bank so unit tests continue to work without real sysfs.
    """
    b0 = sys.modules.get("ten_gb.bar0")
    sim_mod = sys.modules.get("ten_gb.sim")
    use_ten_gb_bank = False
    if _is_repo_ten_gb_module(b0, "bar0.py"):
        sim_active = (_is_repo_ten_gb_module(sim_mod, "sim.py") and sim_mod.active_sim() is not None)
        bank_patched = (getattr(b0.FuseBank, "__module__", "") != "ten_gb.bar0")
        use_ten_gb_bank = bool(sim_active or bank_patched)

    if use_ten_gb_bank:
        fb = None
        try:
            fb = b0.FuseBank(bdf, allow_writes=False)
            en_sw = int(fb.rd(_REG_EN_SW_OVERRIDE))
            iff_sw = int(fb.rd(_REG_IFF_SW_FUSING))
            iff_rec = int(fb.rd(_REG_IFF_RECORD))
            gfw_raw = int(fb.rd_checked(_REG_GFW_BOOT))
            opt_ecc = int(fb.rd_checked(_REG_OPT_ECC_EN)) & 1
            r6 = int(fb.read_row(6))
            r7 = int(fb.read_row(7))
            ecid_human = ""
            if need_ecid:
                ecid_human, _, _ = b0.read_ecid(fb)
        finally:
            if fb is not None:
                fb.close()
    else:
        norm = normalize_bdf(bdf)
        _wake_pci_device_stdlib(norm)
        dev_dir = Path(_PCI_SYSFS_DEVICES_ROOT) / norm
        cfg_p = dev_dir / "config"
        if cfg_p.is_file():
            with cfg_p.open("rb") as fh:
                hdr = fh.read(6)
            if len(hdr) >= 6:
                cfg_vid, _cfg_did, cfg_cmd = struct.unpack_from("<HHH", hdr, 0)
                if cfg_vid == 0xFFFF or cfg_cmd == 0xFFFF:
                    raise ValueError("PCIe link to %s is down (config reads 0xFFFF)" % norm)
                if (cfg_cmd & 0x2) == 0:
                    raise ValueError(
                        "BAR0 memory decode (PCI COMMAND bit 1) is off on %s "
                        "(run: setpci -s %s COMMAND=0x0002:0x0002)" % (norm, norm)
                    )
        res0 = dev_dir / "resource0"
        if not res0.exists():
            raise ValueError("BAR0 resource0 missing for %s" % norm)
        fd = os.open(str(res0), os.O_RDWR | os.O_SYNC)
        mm = None
        try:
            mm = mmap.mmap(fd, _BAR0_SPAN_A100, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)

            def _rd_raw(off: int) -> int:
                return struct.unpack_from("<I", mm, off)[0]

            def _rd_checked(off: int) -> int:
                v = _rd_raw(off)
                if _is_bar0_poison(v):
                    raise ValueError("BAR0 poisoned read at 0x%06x: 0x%08x" % (off, v))
                return v

            def _wr(off: int, val: int) -> None:
                struct.pack_into("<I", mm, off, val & 0xFFFFFFFF)

            def _wait_idle(timeout_s: float = 0.25) -> None:
                deadline = time.monotonic() + timeout_s
                while True:
                    ctrl = _rd_checked(_REG_FUSECTRL)
                    if ((ctrl >> 16) & 0x1F) == 4:
                        return
                    if time.monotonic() >= deadline:
                        raise ValueError("FUSECTRL timeout waiting for idle (0x%08x)" % ctrl)
                    time.sleep(0.001)

            def _read_row(row: int) -> int:
                _wait_idle()
                _wr(_REG_FUSEADDR, row)
                if _rd_checked(_REG_FUSEADDR) != row:
                    raise ValueError("FUSEADDR failed to latch row %d" % row)
                _wr(_REG_FUSECTRL, 0x1)
                _wait_idle()
                val = _rd_raw(_REG_FUSERDATA)
                if val == 0xFFFFFFFF:
                    raise ValueError("BAR0 fuse row %d read all-ones (0xffffffff; unreadable)" % row)
                return val

            en_sw = _rd_checked(_REG_EN_SW_OVERRIDE)
            iff_sw = _rd_checked(_REG_IFF_SW_FUSING)
            iff_rec = _rd_checked(_REG_IFF_RECORD)
            gfw_raw = _rd_checked(_REG_GFW_BOOT)
            opt_ecc = _rd_checked(_REG_OPT_ECC_EN) & 1
            _wait_idle()
            dc = _rd_checked(_REG_DEBUGCTRL)
            if dc != 0:
                raise ValueError("DEBUGCTRL=0x%08x != 0 before fuse read on %s" % (dc, norm))
            orig_addr = _rd_raw(_REG_FUSEADDR)
            try:
                r6 = _read_row(6)
                r7 = _read_row(7)
            finally:
                try:
                    c_end = _rd_checked(_REG_FUSECTRL)
                    if 0 <= orig_addr < 512 and ((c_end >> 16) & 0x1F) == 4 and (c_end & 3) == 0:
                        _wr(_REG_FUSEADDR, orig_addr)
                except Exception:
                    pass
            ecid_human = ""
            if need_ecid:
                ea = {k: _rd_checked(off) for k, off in _ECID_REG_OFFS}
                eb = {k: _rd_checked(off) for k, off in _ECID_REG_OFFS}
                if ea != eb:
                    raise ValueError("Consecutive ECID reads disagreed on %s" % norm)
                ecid_human = _decode_ecid_words_stdlib(ea)
        finally:
            if mm is not None:
                mm.close()
            os.close(fd)

    if (r6 & 0xFFFFFFFF) == 0xFFFFFFFF or (r7 & 0xFFFFFFFF) == 0xFFFFFFFF:
        raise ValueError(
            "BAR0 fuse row read returned all-ones (r6=0x%08x, r7=0x%08x); refusing unreadable fuse state"
            % (r6 & 0xFFFFFFFF, r7 & 0xFFFFFFFF)
        )

    live_sw: list[str] = []
    if (en_sw & 1) != 0:
        live_sw.append("EN_SW_OVERRIDE=0x%08x" % en_sw)
    if (iff_sw & 1) != 0:
        live_sw.append("IFF_SW_FUSING=0x%08x" % iff_sw)
    if iff_rec != _IFF_RECORD_FACTORY:
        live_sw.append("IFF_RECORD=0x%08x (expected 0x%08x)" % (iff_rec, _IFF_RECORD_FACTORY))

    return {
        "live_sw": live_sw,
        "gfw_raw": gfw_raw,
        "opt_ecc": opt_ecc,
        "r6": r6,
        "r7": r7,
        "ecid_human": ecid_human,
    }


def _resolve_live_ecc_fuses(st_bar0: dict) -> tuple[bool, bool, bool]:
    """Derive (fuse_ecc_active, ecc_locked_11, fuse_ecc_bits_on) from live BAR0 OTP rows 6/7 + OPT_ECC_EN."""
    r6 = int(st_bar0["r6"]) & 0xFFFFFFFF
    r7 = int(st_bar0["r7"]) & 0xFFFFFFFF
    if r6 == 0xFFFFFFFF or r7 == 0xFFFFFFFF:
        raise ValueError(
            "Unreadable all-ones OTP fuse row (r6=0x%08x, r7=0x%08x); refusing ECC fuse decision" % (r6, r7)
        )
    opt_ecc = int(st_bar0["opt_ecc"])
    ecc_locked_11 = (((r6 >> 29) & 1) == 1) or (((r7 >> 29) & 1) == 1)
    fuse_ecc_bits_on = (((r6 >> 28) & 1) == 1) and (((r7 >> 28) & 1) == 1)
    fuse_ecc_active = fuse_ecc_bits_on and (opt_ecc == 1) and (not ecc_locked_11)
    return fuse_ecc_active, ecc_locked_11, fuse_ecc_bits_on


def _guard_live_20f1_inforom(
    bdf: str,
    *,
    enable_ecc: bool,
    allow_preboot_img: bool = False,
    device_id: int = 0x20F1,
    subsys_device: int | None = None,
) -> dict:
    """Fail-closed BAR0 fuse + GFW + subsys + state guard before live InfoROM writes on any supported GA100."""
    if subsys_device is None:
        sp = Path(_PCI_SYSFS_DEVICES_ROOT) / normalize_bdf(bdf) / "subsystem_device"
        if sp.is_file():
            try:
                subsys_device = int(sp.read_text(encoding="utf-8").strip(), 16)
            except (OSError, ValueError):
                subsys_device = 0

    if enable_ecc and device_id in (0x2082, 0x20C2):
        raise ValueError(
            "0x%04X %s is still a stock CMP device ID; complete A100 VBIOS conversion and cold-boot before --enable-ecc"
            % (device_id, bdf)
        )

    is_10g_did = device_id in (0x2082, 0x20F1)
    try:
        st_bar0 = _read_bar0_inforom_guard(bdf, need_ecid=is_10g_did)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(
            "cannot read BAR0 GFW/ECC fuse state on 0x%04X (%s): %s (refusing blind InfoROM patch)"
            % (device_id, bdf, exc)
        ) from exc

    live_sw = st_bar0["live_sw"]
    if live_sw:
        raise ValueError(
            "0x%04X %s has active volatile SW-IFF overrides (%s); cold-boot before patching InfoROM"
            % (device_id, bdf, "; ".join(live_sw))
        )

    # On 10 GB GA100 devices (0x2082 and 0x20F1), enforce the same host-global hold,
    # burn-in-progress, unmatched-journal, and volatile-probe taint gates as `cimp 10g a100 inforom`.
    if is_10g_did:
        if not _ensure_repo_tools_on_sys_path():
            raise ValueError(
                "0x%04X %s InfoROM guard requires a full CiMP repo checkout (tools/ten_gb) "
                "to verify host holds/taint; refusing standalone kit execution"
                % (device_id, bdf)
            )
        try:
            _assert_repo_ten_gb_specs(("ten_gb", "ten_gb.state", "ten_gb.sim"))
            import ten_gb.state as _tgb_st  # noqa: E402
            import ten_gb.sim  # noqa: E402,F401
            _assert_repo_ten_gb_modules(("ten_gb", "ten_gb.state", "ten_gb.sim"))
            active_volatile_probe_taint = _tgb_st.active_volatile_probe_taint
            find_unmatched_journal_begin = _tgb_st.find_unmatched_journal_begin
            get_burn_in_progress = _tgb_st.get_burn_in_progress
            get_global_partial_hold = _tgb_st.get_global_partial_hold
        except Exception as exc:
            raise ValueError(
                "0x%04X %s InfoROM guard requires ten_gb.state to verify host holds/taint (%s)"
                % (device_id, bdf, exc)
            ) from exc
        ecid = st_bar0.get("ecid_human") or ""
        if not ecid:
            raise ValueError("0x%04X %s cannot read live ECID to verify host-global holds" % (device_id, bdf))
        taint = active_volatile_probe_taint()
        if taint is not None:
            raise ValueError(
                "0x%04X %s boot is tainted by a volatile SW-IFF probe (%s); cold-reboot before InfoROM patch"
                % (device_id, bdf, taint.get("boot_id"))
            )
        hold = get_global_partial_hold(ecid)
        if hold is not None:
            raise ValueError(
                "0x%04X %s (%s) has an active host-global partial-burn hold (%s); resolve before InfoROM patch"
                % (device_id, bdf, ecid, hold)
            )
        bip = get_burn_in_progress(ecid)
        if bip is not None:
            raise ValueError(
                "0x%04X %s (%s) has an active burn-in-progress marker (%s); inspect card and resolve before InfoROM patch"
                % (device_id, bdf, ecid, bip)
            )
        unm = find_unmatched_journal_begin(ecid)
        if unm is not None:
            raise ValueError(
                "0x%04X %s (%s) has an unmatched burn journal entry (%s); resolve before InfoROM patch"
                % (device_id, bdf, ecid, unm)
            )

    gfw_raw = st_bar0["gfw_raw"]
    opt_ecc = st_bar0["opt_ecc"]
    r6 = st_bar0["r6"]
    r7 = st_bar0["r7"]

    # Hardware OR-combines PRI/RED row 6/7 bit 29; verify OTP rows 6/7 bit 28 AND OPT_ECC_EN=1.
    _fuse_ecc_active, ecc_locked_11, fuse_ecc_bits_on = _resolve_live_ecc_fuses(st_bar0)
    if enable_ecc:
        # Strict exact GFW==0x000003FF + booted subsys guard is scoped to 0x20F1 (10 GB two-pass flow)
        # and stock-subsys guard on 0x20F5, preserving the proven 8 GB 0x20B5 Stage 7 [F] single-session
        # `flash-vbios && patch-inforom --enable-ecc` flow.
        if device_id == 0x20F1:
            if gfw_raw != 0x000003FF:
                raise ValueError(
                    "0x20F1 %s GFW=0x%08x (not 0x000003ff); cold-boot A100-40GB VBIOS cleanly before enabling EEN"
                    % (bdf, gfw_raw)
                )
            if subsys_device is not None and subsys_device not in _A100_40G_SUBSYS_ALLOWLIST:
                raise ValueError(
                    "0x20F1 %s live PCI subsys is 0x%04x (not 0x145f - same boot as -6 / stock CMP VBIOS); "
                    "cold-boot onto the A100-40GB VBIOS before enabling EEN" % (bdf, subsys_device)
                )
        elif device_id == 0x20F5 and subsys_device in (0x1557, 0x1585):
            raise ValueError(
                "0x20F5 %s live PCI subsys is still stock CMP 0x%04x; cold-boot onto A100 VBIOS before enabling EEN"
                % (bdf, subsys_device)
            )
        if ecc_locked_11:
            raise ValueError(
                "0x%04X %s die is ECC-locked (rows 6/7 bit 29 = (%d,%d)); enabling EEN causes GSP Booter 0x57 "
                "(omit --enable-ecc or pass --auto-ecc to flash with EEN=OFF)"
                % (device_id, bdf, (r6 >> 29) & 1, (r7 >> 29) & 1)
            )
        if not fuse_ecc_bits_on or opt_ecc != 1:
            raise ValueError(
                "0x%04X %s OTP ECC fuse not active (rows 6/7 b28=(%d,%d), OPT_ECC_EN=%d); "
                "burn ECC column fuse and cold-boot before --enable-ecc "
                "(or omit --enable-ecc / pass --auto-ecc to flash with EEN=OFF on non-ECC cards)"
                % (device_id, bdf, (r6 >> 28) & 1, (r7 >> 28) & 1, opt_ecc)
            )
    elif device_id == 0x20F1 and not allow_preboot_img:
        if gfw_raw != 0x000003FF:
            raise ValueError(
                "0x20F1 %s GFW=0x%08x (same-boot / pre-A100-boot state); pass --allow-preboot-img only for "
                "Pass-1 IMG sync with EEN OFF immediately after flashing A100 VBIOS" % (bdf, gfw_raw)
            )
        if subsys_device is not None and subsys_device == 0x1557:
            raise ValueError(
                "0x20F1 %s live PCI subsys is still stock CMP 0x1557 (same boot as -6); pass --allow-preboot-img "
                "only for Pass-1 IMG sync with EEN OFF immediately after flashing A100 VBIOS" % bdf
            )
    return st_bar0


def _cmd_patch_inforom(a, *, _locked: bool = False) -> int:
    auto_ecc = bool(getattr(a, "auto_ecc", False))
    if bool(a.enable_ecc) and auto_ecc:
        print("REFUSED: --enable-ecc and --auto-ecc are mutually exclusive", file=sys.stderr)
        return 1
    if a.input:
        if auto_ecc:
            print("REFUSED: --auto-ecc requires live --bdf mode (cannot read hardware ECC fuses offline)", file=sys.stderr)
            return 1
        in_p = Path(os.path.abspath(os.path.expanduser(a.input)))
        try:
            raw = in_p.read_bytes()
            objs = parse_ifr(raw)
        except (OSError, ValueError) as e:
            print("REFUSED: %s" % e, file=sys.stderr)
            return 1
        if a.inspect:
            names = [k.decode("ascii") for k in objs if k != b"ROM"]
            een_state = "missing"
            if b"EEN" in objs:
                try:
                    een_state = "enabled" if een_is_enabled(objs[b"EEN"]) else "disabled"
                except ValueError as e:
                    een_state = "error (%s)" % e
            print("IFR %s (%d bytes, %d objects): %s" % (in_p.name, len(raw), len(names), ", ".join(names)))
            print("  RRL=%s  EEN=%s  ECC=%s" % ("present" if b"RRL" in objs else "missing",
                                                een_state, "present" if b"ECC" in objs else "missing"))
            return 0
        if not a.output:
            print("REFUSED: offline mode requires --output <file> (or --inspect)", file=sys.stderr)
            return 1
        out_p = Path(os.path.abspath(os.path.expanduser(a.output)))
        tdid = None
        if getattr(a, "target_did", ""):
            try:
                tdid = int(a.target_did, 0)
            except ValueError:
                print("REFUSED: invalid --target-did %r" % (a.target_did,), file=sys.stderr)
                return 1
        try:
            patched, added = patch_ifr(raw, enable_ecc=bool(a.enable_ecc), target_pci_did=tdid)
            write_private_file(out_p, patched, mode=0o600, overwrite=bool(a.overwrite))
        except (OSError, ValueError) as e:
            print("REFUSED: %s" % e, file=sys.stderr)
            return 1
        print("Patched IFR written (0600): %s" % out_p)
        print("Added: %s" % (", ".join(added) if added else "nothing (already provisioned)"))
        if a.enable_ecc:
            print("EEN requests ECC enabled at next boot.")
        return 0

    # Live --bdf mode (100% self-contained stdlib on 8 GB 0x20B5 benches; zero ten_gb import!)
    if not a.bdf or not a.backup_dir:
        print("REFUSED: pass --input/--output for offline patch, or --bdf and --backup-dir for live mode", file=sys.stderr)
        return 1
    ok_elf, elf_msg = verify_flasher_elf(a.nvflash, require_exec=True)
    if not ok_elf:
        print("REFUSED: %s" % elf_msg, file=sys.stderr)
        return 1
    bparent = Path(os.path.abspath(os.path.expanduser(a.backup_dir)))
    if any(str(bparent) == p or str(bparent).startswith(p + "/") for p in ("/dev", "/proc", "/sys")):
        print("REFUSED: --backup-dir cannot be under system path %s" % bparent, file=sys.stderr)
        return 1
    bparent.mkdir(parents=True, exist_ok=True)
    os.chmod(str(bparent), 0o700)
    lock_cm = contextmanager(lambda: (yield))() if _locked else _cardlock_flock()
    try:
        with lock_cm:
            identity = _check_live_device(a.bdf, INFOROM_SUPPORTED_DEVICES)
            live_did = int(identity["device"], 16)
            live_sub = int(identity["subsystem_device"], 16) if identity.get("subsystem_device") else None
            eff_enable_ecc = bool(a.enable_ecc)
            eff_disable_ecc = False
            if auto_ecc:
                st_bar0 = _guard_live_20f1_inforom(
                    identity["bdf"],
                    enable_ecc=False,
                    allow_preboot_img=bool(getattr(a, "allow_preboot_img", False)),
                    device_id=live_did,
                    subsys_device=live_sub,
                )
                if not isinstance(st_bar0, dict) or "r6" not in st_bar0 or "r7" not in st_bar0 or "opt_ecc" not in st_bar0:
                    raise ValueError(
                        "0x%04X %s BAR0 fuse guard returned no live ECC fuse data (refusing --auto-ecc)"
                        % (live_did, identity["bdf"])
                    )
                fuse_ecc_active, ecc_locked_11, fuse_ecc_bits_on = _resolve_live_ecc_fuses(st_bar0)
                r6_v, r7_v, opt_v = int(st_bar0["r6"]), int(st_bar0["r7"]), int(st_bar0["opt_ecc"])
                can_enable_on_did = live_did not in (0x2082, 0x20C2)
                if live_did == 0x20F1:
                    can_enable_on_did = (
                        int(st_bar0.get("gfw_raw") or 0) == 0x000003FF
                        and (live_sub is None or live_sub in _A100_40G_SUBSYS_ALLOWLIST)
                    )
                elif live_did == 0x20F5 and live_sub in (0x1557, 0x1585):
                    can_enable_on_did = False
                eff_enable_ecc = bool(fuse_ecc_active and can_enable_on_did)
                eff_disable_ecc = not eff_enable_ecc
                if eff_enable_ecc:
                    _guard_live_20f1_inforom(
                        identity["bdf"],
                        enable_ecc=True,
                        allow_preboot_img=bool(getattr(a, "allow_preboot_img", False)),
                        device_id=live_did,
                        subsys_device=live_sub,
                    )
                    print(
                        "ECC auto-detect (%s): hardware ECC fuses active (r6/r7 b28=(1,1), b29=(0,0), OPT_ECC_EN=1) "
                        "-> patching InfoROM IMG + EEN=ON." % identity["bdf"]
                    )
                elif ecc_locked_11:
                    print(
                        "ECC auto-detect (%s): die is (1,1) ECC-locked (r6/r7 b29=(%d,%d)) "
                        "-> patching InfoROM IMG with EEN=OFF (prevents GSP Booter 0x57)."
                        % (identity["bdf"], (r6_v >> 29) & 1, (r7_v >> 29) & 1)
                    )
                elif fuse_ecc_active and not can_enable_on_did:
                    if live_did in (0x2082, 0x20C2):
                        why_blk = "device 0x%04X is still stock CMP (not yet on A100 PCI ID)" % live_did
                    elif live_did == 0x20F1:
                        why_blk = "0x20F1 is not yet cold-booted onto A100-40GB VBIOS (GFW=0x%08x, subsys=%s)" % (
                            int(st_bar0.get("gfw_raw") or 0),
                            ("0x%04x" % live_sub) if live_sub is not None else "unknown",
                        )
                    elif live_did == 0x20F5:
                        why_blk = "0x20F5 live PCI subsys is still stock CMP 0x%04x" % (live_sub or 0)
                    else:
                        why_blk = "device state 0x%04X does not allow EEN yet" % live_did
                    print(
                        "ECC auto-detect (%s): hardware ECC fuses are active (r6/r7 b28=(1,1), b29=(0,0), OPT_ECC_EN=1), "
                        "but device state blocks EEN (%s) -> patching InfoROM IMG with EEN=OFF for now. "
                        "After cold-booting onto A100 VBIOS, enable ECC with: "
                        "cimp a100 patch-inforom --bdf %s --backup-dir <dir> --nvflash <nvflash> --enable-ecc"
                        % (identity["bdf"], why_blk, identity["bdf"])
                    )
                elif fuse_ecc_bits_on and opt_v != 1:
                    print(
                        "ECC auto-detect (%s): ECC column fuses burned (r6/r7 b28=(1,1)) but OPT_ECC_EN=%d "
                        "(post-burn cold cycle needed for OPT_ECC_EN to latch) -> patching InfoROM IMG with EEN=OFF for now. "
                        "After cold-cycling so OPT_ECC_EN=1, enable ECC with: "
                        "cimp a100 patch-inforom --bdf %s --backup-dir <dir> --nvflash <nvflash> --enable-ecc"
                        % (identity["bdf"], opt_v, identity["bdf"])
                    )
                else:
                    print(
                        "ECC auto-detect (%s): hardware ECC fuses not burned (r6/r7 b28=(%d,%d), OPT_ECC_EN=%d) "
                        "-> patching InfoROM IMG with EEN=OFF."
                        % (identity["bdf"], (r6_v >> 28) & 1, (r7_v >> 28) & 1, opt_v)
                    )
            elif live_did in INFOROM_SUPPORTED_DEVICES or eff_enable_ecc:
                _guard_live_20f1_inforom(
                    identity["bdf"],
                    enable_ecc=eff_enable_ecc,
                    allow_preboot_img=bool(getattr(a, "allow_preboot_img", False)),
                    device_id=live_did,
                    subsys_device=live_sub,
                )
            if getattr(a, "preflight_only", False):
                print("InfoROM preflight OK (%s, device=%s, enable_ecc=%s)." % (
                    identity["bdf"], identity["device"], eff_enable_ecc
                ))
                return 0
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            wdir = Path(tempfile.mkdtemp(prefix="inforom-%s-%s-" % (identity["bdf"], stamp), dir=str(bparent))).resolve()
            os.chmod(str(wdir), 0o700)
            original = wdir / "original.ifr"
            candidate = wdir / "patched.ifr"
            readback = wdir / "readback.ifr"
            log = wdir / "nvflash.log"
            if _run_nvflash(a.nvflash, identity["bdf"], log, "--save", original) != 0:
                print("ERROR: NVFlash backup failed; see %s. Nothing flashed." % log, file=sys.stderr)
                return 1
            before = original.read_bytes()
            parse_ifr(before)
            os.chmod(str(original), 0o400)
            live_did_int = int(identity["device"], 16)
            patched, added = patch_ifr(
                before,
                enable_ecc=eff_enable_ecc,
                disable_ecc=eff_disable_ecc,
                target_pci_did=live_did_int,
            )
            write_private_file(candidate, patched, mode=0o600)
            manifest = {
                "target": identity,
                "added": added,
                "enable_ecc": eff_enable_ecc,
                "auto_ecc": auto_ecc,
                "nvflash": a.nvflash,
                "sha256": {"original.ifr": sha256_bytes(before), "patched.ifr": sha256_bytes(patched)},
            }
            write_private_file(wdir / "backup.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), mode=0o600)
            if patched == before:
                print("No InfoROM changes needed; nothing flashed (%s)." % wdir)
                return 0
            if a.dry_run:
                print("Dry run complete (%s); added=%s, nothing flashed." % (wdir, ",".join(added) or "none"))
                return 0
            with _uninterrupted_write():
                st = _run_nvflash(a.nvflash, identity["bdf"], log, "--flashinforom", candidate)
                rd_st = _run_nvflash(a.nvflash, identity["bdf"], log, "--save", readback)
            if rd_st != 0:
                print("ERROR: IFR readback failed after write (rc=%d); see %s" % (st, log), file=sys.stderr)
                return 1
            actual = parse_ifr(readback.read_bytes())
            expected = parse_ifr(patched)
            diffs = sorted(tag.decode("ascii") for tag in actual.keys() | expected.keys()
                           if actual.get(tag) != expected.get(tag))
            if st != 0 or diffs:
                print("ERROR: IFR flash not verified (rc=%d, differing objects=%s); see %s" % (st, diffs, log), file=sys.stderr)
                return 1
            write_private_file(wdir / "verified.txt", b"Fresh IFR export matches every expected object.\n", mode=0o600)
            print("InfoROM patched and readback-verified (%s); added: %s" % (wdir, ", ".join(added) or "none"))
            return 0
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1

def _cmd_oc_payload(a) -> int:
    res = inspect_oc_payload(a.payload, spi_rom_path=a.spi_rom or None)
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    if not res["ok"]:
        print("REFUSED: %s" % res["error"], file=sys.stderr)
        return 1
    print("OC payload verified (0x55AA runtime override): %s (%d bytes, sha256 %s)"
          % (Path(res["payload"]).name, res["bytes"], res["sha256"][:16]))
    if "clock_offset_limits_mhz" in res:
        lim = res["clock_offset_limits_mhz"]
        print("  Clock offset limits: min=%+d MHz, max=%+d MHz" % (lim["min"], lim["max"]))
    if "diff_count" in res:
        print("  Diff vs full SPI slice (%s): %d byte(s) changed, expected_patch_verified=%s"
              % (res["spi_slice_offset"], res["diff_count"], res["expected_patch_verified"]))
    print("  SPI flash guard: %s" % res["spi_refusal"])
    print("\n" + res["install_snippet"])
    return 0


def _cmd_fetch_kit(a, cimp_mod=None, profile: str = "default") -> int:
    try:
        res = fetch_a100_kit(
            a.dir or None,
            base_url=a.base_url or A100_KIT_DEFAULT_URL,
            force=bool(a.force),
            timeout=int(a.timeout),
        )
    except ValueError as e:
        if a.json:
            print(json.dumps({"ok": False, "error": str(e)}, indent=2, sort_keys=True))
        else:
            print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print("A100 kit ready in %s (verified pinned SHA-256):" % res["kit_dir"])
        for fname, info in res["files"].items():
            print("  %-10s %-56s sha256=%s" % (info["status"].upper(), fname, info["sha256"][:16]))
        print("Autoload active: flasher=%s  rom=%s" % (res["flasher"], res["rom"]))
    return 0


def probe_bench_a100_recovery(cimp_mod, profile: str, eff: dict, cards: dict, bdf: str = "") -> dict:
    """Read-only SSH probe detecting whether the bench GPU is 10de:20b5 in VBIOS-mismatch recovery mode vs active 128G BAR1."""
    try:
        _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
    except (SystemExit, OSError, ValueError) as e:
        return {"ok": False, "error": str(e)}
    q = cimp_mod.shell_q
    sep = "__CIMP_REC_SEP__"
    if bdf:
        list_cmd = 'B=%s; echo "$B"' % q(bdf)
    else:
        list_cmd = (
            "ALL=$(lspci -Dn | awk '$3 ~ /^10de:(20b5|20c2|2082)$/ {print $1}'); "
            'echo "$ALL"; '
            'CNT=$(printf "%s\\n" "$ALL" | awk \'NF {n++} END {print n+0}\'); '
            'if [ "$CNT" -eq 1 ]; then B=$(printf "%s\\n" "$ALL" | awk \'NF {print; exit}\'); else B=""; fi'
        )
    script = (
        "%s; "
        "printf '\\n%s\\n'; [ -n \"$B\" ] && cat /sys/bus/pci/devices/$B/device 2>/dev/null || true; "
        "printf '\\n%s\\n'; [ -n \"$B\" ] && cat /sys/bus/pci/devices/$B/subsystem_device 2>/dev/null || true; "
        "printf '\\n%s\\n'; [ -n \"$B\" ] && lspci -vv -s \"$B\" 2>/dev/null || true"
        % (list_cmd, sep, sep, sep)
    )
    try:
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", script],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return {"ok": False, "error": str(e)}
    if p.returncode != 0:
        return {"ok": False, "error": (p.stderr or "ssh rc=%d" % p.returncode).strip()}
    parts = (p.stdout or "").split("\n" + sep + "\n")
    while len(parts) < 4:
        parts.append("")
    matched_bdfs = [ln.strip() for ln in parts[0].splitlines() if ln.strip()]
    if not bdf and len(matched_bdfs) > 1:
        return {
            "ok": False,
            "multi_card": True,
            "bdfs": matched_bdfs,
            "error": "multiple GA100 cards found (%s); specify explicit --bdf" % ", ".join(matched_bdfs),
        }
    got_bdf = matched_bdfs[0] if matched_bdfs else ""
    dev_s = parts[1].strip().lower()
    sub_s = parts[2].strip().lower()
    vv = parts[3]
    vv_low = vv.lower()
    if got_bdf and ("unknown header type 7f" in vv_low or "(rev ff)" in vv_low):
        return {
            "ok": False,
            "link_down": True,
            "bdf": got_bdf,
            "error": "PCIe link to %s is down (config reads 0xFF, likely after a crashed glitch shot); run Stage 7 [C] Cold Cycle first" % got_bdf,
        }
    bar1_gib: float | None = None
    bar1_known = False
    m = re.search(r"Region 1:.*\[size=([0-9.]+)([MGT])\]", vv)
    if m:
        val = float(m.group(1))
        unit = m.group(2)
        bar1_gib = val / 1024.0 if unit == "M" else (val * 1024.0 if unit == "T" else val)
        bar1_known = True
    dev_int = int(dev_s, 16) if re.fullmatch(r"(0x)?[0-9a-f]{4}", dev_s) else 0
    is_20b5 = (dev_int == 0x20B5)
    in_recovery = is_20b5 and bar1_known and (bar1_gib is not None and bar1_gib < 100.0)
    vbios_active = is_20b5 and bar1_known and (bar1_gib is not None and bar1_gib >= 100.0)
    return {
        "ok": True,
        "bdf": got_bdf,
        "pci_did": dev_s,
        "pci_subsys": sub_s,
        "bar1_known": bar1_known,
        "bar1_gib": bar1_gib,
        "is_20b5": is_20b5,
        "in_recovery_mode": in_recovery,
        "a100_vbios_active": vbios_active,
    }



def run_remote_a100_backup(
    cimp_mod,
    profile: str,
    eff: dict,
    cards: dict,
    *,
    card_label: str,
    snap_path: str,
    nvflash_path: str = "",
    backup_dir: str = "",
    bdf: str = "",
    log=print,
) -> dict:
    """Run read-only stock CMP VBIOS + InfoROM backup on the bench over SSH and pull verified 0600 files locally."""
    if not snap_path or not os.path.isfile(snap_path):
        raise ValueError("REFUSED: cold snapshot is required for remote A100 backup (%s)" % (snap_path or "missing"))
    expected_die = die_id_sha256_from_snapshot(snap_path)
    rp = resolve_a100_paths(profile, card_label, eff=eff, nvflash=nvflash_path, backup_dir=backup_dir)
    nv_local = nvflash_path or rp["nvflash"]
    if not nv_local or not os.path.isfile(nv_local):
        raise ValueError("REFUSED: missing nvflash binary (%s); run `cimp a100 fetch-kit` first" % (nv_local or "unset"))
    local_bdir = Path(os.path.abspath(os.path.expanduser(backup_dir or str(default_backup_dir(profile, card_label)))))
    if (local_bdir / "manifest.json").is_file():
        chk_exist = verify_backup_dir(local_bdir, card=card_label, expected_die_id_sha256=expected_die)
        if chk_exist["ok"]:
            log("Verified stock backup already present in %s (die_id matched)." % local_bdir)
            return {"ok": True, "cached": True, "backup_dir": str(local_bdir), "manifest": chk_exist["manifest"]}
        raise ValueError("REFUSED: existing backup dir %s failed verification (%s); move it aside first" % (local_bdir, chk_exist["error"]))
    rec = probe_bench_a100_recovery(cimp_mod, profile, eff, cards, bdf=bdf)
    if not rec.get("ok"):
        raise ValueError("REFUSED: bench probe failed: %s" % rec.get("error"))
    if rec.get("pci_did") != "0x20c2":
        raise ValueError("REFUSED: remote stock backup requires live 0x20c2 CMP GPU (got %s); back up before burning a100_devid" % (rec.get("pci_did") or "unknown"))
    live_bdf = rec["bdf"]
    _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
    q = cimp_mod.shell_q
    rdir = "/opt/a100-kit"
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "-", card_label or "card").strip("-") or "card"
    rbdir = "%s/backups/%s-%s" % (rdir, prefix, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    self_py = os.path.abspath(__file__)
    log("Staging nvflash + backup helper onto bench %s:%s ..." % (eff.get("bench_host"), rdir))
    mk = subprocess.run(
        ["ssh"] + batch + ["cimp-bench", "mkdir -p %s %s && chmod 700 %s %s" % (q(rdir), q(rbdir), q(rdir), q(rbdir))],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    if mk.returncode != 0:
        raise ValueError("REFUSED: failed to prepare bench backup dir: %s" % (mk.stderr or "").strip())
    snap_remote = "%s/%s" % (rdir, os.path.basename(snap_path))
    nv_remote = "%s/%s" % (rdir, os.path.basename(nv_local))
    for lpath, rpath, mode in (
        (self_py, "%s/cimp_a100.py" % rdir, "600"),
        (nv_local, nv_remote, "700"),
        (snap_path, snap_remote, "600"),
    ):
        cp_r = subprocess.run(
            ["scp"] + batch + ["-q", lpath, "cimp-bench:" + rpath],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
        )
        if cp_r.returncode != 0:
            raise ValueError("REFUSED: scp failed for %s: %s" % (os.path.basename(lpath), (cp_r.stderr or "").strip()))
        subprocess.run(
            ["ssh"] + batch + ["cimp-bench", "chmod %s %s" % (mode, q(rpath))],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
        )
    bpy = eff.get("bench_py") or "/opt/vfi/venv/bin/python"
    cmd = (
        "%s -I %s/cimp_a100.py backup --bdf %s --card %s --flasher %s --backup-dir %s --snapshot %s"
        % (q(bpy), q(rdir), q(live_bdf), q(card_label), q(nv_remote), q(rbdir), q(snap_remote))
    )
    log("Saving stock CMP VBIOS + InfoROM on %s (%s)..." % (eff.get("bench_host"), live_bdf))
    bk = subprocess.run(
        ["ssh"] + batch + ["cimp-bench", cmd],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180,
    )
    if bk.returncode != 0:
        err = (bk.stderr or bk.stdout or "rc=%d" % bk.returncode).strip()
        raise ValueError("REFUSED: remote backup failed: %s" % err)
    local_bdir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(local_bdir), 0o700)
    rom_name = "%s-stock.rom" % prefix
    ifr_name = "%s-stock.ifr" % prefix
    for fname in (rom_name, ifr_name, "manifest.json"):
        dest = local_bdir / fname
        cp_b = subprocess.run(
            ["scp"] + batch + ["-q", "cimp-bench:%s/%s" % (rbdir, fname), str(dest)],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
        )
        if cp_b.returncode != 0 or not dest.is_file():
            raise ValueError("REFUSED: failed to pull %s from bench: %s" % (fname, (cp_b.stderr or "").strip()))
        os.chmod(str(dest), 0o600)
    chk = verify_backup_dir(local_bdir, card=card_label, expected_die_id_sha256=expected_die)
    if not chk["ok"]:
        raise ValueError("REFUSED: pulled backup failed local verification: %s" % chk["error"])
    log("Stock backup saved & verified in %s (die_id=%s...)" % (local_bdir, expected_die[:12]))
    return {"ok": True, "cached": False, "backup_dir": str(local_bdir), "bdf": live_bdf, "manifest": chk["manifest"]}


def _cmd_remote_backup(a, cimp_mod=None, profile: str = "default") -> int:
    if cimp_mod is None:
        import cimp as cimp_mod
    eff, _src, cards = cimp_mod.resolve(profile)
    card_label = a.card or eff.get("card") or "card"
    try:
        res = run_remote_a100_backup(
            cimp_mod, profile, eff, cards,
            card_label=card_label,
            snap_path=a.snapshot,
            nvflash_path=a.nvflash or "",
            backup_dir=a.backup_dir or "",
            bdf=a.bdf or "",
        )
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        print(str(e), file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    return 0

def _cmd_stage7_flash(a, profile: str = "default") -> int:
    """Atomic single-lock Stage 7 [F] sequence: wake + InfoROM preflight -> flash-vbios -> wake + patch-inforom."""
    use_enable_ecc = bool(getattr(a, "enable_ecc", False))
    use_auto_ecc = bool(getattr(a, "auto_ecc", False))
    if use_enable_ecc and use_auto_ecc:
        print("REFUSED: --enable-ecc and --auto-ecc are mutually exclusive", file=sys.stderr)
        return 1
    try:
        with _cardlock_flock():
            norm_bdf = normalize_bdf(a.bdf)
            # Step 1: InfoROM preflight (wakes PCI decode, checks driverless, SW-IFF, OTP rows 6/7 b28/b29, OPT_ECC_EN)
            pf_args = argparse.Namespace(
                input="",
                output="",
                inspect=False,
                overwrite=False,
                bdf=norm_bdf,
                backup_dir=a.ifr_backup_dir or a.backup_dir,
                nvflash=a.nvflash,
                enable_ecc=use_enable_ecc,
                auto_ecc=use_auto_ecc,
                allow_preboot_img=bool(getattr(a, "allow_preboot_img", False)),
                target_did="",
                preflight_only=True,
                dry_run=False,
            )
            rc_pf = _cmd_patch_inforom(pf_args, _locked=True)
            if rc_pf != 0:
                return rc_pf

            # Step 2: VBIOS flash under the SAME unbroken hardware lock hold
            fv_args = argparse.Namespace(
                bdf=norm_bdf,
                card=a.card or "",
                flasher=a.flasher,
                rom=a.rom,
                backup_dir=a.backup_dir,
                snapshot=a.snapshot or "",
                dry_run=bool(getattr(a, "dry_run", False)),
                iomem_file="",
                lspci_file="",
                modules_file="",
                class_hex="",
                device_hex="",
            )
            rc_fv = _cmd_flash_vbios(fv_args, profile=profile, _locked=True)
            if rc_fv != 0:
                return rc_fv

            # Step 3: Live InfoROM patch + readback verify (re-wakes PCI decode if nvflash cleared COMMAND bit 1)
            pi_args = argparse.Namespace(
                input="",
                output="",
                inspect=False,
                overwrite=False,
                bdf=norm_bdf,
                backup_dir=a.ifr_backup_dir or a.backup_dir,
                nvflash=a.nvflash,
                enable_ecc=use_enable_ecc,
                auto_ecc=use_auto_ecc,
                allow_preboot_img=bool(getattr(a, "allow_preboot_img", False)),
                target_did="",
                preflight_only=False,
                dry_run=bool(getattr(a, "dry_run", False)),
            )
            rc_pi = _cmd_patch_inforom(pi_args, _locked=True)
            if rc_pi != 0 and not bool(getattr(a, "dry_run", False)):
                ecc_opt = " --auto-ecc" if use_auto_ecc else (" --enable-ecc" if use_enable_ecc else "")
                print(
                    "RECOVERY: A100 VBIOS was already flashed, but the InfoROM patch step failed (stock InfoROM still on card). "
                    "Do not load nvidia.ko yet; inspect your InfoROM backup and re-run: "
                    "cimp a100 patch-inforom --bdf %s --backup-dir %s --nvflash %s%s"
                    % (norm_bdf, a.ifr_backup_dir or a.backup_dir, a.nvflash, ecc_opt),
                    file=sys.stderr,
                )
            return rc_pi
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1


def run_remote_a100_flash(
    cimp_mod,
    profile: str,
    eff: dict,
    cards: dict,
    *,
    card_label: str,
    snap_path: str,
    flasher_path: str,
    rom_path: str,
    backup_dir: str,
    nvflash_path: str = "",
    bdf: str = "",
    enable_ecc: bool | None = None,
    log=print,
) -> int:
    """Stage A100 kit onto bench /opt/a100-kit/ and run interactive flash-vbios + patch-inforom over ssh -t."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        log("REFUSED: remote A100 VBIOS flash requires an interactive TTY")
        return 1
    rec = probe_bench_a100_recovery(cimp_mod, profile, eff, cards, bdf=bdf)
    if not rec.get("ok"):
        log("REFUSED: bench probe failed: %s" % rec.get("error"))
        return 1
    if not rec.get("is_20b5"):
        log("REFUSED: bench GPU is %s (not 0x20b5); burn a100_devid and cold cycle first" % (rec.get("pci_did") or "unknown"))
        return 1
    live_bdf = rec["bdf"]
    nv_local = nvflash_path or str(Path(flasher_path).parent / A100_KIT_NVFLASH_NAME)
    for req_lbl, req_p in (("flasher", flasher_path), ("rom", rom_path), ("nvflash", nv_local), ("snapshot", snap_path)):
        if not req_p or not os.path.isfile(req_p):
            log("REFUSED: missing required %s file: %s (run `cimp a100 fetch-kit` first)" % (req_lbl, req_p))
            return 1
    bk_chk = verify_backup_dir(backup_dir, card=card_label, expected_die_id_sha256=die_id_sha256_from_snapshot(snap_path))
    if not bk_chk["ok"]:
        log("REFUSED: %s" % bk_chk["error"])
        return 1
    _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
    q = cimp_mod.shell_q
    rdir = "/opt/a100-kit"
    self_py = os.path.abspath(__file__)
    log("Staging A100 flash kit onto bench %s:%s ..." % (eff.get("bench_host"), rdir))
    mk = subprocess.run(["ssh"] + batch + ["cimp-bench", "mkdir -p %s/backups %s/ifr-work && chmod 700 %s %s/backups %s/ifr-work" % (rdir, rdir, rdir, rdir, rdir)],
                        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if mk.returncode != 0:
        log("REFUSED: failed to prepare bench %s: %s" % (rdir, mk.stderr.strip()))
        return 1
    files_to_copy = [
        (self_py, "%s/cimp_a100.py" % rdir, "600"),
        (flasher_path, "%s/%s" % (rdir, os.path.basename(flasher_path)), "700"),
        (nv_local, "%s/%s" % (rdir, os.path.basename(nv_local)), "700"),
        (rom_path, "%s/%s" % (rdir, os.path.basename(rom_path)), "600"),
        (snap_path, "%s/%s" % (rdir, os.path.basename(snap_path)), "600"),
        (os.path.join(backup_dir, "manifest.json"), "%s/backups/manifest.json" % rdir, "600"),
        (bk_chk["files"]["stock_rom"]["path"], "%s/backups/%s" % (rdir, os.path.basename(bk_chk["files"]["stock_rom"]["path"])), "600"),
        (bk_chk["files"]["stock_ifr"]["path"], "%s/backups/%s" % (rdir, os.path.basename(bk_chk["files"]["stock_ifr"]["path"])), "600"),
    ]
    for lpath, rpath, mode in files_to_copy:
        cp_r = subprocess.run(["scp"] + batch + ["-q", lpath, "cimp-bench:" + rpath],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if cp_r.returncode != 0:
            log("REFUSED: scp failed for %s: %s" % (os.path.basename(lpath), cp_r.stderr.strip()))
            return 1
        subprocess.run(["ssh"] + batch + ["cimp-bench", "chmod %s %s" % (mode, q(rpath))],
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    bpy = eff.get("bench_py") or "/opt/vfi/venv/bin/python"
    if enable_ecc is None:
        ecc_flag = " --auto-ecc"
    elif enable_ecc:
        ecc_flag = " --enable-ecc"
    else:
        ecc_flag = ""
    remote_cmd = (
        "%s -I %s/cimp_a100.py stage7-flash --bdf %s --card %s "
        "--flasher %s --nvflash %s --rom %s --backup-dir %s/backups "
        "--ifr-backup-dir %s/ifr-work --snapshot %s%s"
        % (
            q(bpy), q(rdir), q(live_bdf), q(card_label),
            q("%s/%s" % (rdir, os.path.basename(flasher_path))),
            q("%s/%s" % (rdir, os.path.basename(nv_local))),
            q("%s/%s" % (rdir, os.path.basename(rom_path))),
            q(rdir), q(rdir), q("%s/%s" % (rdir, os.path.basename(snap_path))),
            ecc_flag,
        )
    )
    log("Opening interactive signal-shielded flash session on %s (%s)..." % (eff.get("bench_host"), live_bdf))
    p = subprocess.run(["ssh", "-t"] + batch + ["cimp-bench", remote_cmd], env=env, check=False)
    return p.returncode


# ------------------------------------------------------------------ live post-A100 verification (verify-live)

VERIFY_LIVE_PY = r'''
import ctypes, fcntl, json, os, re, struct, subprocess, sys, time
from pathlib import Path

gib = int(sys.argv[1])
patterns = int(sys.argv[2])
do_sweep = (sys.argv[3] == "1")
bdf_filter = sys.argv[4] if len(sys.argv) > 4 else ""
state_dir_arg = sys.argv[5] if len(sys.argv) > 5 else ""

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr

out = {"ok": False, "checks": {}, "sweep": None, "errors": []}

rc, smi, err = run([
    "nvidia-smi",
    "--query-gpu=index,pci.bus_id,name,pci.device_id,pci.sub_device_id,vbios_version,memory.total,"
    "pcie.link.gen.current,pcie.link.gen.max,ecc.mode.current,ecc.mode.pending,"
    "ecc.errors.uncorrected.volatile.dram,ecc.errors.uncorrected.volatile.sram,"
    "ecc.errors.corrected.volatile.dram,ecc.errors.corrected.volatile.sram,"
    "remapped_rows.uncorrectable,remapped_rows.correctable,remapped_rows.failure",
    "--format=csv,noheader,nounits",
])
if rc != 0 or not smi.strip():
    out["errors"].append("nvidia-smi failed: " + (err or smi).strip())
    print(json.dumps(out))
    sys.exit(0)

_BDF_RE = re.compile(r"^(?:([0-9a-f]{1,8}):)?([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])$")
_EMBEDDED_BDF_RE = re.compile(
    r"(?:(?<![0-9a-f])([0-9a-f]{1,8}):([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])"
    r"|(?<![0-9a-f])(?<![0-9a-f]:)([0-9a-f]{2}):([0-9a-f]{2})\.([0-7]))(?![0-9a-f])",
    re.IGNORECASE,
)

def _norm_bdf(b):
    s = str(b or "").strip().lower()
    if not s:
        return ""
    m = _BDF_RE.fullmatch(s)
    if not m:
        return ""
    dom_s_raw, bus_s, dev_s, fn_s = m.groups()
    dom_v = int(dom_s_raw, 16) if dom_s_raw else 0
    dom_s = ("%04x" % dom_v) if dom_v <= 0xFFFF else ("%x" % dom_v)
    return "%s:%s:%s.%s" % (dom_s, bus_s, dev_s, fn_s)

def _pci_dev16(raw_id):
    s = str(raw_id or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        v = int(s, 16)
    except ValueError:
        return 0
    return (v >> 16) & 0xFFFF if v > 0xFFFF else (v & 0xFFFF)

GA100_DEVS = {0x20B5, 0x20F1, 0x20F5, 0x20C2, 0x2082}
raw_bdf_filter = str(bdf_filter or "").strip()
want_bdf = _norm_bdf(raw_bdf_filter)
if raw_bdf_filter and not want_bdf:
    out["errors"].append("invalid --bdf format (expected [DDDD:]BB:DD.F): " + raw_bdf_filter)
    print(json.dumps(out))
    sys.exit(0)
raw_lines = [ln for ln in smi.strip().splitlines() if ln.strip()]
rows = []
bad_rows = []
for _raw_ln in raw_lines:
    _r = [c.strip() for c in _raw_ln.split(",")]
    if len(_r) == 18 and _r[0].isascii() and _r[0].isdigit() and _norm_bdf(_r[1]) and _pci_dev16(_r[3]) != 0:
        rows.append(_r)
    else:
        _mentioned = set()
        if len(_r) >= 2:
            _rb = _norm_bdf(_r[1])
            if _rb:
                _mentioned.add(_rb)
        for _m in _EMBEDDED_BDF_RE.finditer(_raw_ln):
            _nb = _norm_bdf(_m.group(0))
            if _nb:
                _mentioned.add(_nb)
        bad_rows.append((_mentioned, ", ".join(_r[:4])))
if not want_bdf:
    for _, _desc in bad_rows:
        out["errors"].append("unreadable nvidia-smi row: " + _desc)
    if out["errors"] or not rows:
        if not out["errors"]:
            out["errors"].append("no valid GPU rows in nvidia-smi output")
        print(json.dumps(out))
        sys.exit(0)
    ga_rows = [r for r in rows if _pci_dev16(r[3]) in GA100_DEVS]
    if len(ga_rows) == 1:
        target = ga_rows[0]
    elif len(ga_rows) > 1:
        out["errors"].append("multiple GA100 GPUs present; pass explicit --bdf")
        print(json.dumps(out))
        sys.exit(0)
    else:
        out["errors"].append("no GA100 GPU found in nvidia-smi (refusing non-GA100 device)")
        print(json.dumps(out))
        sys.exit(0)
else:
    bad_target = [_desc for _bdfs, _desc in bad_rows if want_bdf in _bdfs]
    if bad_target:
        for _desc in bad_target:
            out["errors"].append("unreadable nvidia-smi row: " + _desc)
        print(json.dumps(out))
        sys.exit(0)
    matches = [r for r in rows if _norm_bdf(r[1]) == want_bdf]
    if len(matches) == 1:
        target = matches[0]
    elif len(matches) > 1:
        out["errors"].append("ambiguous BDF match for " + want_bdf)
        print(json.dumps(out))
        sys.exit(0)
    else:
        out["errors"].append("target BDF not found in nvidia-smi")
        for _, _desc in bad_rows:
            out["errors"].append("unreadable nvidia-smi row: " + _desc)
        print(json.dumps(out))
        sys.exit(0)
if _pci_dev16(target[3]) not in GA100_DEVS:
    out["errors"].append("refusing non-GA100 device %s (%s, %s)" % (target[1], target[2], target[3]))
    print(json.dumps(out))
    sys.exit(0)

gpu_idx = int(target[0])
info = {
    "index": gpu_idx,
    "bdf": target[1],
    "name": target[2],
    "pci_device_id": target[3],
    "pci_sub_device_id": target[4],
    "vbios": target[5],
    "memory_mib": int(target[6]) if target[6].isdigit() else target[6],
    "pcie_gen_cur": target[7],
    "pcie_gen_max": target[8],
    "ecc_current": target[9],
    "ecc_pending": target[10],
    "ecc_uncorr_dram_pre": target[11],
    "ecc_uncorr_sram_pre": target[12],
    "ecc_corr_dram_pre": target[13],
    "ecc_corr_sram_pre": target[14],
    "remapped_uncorr": target[15],
    "remapped_corr": target[16],
    "remapped_fail": target[17],
}

# Check BAR1 total and GPU UUID via nvidia-smi -q
rc_q, q_out, q_err = run(["nvidia-smi", "-i", str(gpu_idx), "-q"])
m_bar1 = re.search(r"BAR1 Memory Usage\s+Total\s*:\s*(\d+)\s*MiB", q_out) if rc_q == 0 else None
info["bar1_mib"] = int(m_bar1.group(1)) if m_bar1 else None
m_uuid = re.search(r"GPU UUID\s*:\s*(\S+)", q_out) if rc_q == 0 else None
_luuid = m_uuid.group(1).strip() if m_uuid else ""
if rc_q != 0 or info["bar1_mib"] is None:
    out["errors"].append("BAR1 size unreadable from nvidia-smi -q (rc=%d)" % rc_q)

# Auto-size sweep GiB when gib <= 0 (75 GiB for 0x20B5 80GB; ~90% VRAM for 0x20F1 40/48GB)
_dev_up = str(info.get("pci_device_id", "")).upper()
if gib <= 0:
    if "20F1" in _dev_up:
        _mm = info.get("memory_mib")
        gib = max(1, int((_mm * 0.90) // 1024)) if isinstance(_mm, int) and _mm > 0 else 36
    else:
        gib = 75

# On 0x20F1, perform strictly read-only ECID (if /dev/gpcprobe is loaded) and target-host 10 GB workspace lookup
if "20F1" in _dev_up:
    _live_ecid = ""
    _tb_norm = _norm_bdf(info.get("bdf", ""))
    try:
        if _tb_norm.startswith("0000:") and os.path.exists("/dev/gpcprobe"):
            _p = _tb_norm.split(":")
            _bus = int(_p[1], 16)
            _dev_s, _fn_s = _p[2].split(".")
            _tcode = ((_bus & 0xFF) << 8) | ((int(_dev_s, 16) & 0x1F) << 3) | (int(_fn_s, 16) & 0x7)
            _gp_info_ioc = (0 << 30) | (0 << 16) | (ord("G") << 8) | 1
            _gp_rd32_ioc = (3 << 30) | (12 << 16) | (ord("G") << 8) | 2
            _fd = os.open("/dev/gpcprobe", os.O_RDWR)
            try:
                _ib = bytearray(4 + 32 * 4)
                fcntl.ioctl(_fd, _gp_info_ioc, _ib, True)
                _cnt, *_bdfs = struct.unpack("<33I", _ib)
                _cards = [b for b in _bdfs[:_cnt] if b]
                if _tcode in _cards:
                    _gidx = _cards.index(_tcode)
                    _regs = (
                        ("vendor", 0x82025C), ("fab", 0x820260), ("lot0", 0x820264),
                        ("lot1", 0x820268), ("wafer", 0x82026C), ("x", 0x820270), ("y", 0x820274),
                    )
                    def _rd32(_off):
                        _rb = bytearray(struct.pack("<III", _gidx, _off, 0))
                        fcntl.ioctl(_fd, _gp_rd32_ioc, _rb, True)
                        return struct.unpack_from("<I", _rb, 8)[0]
                    _r1 = {k: _rd32(a) for k, a in _regs}
                    _r2 = {k: _rd32(a) for k, a in _regs}
                    if _r1 == _r2 and any(_r1.values()) and not any(
                        (v == 0xFFFFFFFF or (v & 0xFFFF0000) in (0xBADF0000, 0xBAD00000)) for v in _r1.values()
                    ):
                        _lot = (_r1["lot1"] << 32) | _r1["lot0"]
                        _live_ecid = "L%X-W%d-X%d-Y%d" % (_lot, _r1["wafer"], _r1["x"], _r1["y"])
            finally:
                os.close(_fd)
    except Exception:
        _live_ecid = ""

    # Read-only workspace lookup on THIS host (bench in remote mode, local host in --local mode)
    if state_dir_arg:
        _ws_root = Path(state_dir_arg)
    elif os.environ.get("CIMP_10G_WORKSPACE", "").strip():
        _ws_root = Path(os.environ["CIMP_10G_WORKSPACE"].strip())
    elif os.environ.get("CMPCTL_WORKSPACE", "").strip():
        _ws_root = Path(os.environ["CMPCTL_WORKSPACE"].strip())
    elif os.environ.get("CIMP_CONFIG_DIR", "").strip():
        _ws_root = Path(os.environ["CIMP_CONFIG_DIR"].strip()) / "ten-gb"
    elif os.environ.get("XDG_CONFIG_HOME", "").strip():
        _ws_root = Path(os.environ["XDG_CONFIG_HOME"].strip()) / "cimp" / "ten-gb"
    else:
        _ws_root = Path.home() / ".config" / "cimp" / "ten-gb"
    def _rd_j(_fp):
        try:
            if _fp.is_symlink() or not _fp.is_file():
                return None
            _o = json.loads(_fp.read_text(encoding="utf-8"))
            return _o if isinstance(_o, dict) else None
        except (OSError, ValueError):
            return None
    def _pos_i(_v):
        return int(_v) if isinstance(_v, int) and not isinstance(_v, bool) and _v > 0 else 0
    def _sm_from_rec(_rec):
        _cvp = _rec.get("last_cold_verify_path")
        if isinstance(_cvp, str) and _cvp:
            _cv = _rd_j(Path(_cvp))
            if _cv is not None and _cv.get("passed") is True:
                for _k in ("sm_status_now", "expected_sm_count", "sms_active", "sm_after"):
                    _n = _pos_i(_cv.get(_k))
                    if _n:
                        return _n
        _n = _pos_i(_rec.get("expected_sm_count"))
        if _n:
            return _n
        _pp = _rec.get("latest_plan")
        if isinstance(_pp, str) and _pp:
            _pl = _rd_j(Path(_pp))
            if _pl is not None:
                _ff = _pl.get("ff") if isinstance(_pl.get("ff"), dict) else {}
                _fs = _ff.get("summary") if isinstance(_ff.get("summary"), dict) else {}
                for _cand in (_fs.get("sm_after"), _fs.get("sms_after"), _pl.get("expected_sm_count"), _pl.get("expected_sm")):
                    _n = _pos_i(_cand)
                    if _n:
                        return _n
        return 0
    _ws_sm = 0
    _ws_src = ""
    _ws_rsn = ""
    _cdir = _ws_root / "cards"
    _all_recs = []
    try:
        if not _cdir.is_symlink() and _cdir.is_dir():
            for _ent in sorted(_cdir.iterdir()):
                if _ent.is_symlink() or not _ent.is_dir():
                    continue
                _rc = _rd_j(_ent / "card.json")
                if _rc is not None:
                    _all_recs.append(_rc)
    except OSError:
        _all_recs = []
    if _live_ecid:
        _em = [r for r in _all_recs if str(r.get("ecid") or "").strip() == _live_ecid]
        if len(_em) == 1:
            _ws_sm = _sm_from_rec(_em[0])
            _ws_src = "live_die_id" if _ws_sm else ""
            if not _ws_sm:
                _ws_rsn = "workspace record for live die ID has no verified SM count"
        elif len(_em) > 1:
            _ws_rsn = "ambiguous workspace records for live die ID"
        else:
            _ws_rsn = "no workspace record matched live die ID"
    else:
        _um = [
            r for r in _all_recs
            if _luuid and str(r.get("last_gpu_uuid") or r.get("gpu_uuid") or "").strip() == _luuid
        ]
        if len(_um) == 1:
            _ws_sm = _sm_from_rec(_um[0])
            _ws_src = "gpu_uuid" if _ws_sm else ""
            if not _ws_sm:
                _ws_rsn = "workspace record matched by GPU UUID has no verified SM count"
        elif len(_um) > 1:
            _ws_rsn = "ambiguous workspace records for GPU UUID"
        else:
            _bm = []
            for _r in _all_recs:
                if _norm_bdf(str(_r.get("last_bdf") or "")) != _tb_norm:
                    continue
                _ru = str(_r.get("last_gpu_uuid") or _r.get("gpu_uuid") or "").strip()
                if _luuid and _ru and _ru != _luuid:
                    continue
                _sku = _r.get("sku_id")
                if isinstance(_sku, str):
                    try:
                        _sku = int(_sku, 0)
                    except ValueError:
                        _sku = None
                if isinstance(_sku, int) and (_sku & 0xFFFF) not in (0x2082, 0x20F1):
                    continue
                _bm.append(_r)
            if len(_bm) == 1:
                _ws_sm = _sm_from_rec(_bm[0])
                _ws_src = "bdf:" + _tb_norm if _ws_sm else ""
                if not _ws_sm:
                    _ws_rsn = "workspace record at %s has no verified SM count" % _tb_norm
            elif len(_bm) > 1:
                _ws_rsn = "ambiguous: %d workspace records match BDF %s" % (len(_bm), _tb_norm)
            else:
                _ws_rsn = "no 10 GB workspace record matched on target host"
    info["ws_lookup_done"] = True
    info["ws_expected_sm"] = _ws_sm
    info["ws_expected_sm_source"] = _ws_src
    info["ws_lookup_reason"] = _ws_rsn

# Query SM count + optionally run 4-pattern HBM2e ECC sweep via libcuda.so.1
# Resolve CUDA device strictly by PCI Bus ID (never nvidia-smi ordinal) and check every return code explicitly.
sm_count = None
sweep = None
def _ck(rc_val, op_name):
    if rc_val != 0:
        raise RuntimeError("%s failed rc=%d" % (op_name, rc_val))
try:
    cu = ctypes.CDLL("libcuda.so.1")
    cu.cuInit.argtypes = [ctypes.c_uint]
    cu.cuInit.restype = ctypes.c_int
    cu.cuDeviceGetByPCIBusId.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_char_p]
    cu.cuDeviceGetByPCIBusId.restype = ctypes.c_int
    cu.cuDeviceGetPCIBusId.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
    cu.cuDeviceGetPCIBusId.restype = ctypes.c_int
    cu.cuDeviceGetAttribute.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_int, ctypes.c_int]
    cu.cuDeviceGetAttribute.restype = ctypes.c_int
    _ck(cu.cuInit(0), "cuInit")
    dev = ctypes.c_int()
    target_bdf_raw = str(info["bdf"]).strip()
    target_bdf_norm = _norm_bdf(target_bdf_raw)
    rc_dev = -1
    for cand in (target_bdf_raw, target_bdf_norm):
        if cand:
            rc_dev = cu.cuDeviceGetByPCIBusId(ctypes.byref(dev), cand.encode("ascii"))
            if rc_dev == 0:
                break
    if rc_dev != 0:
        raise RuntimeError("cuDeviceGetByPCIBusId(%s) failed rc=%d" % (target_bdf_raw, rc_dev))
    buf = ctypes.create_string_buffer(64)
    _ck(cu.cuDeviceGetPCIBusId(buf, 64, dev), "cuDeviceGetPCIBusId")
    cuda_bdf = buf.value.decode("ascii", errors="replace").strip()
    info["cuda_bdf"] = cuda_bdf
    if _norm_bdf(cuda_bdf) != target_bdf_norm:
        raise RuntimeError("CUDA PCI bus ID mismatch: got %s expected %s" % (cuda_bdf, target_bdf_raw))
    sm = ctypes.c_int()
    if cu.cuDeviceGetAttribute(ctypes.byref(sm), 16, dev) == 0:
        sm_count = sm.value
    info["sm_count"] = sm_count
    if sm_count is None or sm_count <= 0:
        out["errors"].append("CUDA SM count query failed for %s" % cuda_bdf)

    if do_sweep:
        ctx = ctypes.c_void_p()
        cu.cuCtxCreate_v2.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint, ctypes.c_int]
        cu.cuCtxCreate_v2.restype = ctypes.c_int
        _ck(cu.cuCtxCreate_v2(ctypes.byref(ctx), 0, dev), "cuCtxCreate_v2")
        cu.cuMemAlloc_v2.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t]
        cu.cuMemAlloc_v2.restype = ctypes.c_int
        cu.cuMemFree_v2.argtypes = [ctypes.c_uint64]
        cu.cuMemFree_v2.restype = ctypes.c_int
        cu.cuMemsetD32_v2.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_size_t]
        cu.cuMemsetD32_v2.restype = ctypes.c_int
        cu.cuMemcpyDtoD_v2.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_size_t]
        cu.cuMemcpyDtoD_v2.restype = ctypes.c_int
        cu.cuCtxSynchronize.argtypes = []
        cu.cuCtxSynchronize.restype = ctypes.c_int
        cu.cuCtxDestroy_v2.argtypes = [ctypes.c_void_p]
        cu.cuCtxDestroy_v2.restype = ctypes.c_int
        nbytes = gib * (1024 ** 3)
        half = nbytes // 2
        dptr = ctypes.c_uint64()
        try:
            rc_a = cu.cuMemAlloc_v2(ctypes.byref(dptr), nbytes)
            if rc_a != 0:
                out["errors"].append("cuMemAlloc_v2(%d GiB) failed rc=%d" % (gib, rc_a))
            else:
                try:
                    pats = [0x00000000, 0xFFFFFFFF, 0x55555555, 0xAAAAAAAA][:max(1, patterns)]
                    t0 = time.monotonic()
                    for pat in pats:
                        _ck(cu.cuMemsetD32_v2(dptr.value, pat, nbytes // 4), "cuMemsetD32_v2")
                        _ck(cu.cuMemcpyDtoD_v2(dptr.value + half, dptr.value, half), "cuMemcpyDtoD_v2")
                    _ck(cu.cuCtxSynchronize(), "cuCtxSynchronize")
                    dt = max(1e-6, time.monotonic() - t0)
                    total_gib = gib * len(pats)
                    traffic_gib = 2.0 * total_gib
                    sweep = {
                        "gib_per_pattern": gib,
                        "patterns": len(pats),
                        "total_gib": total_gib,
                        "elapsed_s": round(dt, 3),
                        "bandwidth_gibs": round(traffic_gib / dt, 1),
                    }
                finally:
                    cu.cuMemFree_v2(dptr.value)
        finally:
            cu.cuCtxDestroy_v2(ctx)
except Exception as e:
    out["errors"].append("CUDA sweep error: %s" % e)

# Post-sweep ECC & Xid check (fail closed on probe failure)
rc2, smi2, err2 = run([
    "nvidia-smi", "-i", str(gpu_idx),
    "--query-gpu=ecc.errors.uncorrected.volatile.dram,ecc.errors.uncorrected.volatile.sram,"
    "ecc.errors.corrected.volatile.dram,ecc.errors.corrected.volatile.sram,"
    "remapped_rows.uncorrectable,remapped_rows.correctable,remapped_rows.failure",
    "--format=csv,noheader,nounits",
])
if rc2 == 0 and smi2.strip():
    r2 = [c.strip() for c in smi2.strip().splitlines()[0].split(",")]
    if len(r2) >= 7:
        info["ecc_post_ok"] = True
        info["ecc_uncorr_dram_post"] = r2[0]
        info["ecc_uncorr_sram_post"] = r2[1]
        info["ecc_corr_dram_post"] = r2[2]
        info["ecc_corr_sram_post"] = r2[3]
        info["remapped_uncorr_post"] = r2[4]
        info["remapped_corr_post"] = r2[5]
        info["remapped_fail_post"] = r2[6]
    else:
        info["ecc_post_ok"] = False
        out["errors"].append("post-sweep ECC query returned %d columns (expected 7)" % len(r2))
else:
    info["ecc_post_ok"] = False
    out["errors"].append("post-sweep ECC query failed (rc=%d): %s" % (rc2, (err2 or smi2).strip()))

rc_d, dmesg_out, dmesg_err = run(["dmesg"])
if rc_d == 0:
    xids = [ln for ln in dmesg_out.splitlines() if "NVRM: Xid" in ln]
    info["dmesg_ok"] = True
    info["xid_count"] = len(xids)
    info["xid_tail"] = xids[-5:]
else:
    info["dmesg_ok"] = False
    info["xid_count"] = None
    info["xid_tail"] = []
    out["errors"].append("dmesg probe failed (rc=%d): %s" % (rc_d, (dmesg_err or dmesg_out).strip()))

out["sweep_requested"] = do_sweep
out["requested_gib"] = gib if do_sweep else 0
out["requested_patterns"] = patterns if do_sweep else 0
out["checks"] = info
out["sweep"] = sweep
out["ok"] = (len(out["errors"]) == 0)
print(json.dumps(out))
'''


def _canon_verify_bdf(raw: str) -> str:
    """Normalize nvidia-smi 8-hex-domain or standard 4-hex-domain BDFs for read-only workspace matching."""
    s = str(raw or "").strip().lower()
    m = re.fullmatch(r"([0-9a-f]{1,8}):([0-9a-f]{2}):([01][0-9a-f])\.([0-7])", s)
    if not m:
        return s
    dom = int(m.group(1), 16)
    dom_s = "%04x" % dom if dom <= 0xFFFF else "%08x" % dom
    return "%s:%s:%s.%s" % (dom_s, m.group(2), m.group(3), m.group(4))


def _pos_int(val) -> int:
    return int(val) if isinstance(val, int) and not isinstance(val, bool) and val > 0 else 0


def _read_regular_json(path: Path) -> dict | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError):
        return None


def _extract_10g_rec_sm(rec: dict) -> int:
    # 1. Cold-verify receipt (highest authority: verified post-burn silicon readback).
    cvp = rec.get("last_cold_verify_path")
    if isinstance(cvp, str) and cvp:
        cv = _read_regular_json(Path(cvp))
        if cv is not None and cv.get("passed") is True:
            for k in ("sm_status_now", "expected_sm_count", "sms_active", "sm_after"):
                n = _pos_int(cv.get(k))
                if n:
                    return n
    # 2. Card-level expected_sm_count saved by verify-cold.
    n = _pos_int(rec.get("expected_sm_count"))
    if n:
        return n
    # 3. Latest FF plan summary (ff.summary.sm_after).
    pp = rec.get("latest_plan")
    if isinstance(pp, str) and pp:
        pl = _read_regular_json(Path(pp))
        if pl is not None:
            ff = pl.get("ff") if isinstance(pl.get("ff"), dict) else {}
            ff_sum = ff.get("summary") if isinstance(ff.get("summary"), dict) else {}
            for cand in (ff_sum.get("sm_after"), ff_sum.get("sms_after"), pl.get("expected_sm_count"), pl.get("expected_sm")):
                n = _pos_int(cand)
                if n:
                    return n
    return 0


def _resolve_10g_workspace_root(state_dir: str = "") -> Path:
    """Resolve 10 GB workspace root using the exact FleetWorkspace.open priority (strictly read-only)."""
    if state_dir:
        return Path(state_dir)
    if os.environ.get("CIMP_10G_WORKSPACE", "").strip():
        return Path(os.environ["CIMP_10G_WORKSPACE"].strip())
    if os.environ.get("CMPCTL_WORKSPACE", "").strip():
        return Path(os.environ["CMPCTL_WORKSPACE"].strip())
    if os.environ.get("CIMP_CONFIG_DIR", "").strip():
        return Path(os.environ["CIMP_CONFIG_DIR"].strip()) / "ten-gb"
    if os.environ.get("XDG_CONFIG_HOME", "").strip():
        return Path(os.environ["XDG_CONFIG_HOME"].strip()) / "cimp" / "ten-gb"
    return Path.home() / ".config" / "cimp" / "ten-gb"


def _lookup_10g_expected_sm(
    bdf: str,
    state_dir: str = "",
    *,
    ecid: str = "",
    gpu_uuid: str = "",
) -> int:
    """Read-only lookup of expected SM count from a 10 GB workspace (ECID -> GPU UUID -> unique 10 GB BDF)."""
    ws_root = _resolve_10g_workspace_root(state_dir)
    cards_dir = ws_root / "cards"
    all_recs: list[dict] = []
    try:
        if cards_dir.is_symlink() or not cards_dir.is_dir():
            return 0
        for entry in sorted(cards_dir.iterdir()):
            if entry.is_symlink() or not entry.is_dir():
                continue
            rec = _read_regular_json(entry / "card.json")
            if rec is not None:
                all_recs.append(rec)
    except OSError:
        return 0
    ecid_s = str(ecid or "").strip()
    if ecid_s:
        em = [r for r in all_recs if str(r.get("ecid") or "").strip() == ecid_s]
        return _extract_10g_rec_sm(em[0]) if len(em) == 1 else 0
    uuid_s = str(gpu_uuid or "").strip()
    if uuid_s:
        um = [r for r in all_recs if str(r.get("last_gpu_uuid") or r.get("gpu_uuid") or "").strip() == uuid_s]
        if len(um) == 1:
            return _extract_10g_rec_sm(um[0])
        if len(um) > 1:
            return 0
    target = _canon_verify_bdf(bdf)
    if not target:
        return 0
    matches = []
    for rec in all_recs:
        if _canon_verify_bdf(str(rec.get("last_bdf") or "")) != target:
            continue
        ru = str(rec.get("last_gpu_uuid") or rec.get("gpu_uuid") or "").strip()
        if uuid_s and ru and ru != uuid_s:
            continue
        sku = rec.get("sku_id")
        if isinstance(sku, str):
            try:
                sku = int(sku, 0)
            except ValueError:
                sku = None
        if isinstance(sku, int) and (sku & 0xFFFF) not in (0x2082, 0x20F1):
            continue
        matches.append(rec)
    return _extract_10g_rec_sm(matches[0]) if len(matches) == 1 else 0


_PRIV_UUID_RE = re.compile(r"GPU-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}|GPU-[A-Za-z0-9-]{6,}")
_PRIV_ECID_RE = re.compile(r"\bL[0-9A-Fa-f]+-W\d+-X\d+-Y\d+\b")


def _redact_verify_text(text: str) -> str:
    s = _PRIV_UUID_RE.sub("<redacted-gpu-uuid>", str(text or ""))
    return _PRIV_ECID_RE.sub("<redacted-die-id>", s)


def _auto_verify_gib(pci_device_id: str, memory_mib) -> int:
    """Return family-aware default sweep GiB (~90% VRAM for 0x20F1, 75 GiB for 0x20B5)."""
    if "20F1" in str(pci_device_id or "").upper():
        if isinstance(memory_mib, int) and not isinstance(memory_mib, bool) and memory_mib > 0:
            return max(1, int((memory_mib * 0.90) // 1024))
        return 36
    return 75


def evaluate_live_a100_report(
    data: dict,
    expect_sm: int = 0,
    require_gen4: bool = False,
    require_sweep: bool | None = None,
    expect_gib: int = 0,
    expect_patterns: int = 0,
    allow_unverified_sm: bool = False,
    allow_ecc_disabled: bool = False,
) -> tuple[bool, list[str]]:
    """Evaluate a verify-live JSON probe dictionary against converted A100 80GB (0x20B5) or 40/48GB (0x20F1) criteria."""
    errs = list(data.get("errors") or [])
    c = data.get("checks") or {}
    if not isinstance(c, dict) or not c:
        return False, errs or ["empty probe report"]
    dev_id_up = str(c.get("pci_device_id", "")).upper()
    is_80g = "20B5" in dev_id_up
    is_40g = "20F1" in dev_id_up
    if is_80g:
        if "1533" not in str(c.get("pci_sub_device_id", "")).upper():
            errs.append("PCI subsys ID %r is not 0x1533" % (c.get("pci_sub_device_id"),))
    elif is_40g:
        if "145F" not in str(c.get("pci_sub_device_id", "")).upper():
            errs.append("PCI subsys ID %r is not 0x145F (expected HPE A100-PCIE-40GB/48GB)" % (c.get("pci_sub_device_id"),))
    else:
        errs.append(
            "PCI device ID %r is not a converted A100 (expected 0x20B5 for 8 GB -> A100-80GB or 0x20F1 for "
            "10 GB -> A100-40GB/48GB; for 10 GB qualification see `cimp diag qualify`)" % (c.get("pci_device_id"),)
        )
    vb = str(c.get("vbios") or "").strip()
    if (
        not vb
        or vb.lower() in ("n/a", "[n/a]", "none", "unknown", "[not supported]", "not supported")
        or not re.match(r"^[0-9A-Fa-f]{2}(?:\.[0-9A-Fa-f]{2}){3,4}$", vb)
    ):
        errs.append("VBIOS %r is missing, truncated, or unreadable" % (c.get("vbios"),))
    mem = c.get("memory_mib")
    bar1 = c.get("bar1_mib")
    if is_40g:
        if isinstance(mem, bool) or not isinstance(mem, int) or not ((40000 <= mem <= 42500) or (48000 <= mem <= 50500)):
            errs.append("memory_mib %r invalid for A100-PCIE-40GB/48GB (expected 40960 MiB or 49152 MiB)" % (mem,))
        if isinstance(bar1, bool) or not isinstance(bar1, int):
            errs.append("BAR1 size missing/unreadable (expected >= 64 GiB)")
        elif bar1 < 60000:
            errs.append("BAR1 %d MiB < 64 GiB" % bar1)
    elif is_80g:
        if isinstance(mem, bool) or not isinstance(mem, int) or mem < 80000:
            errs.append("memory_mib %r < 80000 (expected 81920 MiB)" % (mem,))
        if isinstance(bar1, bool) or not isinstance(bar1, int):
            errs.append("BAR1 size missing/unreadable (expected >= 128 GiB)")
        elif bar1 < 120000:
            errs.append("BAR1 %d MiB < 128 GiB" % bar1)
    ecc_cur_low = str(c.get("ecc_current", "")).strip().lower()
    ecc_is_disabled = (ecc_cur_low == "disabled")
    if ecc_cur_low != "enabled":
        if not (allow_ecc_disabled and ecc_is_disabled):
            hint = "; pass --allow-ecc-disabled on non-ECC cards" if ecc_is_disabled else ""
            errs.append("HW ECC Current=%r (expected Enabled%s)" % (c.get("ecc_current"), hint))
    if require_gen4 and str(c.get("pcie_gen_max", "")).strip() != "4":
        errs.append("PCIe max gen=%r (expected 4)" % (c.get("pcie_gen_max"),))
    sm = c.get("sm_count")
    if isinstance(sm, bool) or not isinstance(sm, int) or sm <= 0:
        errs.append("SM count=%r unavailable" % (sm,))
    elif expect_sm and sm != expect_sm:
        errs.append("SM count=%r (expected %d)" % (sm, expect_sm))
    elif is_40g and not expect_sm and not allow_unverified_sm:
        rsn = _redact_verify_text(str(c.get("ws_lookup_reason") or "").strip())
        extra = ("; " + rsn) if rsn else ""
        errs.append(
            "SM count NOT verified for 0x20F1 (live=%r%s; pass --expect-sm <N>, --state-dir <dir>, "
            "or --allow-unverified-sm)" % (sm, extra)
        )
    if not (allow_ecc_disabled and ecc_is_disabled):
        if c.get("ecc_post_ok") is False:
            errs.append("post-sweep ECC telemetry probe failed")
        for k in ("ecc_uncorr_dram_post", "ecc_uncorr_sram_post", "ecc_corr_dram_post", "ecc_corr_sram_post",
                  "remapped_uncorr_post", "remapped_corr_post"):
            raw_v = c.get(k)
            val = str(raw_v).strip() if raw_v is not None else ""
            if val != "0":
                errs.append("%s=%r (expected '0')" % (k, raw_v))
        rf_raw = c.get("remapped_fail_post")
        rf_val = str(rf_raw).strip().lower() if rf_raw is not None else ""
        if rf_val not in ("no", "0"):
            errs.append("remapped_rows.failure=%r (expected 'No')" % (rf_raw,))
    if c.get("dmesg_ok") is False:
        errs.append("dmesg probe failed (Xids unverified)")
    xid_cnt = c.get("xid_count")
    if isinstance(xid_cnt, bool) or not isinstance(xid_cnt, int) or xid_cnt < 0:
        errs.append("dmesg Xid count=%r unavailable (expected 0)" % (xid_cnt,))
    elif xid_cnt > 0:
        errs.append("dmesg shows %d NVIDIA Xid(s)" % xid_cnt)
    need_sweep = bool(data.get("sweep_requested")) if require_sweep is None else bool(require_sweep)
    if need_sweep:
        sw = data.get("sweep")
        want_gib = int(expect_gib or data.get("requested_gib") or 0)
        want_pats = int(expect_patterns or data.get("requested_patterns") or 0)
        if not isinstance(sw, dict):
            errs.append("HBM2e ECC sweep missing or incomplete")
        else:
            got_gib = sw.get("gib_per_pattern")
            got_pats = sw.get("patterns")
            got_tot = sw.get("total_gib")
            got_bw = sw.get("bandwidth_gibs")
            got_dt = sw.get("elapsed_s")
            if isinstance(got_gib, bool) or not isinstance(got_gib, int) or got_gib <= 0:
                errs.append("sweep.gib_per_pattern=%r invalid" % (got_gib,))
            elif want_gib > 0 and got_gib != want_gib:
                errs.append("sweep.gib_per_pattern=%d != requested %d GiB" % (got_gib, want_gib))
            if isinstance(got_pats, bool) or not isinstance(got_pats, int) or got_pats <= 0:
                errs.append("sweep.patterns=%r invalid" % (got_pats,))
            elif want_pats > 0 and got_pats != want_pats:
                errs.append("sweep.patterns=%d != requested %d" % (got_pats, want_pats))
            if isinstance(got_tot, bool) or not isinstance(got_tot, int) or got_tot <= 0:
                errs.append("sweep.total_gib=%r invalid" % (got_tot,))
            elif isinstance(got_gib, int) and isinstance(got_pats, int) and not isinstance(got_gib, bool) and not isinstance(got_pats, bool):
                if got_tot != got_gib * got_pats:
                    errs.append("sweep.total_gib=%d != %d * %d" % (got_tot, got_gib, got_pats))
                elif want_gib > 0 and want_pats > 0 and got_tot != want_gib * want_pats:
                    errs.append("sweep.total_gib=%d != requested %d GiB" % (got_tot, want_gib * want_pats))
            if (
                isinstance(got_bw, bool)
                or not isinstance(got_bw, (int, float))
                or not math.isfinite(got_bw)
                or got_bw <= 0
            ):
                errs.append("sweep.bandwidth_gibs=%r invalid (must be finite > 0)" % (got_bw,))
            if (
                isinstance(got_dt, bool)
                or not isinstance(got_dt, (int, float))
                or not math.isfinite(got_dt)
                or got_dt <= 0
            ):
                errs.append("sweep.elapsed_s=%r invalid (must be finite > 0)" % (got_dt,))
    return len(errs) == 0, errs


def _cmd_verify_live(a, cimp_mod=None, profile: str = "default") -> int:
    if a.mock_json:
        with open(a.mock_json, encoding="utf-8") as fh:
            data = json.load(fh)
    elif a.local:
        _st_arg = str(getattr(a, "state_dir", "") or "")
        _lcmd = [
            sys.executable, "-I", "-c", VERIFY_LIVE_PY, str(a.gib), str(a.patterns),
            "0" if a.no_sweep else "1", a.bdf or "",
        ]
        if _st_arg:
            _lcmd.append(_st_arg)
        p = subprocess.run(_lcmd, capture_output=True, text=True, timeout=180)
        if p.returncode != 0 or not p.stdout.strip():
            print("FAIL: local verify-live probe failed (rc=%d)" % p.returncode)
            return 1
        data = json.loads(p.stdout.strip().splitlines()[-1])
    else:
        if cimp_mod is None:
            print("FAIL: SSH verify-live requires cimp profile context (or pass --local)")
            return 2
        eff, _src, _cards = cimp_mod.resolve(profile)
        cimp_mod.ensure_session_ssh_password(profile, eff)
        _gen, env, batch = cimp_mod.bench_env(profile, eff, _cards)
        _st_arg = str(getattr(a, "state_dir", "") or "")
        py_cmd = "python3 -I -c %s %d %d %d %s%s" % (
            shlex.quote(VERIFY_LIVE_PY), int(a.gib), int(a.patterns),
            0 if a.no_sweep else 1, shlex.quote(a.bdf or ""),
            (" " + shlex.quote(_st_arg)) if _st_arg else "",
        )
        p = subprocess.run(
            ["ssh"] + batch + ["cimp-bench", py_cmd],
            env=env, capture_output=True, text=True, timeout=180,
        )
        if p.returncode != 0 or not p.stdout.strip():
            print("FAIL: remote verify-live probe failed (rc=%d)" % p.returncode)
            return 1
        data = json.loads(p.stdout.strip().splitlines()[-1])

    eff_expect_sm = int(a.expect_sm or 0)
    c_chk = data.get("checks") or {}
    is_40g_live = isinstance(c_chk, dict) and "20F1" in str(c_chk.get("pci_device_id", "")).upper()
    if eff_expect_sm == 0 and is_40g_live:
        # Trust the target-host probe lookup in both --local and remote modes (never re-run a
        # BDF-only fallback on the controller after VERIFY_LIVE_PY already checked live die ID).
        bench_sm = _pos_int(c_chk.get("ws_expected_sm"))
        if bench_sm:
            eff_expect_sm = bench_sm
        elif a.mock_json and not bool(c_chk.get("ws_lookup_done")):
            st_dir = str(getattr(a, "state_dir", "") or "")
            has_ws_env = bool(
                st_dir
                or os.environ.get("CIMP_10G_WORKSPACE", "").strip()
                or os.environ.get("CMPCTL_WORKSPACE", "").strip()
            )
            if has_ws_env and "live die id" not in str(c_chk.get("ws_lookup_reason") or "").lower():
                eff_expect_sm = _lookup_10g_expected_sm(
                    str(c_chk.get("bdf") or a.bdf or ""),
                    state_dir=st_dir,
                    ecid=str(c_chk.get("ecid") or ""),
                    gpu_uuid=str(c_chk.get("gpu_uuid") or ""),
                )
    if a.no_sweep:
        eff_expect_gib = 0
    elif int(a.gib or 0) > 0:
        eff_expect_gib = int(a.gib)
    else:
        eff_expect_gib = _auto_verify_gib(
            str(c_chk.get("pci_device_id", "")) if isinstance(c_chk, dict) else "",
            c_chk.get("memory_mib") if isinstance(c_chk, dict) else None,
        )
    allow_unv = bool(getattr(a, "allow_unverified_sm", False))
    allow_ecc_off = bool(getattr(a, "allow_ecc_disabled", False))
    ok, errs = evaluate_live_a100_report(
        data,
        expect_sm=eff_expect_sm,
        require_gen4=bool(a.require_gen4),
        require_sweep=(not bool(a.no_sweep)),
        expect_gib=eff_expect_gib,
        expect_patterns=0 if a.no_sweep else int(a.patterns),
        allow_unverified_sm=allow_unv,
        allow_ecc_disabled=allow_ecc_off,
    )
    clean_checks = data.get("checks")
    if isinstance(clean_checks, dict):
        clean_checks = dict(clean_checks)
        clean_checks.pop("gpu_uuid", None)
        clean_checks.pop("ecid", None)
        for _rk in ("ws_expected_sm_source", "ws_lookup_reason"):
            if isinstance(clean_checks.get(_rk), str):
                clean_checks[_rk] = _redact_verify_text(clean_checks[_rk])
    clean_errs = [_redact_verify_text(e) for e in errs]
    result = {"pass": ok, "errors": clean_errs, "checks": clean_checks, "sweep": data.get("sweep")}
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        c = data.get("checks") or {}
        sw = data.get("sweep")
        print("A100 LIVE VERIFY: %s" % ("PASS" if ok else "FAIL"))
        print("  GPU:   %s (%s) | ID=%s subsys=%s | VBIOS=%s" % (
            c.get("name"), c.get("bdf"), c.get("pci_device_id"), c.get("pci_sub_device_id"), c.get("vbios")))
        print("  Specs: %s MiB VRAM | BAR1=%s MiB | SMs=%s | PCIe Gen%s/%s | HW ECC=%s" % (
            c.get("memory_mib"), c.get("bar1_mib"), c.get("sm_count"),
            c.get("pcie_gen_cur"), c.get("pcie_gen_max"), c.get("ecc_current")))
        if sw:
            print("  Sweep: %d GiB (%dx %d GiB) in %.3fs -> %.1f GiB/s | post-ECC DRAM=%s/%s SRAM=%s/%s | Xids=%s" % (
                sw["total_gib"], sw["patterns"], sw["gib_per_pattern"], sw["elapsed_s"], sw["bandwidth_gibs"],
                c.get("ecc_uncorr_dram_post", "?"), c.get("ecc_corr_dram_post", "?"),
                c.get("ecc_uncorr_sram_post", "?"), c.get("ecc_corr_sram_post", "?"),
                c.get("xid_count", "?")))
        if is_40g_live and eff_expect_sm <= 0 and allow_unv:
            print("  NOTE:  SM count NOT verified (--allow-unverified-sm)")
        for e in clean_errs:
            print("  ERROR: %s" % e)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cimp a100", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="a100_cmd", required=True)

    p = sub.add_parser("preflight", help="verify 128 GiB 64-bit MMIO, ReBAR, driverless 0x0302, ELF64 flasher, ROM, backups")
    p.add_argument("--bdf", default="", help="target GPU PCI BDF (e.g. 0000:0c:00.0)")
    p.add_argument("--card", default="", help="card label")
    p.add_argument("--flasher", default="", help="path to Linux x86-64 nvflashk or nvflash binary (default: autoloaded kit)")
    p.add_argument("--rom", default="", help="path to signed full SPI A100 0x20B5 ROM (default: autoloaded kit)")
    p.add_argument("--backup-dir", default="", help="directory containing stock .rom, .ifr, and manifest.json (default: profile backup dir)")
    p.add_argument("--snapshot", default="", help="optional cold snapshot JSON to enforce die-ID match against backup manifest")
    p.add_argument("--check-list", action="store_true", help="also run <flasher> --list and require target BDF")
    p.add_argument("--local", action="store_true", help="probe the local host instead of SSHing to the profile bench_host")
    p.add_argument("--iomem-file", default="", help="offline test override for /proc/iomem")
    p.add_argument("--lspci-file", default="", help="offline test override for lspci -vv output")
    p.add_argument("--modules-file", default="", help="offline test override for /proc/modules")
    p.add_argument("--class-hex", default="", help="offline test override for PCI class (e.g. 0x030200)")
    p.add_argument("--list-file", default="", help="offline test override for flasher --list output")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("backup", help="save stock CMP .rom and .ifr and write SHA-256 manifest")
    p.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    p.add_argument("--flasher", default="nvflash", help="path to Linux x86-64 nvflash binary")
    p.add_argument("--backup-dir", default="", help="local persistent directory for 0600 backups + manifest.json (default: profile backup dir)")
    p.add_argument("--card", default="", help="card label")
    p.add_argument("--snapshot", default="", help="optional cold snapshot JSON to bind die-ID rows 8..15 into manifest.json")

    p = sub.add_parser("remote-backup", help="run stock CMP VBIOS + InfoROM backup on bench over SSH and pull verified 0600 files locally")
    p.add_argument("--card", default="", help="card label")
    p.add_argument("--snapshot", required=True, help="cold snapshot JSON to bind die-ID rows 8..15 into manifest.json")
    p.add_argument("--bdf", default="", help="optional explicit target GPU PCI BDF (auto-detected if single GA100 card)")
    p.add_argument("--nvflash", default="", help="path to local Linux x86-64 nvflash binary (default: autoloaded kit)")
    p.add_argument("--backup-dir", default="", help="local destination dir (default: ~/.config/cimp/profiles/<profile>/a100-backups/<card>)")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("flash-vbios", help="re-verify preflight + ROM, run --protectoff and nvflashk -6")
    p.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    p.add_argument("--flasher", default="", help="path to Linux x86-64 nvflashk binary (default: autoloaded kit)")
    p.add_argument("--rom", default="", help="path to signed full SPI A100 0x20B5 ROM (default: autoloaded kit)")
    p.add_argument("--backup-dir", default="", help="directory containing verified stock backups + manifest.json (default: profile backup dir)")
    p.add_argument("--card", default="", help="card label")
    p.add_argument("--dry-run", action="store_true", help="run preflight + ROM checks and print commands without flashing")
    p.add_argument("--iomem-file", default="", help="offline test override for /proc/iomem")
    p.add_argument("--lspci-file", default="", help="offline test override for lspci -vv output")
    p.add_argument("--modules-file", default="", help="offline test override for /proc/modules")
    p.add_argument("--class-hex", default="", help="offline test override for PCI class")
    p.add_argument("--device-hex", default="", help="offline test override for PCI device ID (must be 0x20b5)")
    p.add_argument("--snapshot", default="", help="cold snapshot JSON to verify backup manifest die-ID match")

    p = sub.add_parser("stage7-flash", help="atomic single-lock preflight + VBIOS flash + InfoROM patch on bench")
    p.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    p.add_argument("--card", default="", help="card label")
    p.add_argument("--flasher", default="", help="path to Linux x86-64 nvflashk binary")
    p.add_argument("--nvflash", default="nvflash", help="path to Linux x86-64 nvflash binary")
    p.add_argument("--rom", default="", help="path to signed full SPI A100 0x20B5 ROM")
    p.add_argument("--backup-dir", default="", help="directory containing stock backups + manifest.json")
    p.add_argument("--ifr-backup-dir", default="", help="working directory for InfoROM backup/patch/readback")
    p.add_argument("--snapshot", default="", help="cold snapshot JSON to verify backup manifest die-ID match")
    p.add_argument("--enable-ecc", action="store_true", help="set EEN to request ECC enabled at next boot (refuses if ECC fuses inactive)")
    p.add_argument("--auto-ecc", action="store_true", help="derive EEN from live BAR0 ECC fuses (EEN=ON if active, EEN=OFF on non-ECC or (1,1)-locked dies)")
    p.add_argument("--allow-preboot-img", action="store_true", help="allow Pass-1 IMG-only sync on 0x20F1")
    p.add_argument("--dry-run", action="store_true", help="dry-run without writing VBIOS or InfoROM")

    p = sub.add_parser("patch-inforom", help="pure-Python ROM v1.2 IFR parser/patcher (offline or live --bdf)")
    p.add_argument("--input", default="", help="offline input .ifr path")
    p.add_argument("--output", default="", help="offline output patched .ifr path")
    p.add_argument("--inspect", action="store_true", help="inspect objects in --input .ifr without writing")
    p.add_argument("--overwrite", action="store_true", help="allow overwriting --output file")
    p.add_argument("--bdf", default="", help="live target GPU PCI BDF (accepts 0x20C2 and 0x20B5)")
    p.add_argument("--backup-dir", default="", help="live persistent backup directory")
    p.add_argument("--nvflash", default="nvflash", help="path to Linux x86-64 nvflash binary")
    p.add_argument("--enable-ecc", action="store_true", help="set EEN to request ECC enabled at next boot (refuses if ECC fuses inactive)")
    p.add_argument("--auto-ecc", action="store_true", help="live mode: derive EEN from live BAR0 ECC fuses (EEN=ON if active, EEN=OFF otherwise)")
    p.add_argument("--allow-preboot-img", action="store_true", help="allow Pass-1 IMG-only sync (EEN OFF) on 0x20F1 before A100 cold boot")
    p.add_argument("--target-did", default="", help="offline optional PCI device ID for IMG sync (e.g. 0x20b5)")
    p.add_argument("--preflight-only", action="store_true", help="live mode: verify hardware lock, driverless state, and BAR0 ECC/SW-IFF guards without calling nvflash")
    p.add_argument("--dry-run", action="store_true", help="live mode: back up and patch without flashing")

    p = sub.add_parser("fetch-kit", help="download and SHA-256 verify the A100 ROM, OC payload, nvflashk-k4, and nvflash into ~/.config/cimp/a100-kit")
    p.add_argument("--dir", default="", help="destination directory (default: ~/.config/cimp/a100-kit)")
    p.add_argument("--base-url", default=A100_KIT_DEFAULT_URL, help="HTTPS mirror base URL (default: https://cmp.wiki/downloads/a100-kit)")
    p.add_argument("--force", action="store_true", help="re-download files even if cached with matching SHA-256")
    p.add_argument("--timeout", type=int, default=60, help="per-file HTTP timeout in seconds")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("oc-payload", help="inspect 0x55AA OC payload vs full SPI ROM and emit modprobe snippet")
    p.add_argument("--payload", required=True, help="path to a100_oc.payload.bin")
    p.add_argument("--spi-rom", default="", help="optional signed full_spi.rom to verify 0x5e00 slice diffs")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("verify-live", help="verify converted A100 80GB (0x20B5) or 40/48GB (0x20F1) under nvidia-open + HBM2e ECC sweep")
    p.add_argument("--bdf", default="", help="optional exact PCI BDF filter (e.g. 0000:41:00.0)")
    p.add_argument("--gib", type=int, default=0, help="GiB per pattern sweep (default: auto ~90%% VRAM -> 75 GiB on 80GB, 36 GiB on 40GB, 43 GiB on 48GB)")
    p.add_argument("--patterns", type=int, default=4, help="number of 32-bit patterns 1..4 (default 4)")
    p.add_argument("--expect-sm", type=int, default=0, help="exact SM count check (required on 0x20F1 when no unique 10 GB workspace record matches)")
    p.add_argument("--allow-unverified-sm", action="store_true", help="explicitly permit 0x20F1 verify-live without a matched 10 GB SM record or --expect-sm")
    p.add_argument("--allow-ecc-disabled", action="store_true", help="explicitly permit verify-live on non-ECC A100 cards (ECC Current=Disabled)")
    p.add_argument("--require-gen4", action="store_true", help="fail if PCIe max gen != 4")
    p.add_argument("--no-sweep", action="store_true", help="skip CUDA HBM2e sweep (nvidia-smi + BAR1 + Xid checks only)")
    p.add_argument("--local", action="store_true", help="run directly on this host instead of SSHing to bench")
    p.add_argument("--state-dir", default="", help="optional 10 GB workspace dir for 0x20F1 expected SM lookup")
    p.add_argument("--mock-json", default="", help="offline test override JSON report")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("bridge-check", help="inspect, clamp, or restore upstream PCIe bridge MEM32/PREF64 windows and LnkCtl2")
    p.add_argument("--bdf", required=True, help="target GPU PCI BDF (e.g. 0000:01:00.0)")
    p.add_argument("--repair", action="store_true", help="plan (or with --yes, apply) upstream PCIe bridge window/Gen1 clamp fix")
    p.add_argument("--restore-lnkctl2", nargs="?", const="auto", default=None, metavar="HEX", help="restore upstream PCIe bridge LnkCtl2 (saved pre-clamp value or explicit Gen2..Gen5 hex)")
    p.add_argument("--yes", action="store_true", help="actually write upstream bridge registers (required with --repair or --restore-lnkctl2)")
    p.add_argument("--json", action="store_true", help="print JSON result")

    p = sub.add_parser("blackbox", help="decode InfoROM Blackbox objects (BBX/DEM/OMS/EEN/ECC/RPR/IMG) from ROM or live GPU")
    p.add_argument("--rom", default="", help="path to saved 1 MiB VBIOS/PROM image")
    p.add_argument("--bdf", default="", help="live GPU PCI BDF")
    p.add_argument("--json", action="store_true", help="print JSON result")
    return ap


def _ensure_repo_tools_on_sys_path() -> bool:
    """Add repo tools/ to front of sys.path ONLY when running from a real CiMP repo (tools/cimp + tools/ten_gb/state.py)."""
    _here_p = Path(__file__).resolve()
    if _here_p.parent.name == "cimp" and len(_here_p.parents) > 1 and _here_p.parents[1].name == "tools":
        tools_path = _here_p.parents[1]
        tgb_dir = tools_path / "ten_gb"
        st_py = tgb_dir / "state.py"
        if tgb_dir.is_symlink() or st_py.is_symlink() or not st_py.is_file():
            return False
        tools_dir = str(tools_path)
        if tools_dir in sys.path:
            sys.path.remove(tools_dir)
        sys.path.insert(0, tools_dir)
        return True
    return False


def _cmd_bridge_check(a) -> int:
    if not _ensure_repo_tools_on_sys_path():
        print("REFUSED: bridge-check must run from the CiMP repository layout (tools/cimp/cimp_a100.py)", file=sys.stderr)
        return 1
    try:
        _assert_repo_ten_gb_specs(("ten_gb", "ten_gb.a100_vbios", "ten_gb.sim"))
        from ten_gb.a100_vbios import (  # noqa: E402
            inspect_pci_bridge_readiness,
            repair_pci_bridge_for_flash,
            restore_pci_bridge_after_flash,
        )
        import ten_gb.sim  # noqa: E402,F401
        _assert_repo_ten_gb_modules(("ten_gb", "ten_gb.a100_vbios", "ten_gb.sim"))
    except ValueError as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 1
    try:
        if getattr(a, "restore_lnkctl2", None) is not None:
            raw_val = a.restore_lnkctl2
            orig_v = None if raw_val in ("auto", "", True) else int(str(raw_val), 0)
            res = restore_pci_bridge_after_flash(a.bdf, orig_v, execute=bool(a.yes))
        elif a.repair:
            res = repair_pci_bridge_for_flash(a.bdf, execute=bool(a.yes))
        else:
            res = inspect_pci_bridge_readiness(a.bdf)
    except (ValueError, RuntimeError, PermissionError, OSError) as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print("PCIe Bridge %s: ready=%s upstream=%s" % (a.bdf, res.get("ready", res.get("ok")), res.get("upstream_bridge", "N/A")))
        for w in res.get("warnings", []):
            print("  WARN: %s" % w)
        for iss in res.get("issues", []):
            print("  ISSUE: %s" % iss)
    return 0 if res.get("ready", res.get("ok", True)) else 1


def _cmd_blackbox(a) -> int:
    if not _ensure_repo_tools_on_sys_path():
        print("REFUSED: blackbox must run from the CiMP repository layout (tools/cimp/cimp_a100.py)", file=sys.stderr)
        return 1
    try:
        _assert_repo_ten_gb_specs(("ten_gb", "ten_gb.inforom", "ten_gb.sim", "ten_gb.a100_vbios"))
        from ten_gb.inforom import decode_blackbox_bytes, read_blackbox_live  # noqa: E402
        import ten_gb.sim, ten_gb.a100_vbios  # noqa: E402,F401
        _assert_repo_ten_gb_modules(("ten_gb", "ten_gb.inforom", "ten_gb.sim", "ten_gb.a100_vbios"))
    except ValueError as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 1
    if a.rom:
        p = Path(a.rom)
        if not p.is_file():
            raise SystemExit("ROM file not found: %s" % p)
        res = decode_blackbox_bytes(p.read_bytes())
        res["source"] = str(p)
    elif a.bdf:
        res = read_blackbox_live(a.bdf)
        res["source"] = a.bdf
    else:
        raise SystemExit("Pass --rom PATH or --bdf BDF")
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print("InfoROM Blackbox (%s): objects=%s" % (res["source"], sorted((res.get("objects") or {}).keys())))
    return 0


def main(cimp_mod=None, profile: str = "default", argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.a100_cmd == "preflight":
        return _cmd_preflight(a, cimp_mod=cimp_mod, profile=profile)
    if a.a100_cmd == "fetch-kit":
        return _cmd_fetch_kit(a, cimp_mod=cimp_mod, profile=profile)
    if a.a100_cmd == "backup":
        return _cmd_backup(a, profile=profile)
    if a.a100_cmd == "remote-backup":
        return _cmd_remote_backup(a, cimp_mod=cimp_mod, profile=profile)
    if a.a100_cmd == "flash-vbios":
        return _cmd_flash_vbios(a, profile=profile)
    if a.a100_cmd == "stage7-flash":
        return _cmd_stage7_flash(a, profile=profile)
    if a.a100_cmd == "patch-inforom":
        return _cmd_patch_inforom(a)
    if a.a100_cmd == "verify-live":
        return _cmd_verify_live(a, cimp_mod=cimp_mod, profile=profile)
    if a.a100_cmd == "bridge-check":
        return _cmd_bridge_check(a)
    if a.a100_cmd == "blackbox":
        return _cmd_blackbox(a)
    return _cmd_oc_payload(a)


if __name__ == "__main__":
    sys.exit(main())
