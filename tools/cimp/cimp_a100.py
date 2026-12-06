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
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import time
import tempfile
import urllib.error
import urllib.request

ALLOWED_PCI_DEVICES = (0x20C2, 0x20B5)
INFOROM_SUPPORTED_DEVICES = (0x20C2, 0x20B5, 0x2082)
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
        return bytes(enabled)
    raise ValueError("EEN journal is exhausted; refusing to enable ECC")


def patch_ifr(data: bytes, *, enable_ecc: bool = False, target_pci_did: int | None = None) -> tuple[bytes, list[str]]:
    """Preserve existing IFR objects byte-for-byte, append missing EEN/ECC, optionally enable ECC and sync IMG pciDeviceId."""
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
        if cur_did not in (0x20C2, 0x20B5, 0x2082) or cur_vid != 0x10DE:
            raise ValueError(
                "Unvalidated IMG PCI ID fields at +24/+26 (did=%#06x vid=%#06x); refusing to update IMG.pciDeviceId"
                % (cur_did, cur_vid)
            )
        if cur_did != target_pci_did:
            struct.pack_into("<H", img, 24, target_pci_did)
            img_off = next(
                struct.unpack_from("<H", patched, slot + 3)[0]
                for slot in IFR_DIRECTORY if patched[slot:slot + 3] == b"IMG"
            )
            patched[img_off:img_off + len(img)] = img
            objects[b"IMG"] = bytes(img)
            img_updated = True
            changes.append("IMG(did->0x%04x)" % target_pci_did)
    if enable_ecc:
        een = enable_een(objects[b"EEN"])
        offset = next(
            struct.unpack_from("<H", patched, slot + 3)[0]
            for slot in IFR_DIRECTORY if patched[slot:slot + 3] == b"EEN"
        )
        patched[offset:offset + len(een)] = een
        objects[b"EEN"] = een
    result = bytes(patched)
    verified = parse_ifr(result)
    for tag, obj in orig_objects.items():
        if tag == b"ROM":
            continue
        if tag == b"EEN" and enable_ecc:
            continue
        if tag == b"IMG" and img_updated:
            continue
        if verified.get(tag) != obj:
            raise ValueError("Internal error: patch altered existing object %r" % (tag,))
    for tag, obj in objects.items():
        if tag != b"ROM" and verified.get(tag) != obj:
            raise ValueError("Internal error: patched object %r failed round-trip check" % (tag,))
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


def read_live_die_id_sha256(bdf: str) -> str:
    """Read live die-ID fuse rows 8..15 via BAR0 under cardlock if memory decode is enabled; returns '' if decode is off."""
    norm = normalize_bdf(bdf)
    tools_dir = str(Path(__file__).resolve().parent.parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import cardlock
    import vfi_common as vc
    import vfi_snap as vs
    lock_fd = cardlock.take(cardlock.LOCK_PATH)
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
        os.close(lock_fd)
    words = [got[r] for r in range(8, 16)]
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
        drv_link = Path("/sys/bus/pci/devices") / norm_bdf / "driver"
        bound_driver = drv_link.resolve().name if drv_link.is_symlink() else None
    ok_drv, drv_msg = check_driverless(modules_text, sys_module_nvidia=bool(sys_module_nvidia), bound_driver=bound_driver)
    if class_hex is None and norm_bdf and not remote_probe:
        cls_p = Path("/sys/bus/pci/devices") / norm_bdf / "class"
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
    dev_dir = Path("/sys/bus/pci/devices") / norm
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
    try:
        ident = _check_live_device(a.bdf, ALLOWED_PCI_DEVICES)
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    bdir = Path(os.path.abspath(os.path.expanduser(a.backup_dir)))
    bdir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(bdir), 0o700)
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "-", a.card or "card").strip("-") or "card"
    rom_path = bdir / ("%s-stock.rom" % prefix)
    ifr_path = bdir / ("%s-stock.ifr" % prefix)
    log_path = bdir / ("%s-backup.log" % prefix)
    if rom_path.exists() or ifr_path.exists():
        print("REFUSED: backup file(s) already exist in %s; use a fresh backup directory" % bdir, file=sys.stderr)
        return 1
    if _run_nvflash(a.flasher, ident["bdf"], log_path, "--save", rom_path) != 0 or not rom_path.is_file():
        print("REFUSED: nvflash --save .rom failed; see %s" % log_path, file=sys.stderr)
        return 1
    os.chmod(str(rom_path), 0o600)
    if _run_nvflash(a.flasher, ident["bdf"], log_path, "--save", ifr_path) != 0 or not ifr_path.is_file():
        print("REFUSED: nvflash --save .ifr failed; see %s" % log_path, file=sys.stderr)
        return 1
    os.chmod(str(ifr_path), 0o600)
    snap_did = ""
    if getattr(a, "snapshot", ""):
        try:
            snap_did = die_id_sha256_from_snapshot(a.snapshot)
        except ValueError as e:
            print("REFUSED: invalid --snapshot for backup die-ID binding: %s" % e, file=sys.stderr)
            return 1
    try:
        live_did = read_live_die_id_sha256(ident["bdf"])
    except Exception as e:
        print("REFUSED: live die-ID read failed (%s); refusing to skip live card identity check" % e, file=sys.stderr)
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


def _cmd_flash_vbios(a, profile: str = "default") -> int:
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
            live_did = read_live_die_id_sha256(a.bdf)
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
    print("Next step: full cold power cycle (45s OFFWAIT), confirm lspci shows 10de:20b5 with 128 GiB BAR1, "
          "then run `cimp a100 patch-inforom` if EEN/ECC provisioning is needed.")
    return 0


def _cmd_patch_inforom(a) -> int:
    if a.input:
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

    # Live --bdf mode
    if not a.bdf or not a.backup_dir:
        print("REFUSED: pass --input/--output for offline patch, or --bdf and --backup-dir for live mode", file=sys.stderr)
        return 1
    ok_elf, elf_msg = verify_flasher_elf(a.nvflash, require_exec=True)
    if not ok_elf:
        print("REFUSED: %s" % elf_msg, file=sys.stderr)
        return 1
    try:
        identity = _check_live_device(a.bdf, INFOROM_SUPPORTED_DEVICES)
    except ValueError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    bparent = Path(os.path.abspath(os.path.expanduser(a.backup_dir)))
    if any(str(bparent) == p or str(bparent).startswith(p + "/") for p in ("/dev", "/proc", "/sys")):
        print("REFUSED: --backup-dir cannot be under system path %s" % bparent, file=sys.stderr)
        return 1
    bparent.mkdir(parents=True, exist_ok=True)
    os.chmod(str(bparent), 0o700)
    with open("/run/lock/cimp-a100-inforom.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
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
        patched, added = patch_ifr(before, enable_ecc=bool(a.enable_ecc), target_pci_did=live_did_int)
        write_private_file(candidate, patched, mode=0o600)
        manifest = {
            "target": identity,
            "added": added,
            "enable_ecc": bool(a.enable_ecc),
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
    bdir = eff.get("bench_dir") or "/opt/vfi"
    cmd = (
        "PYTHONPATH=%s %s %s/cimp_a100.py backup --bdf %s --card %s --flasher %s --backup-dir %s --snapshot %s"
        % (q(bdir), q(bpy), q(rdir), q(live_bdf), q(card_label), q(nv_remote), q(rbdir), q(snap_remote))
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
    enable_ecc: bool = True,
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
    bdir = eff.get("bench_dir") or "/opt/vfi"
    ecc_flag = " --enable-ecc" if enable_ecc else ""
    remote_cmd = (
        "PYTHONPATH=%s %s %s/cimp_a100.py flash-vbios --bdf %s --card %s --flasher %s --rom %s --backup-dir %s/backups --snapshot %s "
        "&& PYTHONPATH=%s %s %s/cimp_a100.py patch-inforom --bdf %s --nvflash %s --backup-dir %s/ifr-work%s"
        % (
            q(bdir), q(bpy), q(rdir), q(live_bdf), q(card_label),
            q("%s/%s" % (rdir, os.path.basename(flasher_path))),
            q("%s/%s" % (rdir, os.path.basename(rom_path))),
            q(rdir), q("%s/%s" % (rdir, os.path.basename(snap_path))),
            q(bdir), q(bpy), q(rdir), q(live_bdf),
            q("%s/%s" % (rdir, os.path.basename(nv_local))),
            q(rdir), ecc_flag,
        )
    )
    log("Opening interactive signal-shielded flash session on %s (%s)..." % (eff.get("bench_host"), live_bdf))
    p = subprocess.run(["ssh", "-t"] + batch + ["cimp-bench", remote_cmd], env=env, check=False)
    return p.returncode


# ------------------------------------------------------------------ live post-A100 verification (verify-live)

VERIFY_LIVE_PY = r'''
import ctypes, json, re, subprocess, sys, time

gib = int(sys.argv[1])
patterns = int(sys.argv[2])
do_sweep = (sys.argv[3] == "1")
bdf_filter = sys.argv[4] if len(sys.argv) > 4 else ""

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

rows = [[c.strip() for c in ln.split(",")] for ln in smi.strip().splitlines() if ln.strip()]
target = None
for r in rows:
    if not bdf_filter or bdf_filter.lower() in r[1].lower():
        target = r
        break
if target is None:
    out["errors"].append("target BDF not found in nvidia-smi")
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

# Check BAR1 total via nvidia-smi -q
rc_q, q_out, q_err = run(["nvidia-smi", "-i", str(gpu_idx), "-q"])
m_bar1 = re.search(r"BAR1 Memory Usage\s+Total\s*:\s*(\d+)\s*MiB", q_out) if rc_q == 0 else None
info["bar1_mib"] = int(m_bar1.group(1)) if m_bar1 else None
if rc_q != 0 or info["bar1_mib"] is None:
    out["errors"].append("BAR1 size unreadable from nvidia-smi -q (rc=%d)" % rc_q)

def _norm_bdf(s):
    parts = (s or "").strip().lower().split(":")
    if len(parts) == 3:
        try:
            dom = "%04x" % int(parts[0], 16)
            return "%s:%s:%s" % (dom, parts[1], parts[2])
        except ValueError:
            pass
    return (s or "").strip().lower()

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


def evaluate_live_a100_report(
    data: dict,
    expect_sm: int = 0,
    require_gen4: bool = False,
    require_sweep: bool | None = None,
    expect_gib: int = 0,
    expect_patterns: int = 0,
) -> tuple[bool, list[str]]:
    """Evaluate a verify-live JSON probe dictionary against native A100 80GB PCIe criteria (fail-closed)."""
    errs = list(data.get("errors") or [])
    c = data.get("checks") or {}
    if not isinstance(c, dict) or not c:
        return False, errs or ["empty probe report"]
    if "20B5" not in str(c.get("pci_device_id", "")).upper():
        errs.append("PCI device ID %r is not 0x20B5" % (c.get("pci_device_id"),))
    if "1533" not in str(c.get("pci_sub_device_id", "")).upper():
        errs.append("PCI subsys ID %r is not 0x1533" % (c.get("pci_sub_device_id"),))
    vb = str(c.get("vbios") or "").strip()
    if (
        not vb
        or vb.lower() in ("n/a", "[n/a]", "none", "unknown", "[not supported]", "not supported")
        or not re.match(r"^[0-9A-Fa-f]{2}(?:\.[0-9A-Fa-f]{2}){3,4}$", vb)
    ):
        errs.append("VBIOS %r is missing, truncated, or unreadable" % (c.get("vbios"),))
    mem = c.get("memory_mib")
    if isinstance(mem, bool) or not isinstance(mem, int) or mem < 80000:
        errs.append("memory_mib %r < 80000 (expected 81920 MiB)" % (mem,))
    bar1 = c.get("bar1_mib")
    if isinstance(bar1, bool) or not isinstance(bar1, int):
        errs.append("BAR1 size missing/unreadable (expected >= 128 GiB)")
    elif bar1 < 120000:
        errs.append("BAR1 %d MiB < 128 GiB" % bar1)
    if str(c.get("ecc_current", "")).lower() != "enabled":
        errs.append("HW ECC Current=%r (expected Enabled)" % (c.get("ecc_current"),))
    if require_gen4 and str(c.get("pcie_gen_max", "")).strip() != "4":
        errs.append("PCIe max gen=%r (expected 4)" % (c.get("pcie_gen_max"),))
    sm = c.get("sm_count")
    if isinstance(sm, bool) or not isinstance(sm, int) or sm <= 0:
        errs.append("SM count=%r unavailable" % (sm,))
    elif expect_sm and sm != expect_sm:
        errs.append("SM count=%r (expected %d)" % (sm, expect_sm))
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
        p = subprocess.run(
            [sys.executable, "-c", VERIFY_LIVE_PY, str(a.gib), str(a.patterns),
             "0" if a.no_sweep else "1", a.bdf or ""],
            capture_output=True, text=True, timeout=180,
        )
        if p.returncode != 0 or not p.stdout.strip():
            print("FAIL: local verify-live probe failed: %s" % (p.stderr or p.stdout).strip())
            return 1
        data = json.loads(p.stdout.strip().splitlines()[-1])
    else:
        if cimp_mod is None:
            print("FAIL: SSH verify-live requires cimp profile context (or pass --local)")
            return 2
        eff, _src, _cards = cimp_mod.resolve(profile)
        pw = cimp_mod.ensure_session_ssh_password(profile, eff)
        env, batch = _ssh_env_and_batch(cimp_mod, profile, eff, pw)
        py_cmd = "python3 -c %s %d %d %d %s" % (
            shlex.quote(VERIFY_LIVE_PY), int(a.gib), int(a.patterns),
            0 if a.no_sweep else 1, shlex.quote(a.bdf or ""),
        )
        p = subprocess.run(
            ["ssh"] + batch + ["cimp-bench", py_cmd],
            env=env, capture_output=True, text=True, timeout=180,
        )
        if p.returncode != 0 or not p.stdout.strip():
            print("FAIL: remote verify-live probe failed (rc=%d): %s" % (p.returncode, (p.stderr or p.stdout).strip()))
            return 1
        data = json.loads(p.stdout.strip().splitlines()[-1])

    ok, errs = evaluate_live_a100_report(
        data,
        expect_sm=int(a.expect_sm or 0),
        require_gen4=bool(a.require_gen4),
        require_sweep=(not bool(a.no_sweep)),
        expect_gib=0 if a.no_sweep else int(a.gib),
        expect_patterns=0 if a.no_sweep else int(a.patterns),
    )
    result = {"pass": ok, "errors": errs, "checks": data.get("checks"), "sweep": data.get("sweep")}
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
        for e in errs:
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

    p = sub.add_parser("patch-inforom", help="pure-Python ROM v1.2 IFR parser/patcher (offline or live --bdf)")
    p.add_argument("--input", default="", help="offline input .ifr path")
    p.add_argument("--output", default="", help="offline output patched .ifr path")
    p.add_argument("--inspect", action="store_true", help="inspect objects in --input .ifr without writing")
    p.add_argument("--overwrite", action="store_true", help="allow overwriting --output file")
    p.add_argument("--bdf", default="", help="live target GPU PCI BDF (accepts 0x20C2 and 0x20B5)")
    p.add_argument("--backup-dir", default="", help="live persistent backup directory")
    p.add_argument("--nvflash", default="nvflash", help="path to Linux x86-64 nvflash binary")
    p.add_argument("--enable-ecc", action="store_true", help="set EEN to request ECC enabled at next boot")
    p.add_argument("--target-did", default="", help="offline optional PCI device ID for IMG sync (e.g. 0x20b5)")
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

    p = sub.add_parser("verify-live", help="verify native A100 80GB PCIe under nvidia-open + 300 GiB HBM2e ECC sweep")
    p.add_argument("--bdf", default="", help="optional PCI BDF substring filter")
    p.add_argument("--gib", type=int, default=75, help="GiB per pattern sweep (default 75 -> 300 GiB across 4 patterns)")
    p.add_argument("--patterns", type=int, default=4, help="number of 32-bit patterns 1..4 (default 4)")
    p.add_argument("--expect-sm", type=int, default=0, help="optional exact SM count check (e.g. 128)")
    p.add_argument("--require-gen4", action="store_true", help="fail if PCIe max gen != 4")
    p.add_argument("--no-sweep", action="store_true", help="skip CUDA HBM2e sweep (nvidia-smi + BAR1 + Xid checks only)")
    p.add_argument("--local", action="store_true", help="run directly on this host instead of SSHing to bench")
    p.add_argument("--mock-json", default="", help="offline test override JSON report")
    p.add_argument("--json", action="store_true", help="print JSON result")
    return ap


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
    if a.a100_cmd == "patch-inforom":
        return _cmd_patch_inforom(a)
    if a.a100_cmd == "verify-live":
        return _cmd_verify_live(a, cimp_mod=cimp_mod, profile=profile)
    return _cmd_oc_payload(a)


if __name__ == "__main__":
    sys.exit(main())
