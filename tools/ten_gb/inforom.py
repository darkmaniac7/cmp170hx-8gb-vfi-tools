"""InfoROM ROM v1.2 IFR parser, EEN/ECC provisioner, IMG PCI-ID updater, and Blackbox decoder.

Combines:
  - Our fleet-proven patch_inforom_20b5.py (strict ROM v1.2 directory parser,
    durable backup sealing, uninterrupted NVFlash write, and readback verification
    tolerating NVFlash's expected ROM date-stamp update), extended for BOTH:
      * 10GB CMP 170HX (0x2082/0x1557) -> A100 40GB PCIe (0x20F1/0x145F)
      * 8GB  CMP 170HX (0x20C2/0x1585) -> A100 80GB PCIe (0x20B5/0x1533)
  - Read-only InfoROM Blackbox decoder (BBX / DEM / OMS objects) from either
    a saved 1 MiB / 0xFF000 ROM file or live BAR0 PROM aperture (via /dev/gpcprobe
    or driverless FuseBank), adapted from matstatman/gpcprobe blackbox.py.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import struct
import subprocess
import tempfile
import zlib
from typing import Any

from . import constants as C
from .bar0 import FuseBank, GpcProbeBank, detect_live_sw_iff, hardware_lock, normalize_bdf, read_ecid, require_driverless
from .state import (
    FleetWorkspace,
    active_volatile_probe_taint,
    find_tool_binary,
    find_unmatched_journal_begin,
    get_burn_in_progress,
    get_global_partial_hold,
    get_pending_cold_verify,
    get_vbios_flash_boot,
    host_binding,
    utc_now,
)

_PCI_SYSFS_DEVICES_ROOT = "/sys/bus/pci/devices"

ROM_SIZE = 112
DIRECTORY = range(14, 109, 5)
MAX_IFR_SIZE = 0x20000

SUPPORTED_INFOROM_DEVICES = frozenset({0x2082, 0x20C2, 0x20F1, 0x20B5, 0x20F5})

# Validated default EEN/ECC objects (byte 7 = NVFlash attribute flags)
DEFAULTS: dict[bytes, bytes] = {
    b"EEN": b"EEN\x01\x00\x70\x00\x03" + b"\xff" * 104,
    b"ECC": b"ECC\x06\x10\xe0\x4d\x01" + bytes(19928),
}

# Allowed IMG PCI ID transitions: cur (dev, ven, subdev, subven) -> allowed target tuples.
# Note: Lab-proven Pass-1 10GB -> A100-40GB keeps subsys 0x1557 (exact 0-byte diff vs lab images);
# explicit 0x145F subsys is also accepted when matching a booted HPE 92.00.90.00.08 adapter.
IMG_TRANSITIONS: dict[tuple[int, int, int, int], tuple[tuple[int, int, int, int], ...]] = {
    (0x20C2, 0x10DE, 0x1585, 0x10DE): (
        (0x20B5, 0x10DE, 0x1585, 0x10DE),
        (0x20B5, 0x10DE, 0x1533, 0x10DE),
    ),
    (0x2082, 0x10DE, 0x1557, 0x10DE): (
        (0x20F1, 0x10DE, 0x1557, 0x10DE),
        (0x20F1, 0x10DE, 0x145F, 0x10DE),
    ),
    (0x20F1, 0x10DE, 0x1557, 0x10DE): (
        (0x20F1, 0x10DE, 0x145F, 0x10DE),
    ),
}


def parse_ifr(data: bytes) -> dict[bytes, bytes]:
    """Parse NVFlash flat IFR image (ROM directory v1.2) fail-closed."""
    if not ROM_SIZE <= len(data) <= MAX_IFR_SIZE:
        raise ValueError(f"Invalid IFR length: {len(data)}")
    if data[:8] != b"ROM\x01\x02\x70\x00\x00":
        raise ValueError("Expected native NVFlash IFR with ROM directory v1.2")
    objects: dict[bytes, bytes] = {b"ROM": data[:ROM_SIZE]}
    spans: list[tuple[int, int]] = [(0, ROM_SIZE)]
    empty = False
    for slot in DIRECTORY:
        entry = data[slot : slot + 5]
        if entry == bytes(5):
            empty = True
            continue
        tag, offset = struct.unpack("<3sH", entry)
        if empty or not re.fullmatch(rb"[A-Z0-9]{3}", tag) or tag in objects:
            raise ValueError(f"Invalid, duplicate, or noncontiguous IFR directory entry {tag!r}")
        if offset < ROM_SIZE or offset + 8 > len(data):
            raise ValueError(f"Invalid offset 0x{offset:X} for {tag!r}")
        size = struct.unpack_from("<H", data, offset + 5)[0]
        end = offset + size
        if data[offset : offset + 3] != tag or size < 8 or end > len(data):
            raise ValueError(f"Invalid header/length for {tag!r}")
        if any(offset < stop and end > start for start, stop in spans):
            raise ValueError(f"Overlapping IFR object {tag!r}")
        spans.append((offset, end))
        objects[tag] = data[offset:end]
    return objects


def een_is_enabled(een: bytes) -> bool:
    """Return True iff the active EEN journal word has odd parity (ECC enabled)."""
    if len(een) != 112 or een[:8] != DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format; refusing to inspect ECC state")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        return bool(bin(word).count("1") & 1)
    raise ValueError("EEN journal exhausted; refusing to inspect ECC state")


def enable_een(een: bytes) -> bytes:
    """Toggle EEN parity bit to request ECC enabled at next boot (preserving journal)."""
    if len(een) != 112 or een[:8] != DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format; refusing to enable ECC")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        if bin(word).count("1") & 1:
            return een
        enabled = bytearray(een)
        struct.pack_into("<I", enabled, offset, word & (word - 1))
        out = bytes(enabled)
        if not een_is_enabled(out):
            raise ValueError("Internal error: EEN did not become enabled after toggle")
        return out
    raise ValueError("EEN journal exhausted; refusing to enable ECC")


def disable_een(een: bytes) -> bytes:
    """Toggle EEN parity bit to request ECC disabled at next boot (preserving journal)."""
    if len(een) != 112 or een[:8] != DEFAULTS[b"EEN"][:8]:
        raise ValueError("Unvalidated EEN format; refusing to disable ECC")
    for offset in range(8, len(een), 4):
        word = struct.unpack_from("<I", een, offset)[0]
        if not word:
            continue
        if not (bin(word).count("1") & 1):
            return een
        disabled = bytearray(een)
        struct.pack_into("<I", disabled, offset, word & (word - 1))
        out = bytes(disabled)
        if een_is_enabled(out):
            raise ValueError("Internal error: EEN remained enabled after disable toggle")
        return out
    raise ValueError("EEN journal exhausted; refusing to disable ECC")


def rebrand_img_ids(img: bytes, target_ids: tuple[int, int, int, int]) -> tuple[bytes, bool]:
    """Update IMG object PCI IDs for verified CMP -> A100 conversions."""
    if len(img) != 64 or img[:8] != b"IMG\x01\x00\x40\x00\x00":
        raise ValueError("Unvalidated IMG header/length; refusing to modify PCI IDs")
    cur_ids = struct.unpack_from("<HHHH", img, 24)
    if cur_ids == target_ids:
        return img, False
    allowed_targets = IMG_TRANSITIONS.get(cur_ids, ())
    if target_ids not in allowed_targets:
        raise ValueError(
            f"Unexpected IMG PCI ID transition {tuple(hex(x) for x in cur_ids)} -> "
            f"{tuple(hex(x) for x in target_ids)}; refusing to modify IMG"
        )
    updated = bytearray(img)
    struct.pack_into("<HHHH", updated, 24, *target_ids)
    return bytes(updated), True


def patch_ifr(
    data: bytes,
    *,
    enable_ecc: bool = False,
    disable_ecc: bool = False,
    match_pci_ids: tuple[int, int, int, int] | None = None,
) -> tuple[bytes, list[str], bool]:
    """Add missing EEN/ECC objects, optionally enable/disable ECC and update IMG PCI IDs."""
    if enable_ecc and disable_ecc:
        raise ValueError("Cannot request both enable_ecc and disable_ecc")
    objects = parse_ifr(data)
    missing = [tag for tag in DEFAULTS if tag not in objects]
    if missing and data[8:10] != bytes(2):
        raise ValueError("Nonzero ROM totalDataSize; refusing to modify")
    if len(objects) - 1 + len(missing) > len(DIRECTORY):
        raise ValueError("No room in IFR directory for missing objects")
    patched = bytearray(data)
    img_updated = False
    if match_pci_ids is not None:
        if b"IMG" not in objects:
            raise ValueError("IFR has no IMG object; refusing match_pci_ids")
        new_img, img_updated = rebrand_img_ids(objects[b"IMG"], match_pci_ids)
        if img_updated:
            img_offset = next(
                struct.unpack_from("<H", patched, slot + 3)[0]
                for slot in DIRECTORY
                if patched[slot : slot + 3] == b"IMG"
            )
            patched[img_offset : img_offset + len(new_img)] = new_img
            objects[b"IMG"] = new_img

    for tag in missing:
        offset = len(patched)
        if offset > 0xFFFF or offset + len(DEFAULTS[tag]) > MAX_IFR_SIZE:
            raise ValueError("Patched IFR exceeds directory/file limits")
        slot = 14 + 5 * (len(objects) - 1)
        patched[slot : slot + 5] = struct.pack("<3sH", tag, offset)
        patched.extend(DEFAULTS[tag])
        objects[tag] = DEFAULTS[tag]

    if enable_ecc or disable_ecc:
        een = enable_een(objects[b"EEN"]) if enable_ecc else disable_een(objects[b"EEN"])
        offset = next(
            struct.unpack_from("<H", patched, slot + 3)[0]
            for slot in DIRECTORY
            if patched[slot : slot + 3] == b"EEN"
        )
        patched[offset : offset + len(een)] = een
        objects[b"EEN"] = een

    result = bytes(patched)
    verified = parse_ifr(result)
    if any(verified[tag] != obj for tag, obj in objects.items() if tag != b"ROM"):
        raise ValueError("Internal error: IFR patch altered an unrelated object")
    if enable_ecc and not een_is_enabled(verified[b"EEN"]):
        raise ValueError("Internal error: verified EEN is not enabled")
    if disable_ecc and een_is_enabled(verified[b"EEN"]):
        raise ValueError("Internal error: verified EEN is still enabled")
    return result, [tag.decode("ascii") for tag in missing], img_updated


def _sync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_exclusive(path: Path, data: bytes) -> None:
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    _sync_dir(path.parent)


def _seal_export(path: Path) -> bytes:
    data = path.read_bytes()
    parse_ifr(data)
    with path.open("rb") as f:
        os.fsync(f.fileno())
    path.chmod(0o400)
    _sync_dir(path.parent)
    return data


@contextmanager
def _uninterrupted():
    prev = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for s, h in prev.items():
            signal.signal(s, h)


def _run_nvflash(executable: str, bdf: str, log: Path, *args: object, index: int | None = None) -> int:
    sel = [f"--index={index}"] if index is not None else ["--pcisegbus", bdf]
    cmd = [executable, *sel, "--auto", "--noconfirm", *(str(a) for a in args)]
    with log.open("a", encoding="utf-8") as out:
        out.write("\n$ " + shlex.join(cmd) + "\n")
        out.flush()
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, check=False)
        out.flush()
        os.fsync(out.fileno())
    return res.returncode


def _read_live_fuse_ecc_state(bdf: str) -> tuple[bool, bool, int]:
    """Read live (opt_ecc_en_on, ecc_locked_11, gfw_boot) over BAR0 (or active sim)."""
    from .sim import SimFuseBank, active_sim

    sim = active_sim()
    bank_cls = SimFuseBank if sim is not None else FuseBank
    bank = bank_cls(bdf, allow_writes=False)
    try:
        opt_ecc = (bank.rd(C.OPT_REGS["opt_ecc_en"]) & 1) == 1
        r6 = bank.read_row(6)
        r7 = bank.read_row(7)
        ecc_locked = (((r6 >> 29) & 1) == 1) or (((r7 >> 29) & 1) == 1)
        gfw = bank.rd(C.REG_GFW_BOOT)
        return opt_ecc, ecc_locked, gfw
    finally:
        bank.close()


def provision_inforom(
    bdf: str,
    backup_parent: Path,
    *,
    nvflash: str = "nvflash",
    enable_ecc: bool | None = None,
    allow_disable_ecc: bool = False,
    match_adapter_ids: bool = False,
    target_pci_ids: tuple[int, int, int, int] | None = None,
    dry_run: bool = False,
    index: int | None = None,
    ws: FleetWorkspace | None = None,
    on_progress=None,
    _locked: bool = False,
) -> dict[str, Any]:
    """Fail-closed end-to-end InfoROM EEN/ECC + IMG PCI-ID provisioner on one GA100 GPU.

    Holds `/run/lock/vfi-burn.lock` for the ENTIRE operation (fuse read, SW-IFF check,
    hold/taint check, `nvflash --list`, `--save`, `--flashinforom`, and readback).
    Derives EEN strictly from OTP fuse rows 6/7 bit 28 (and bit 29 OR lock check),
    never from volatile OPT_ECC_EN alone.
    """
    from contextlib import nullcontext

    lock_cm = nullcontext() if _locked else hardware_lock()
    with lock_cm:
        return _provision_inforom_locked(
            bdf,
            backup_parent,
            nvflash=nvflash,
            enable_ecc=enable_ecc,
            allow_disable_ecc=allow_disable_ecc,
            match_adapter_ids=match_adapter_ids,
            target_pci_ids=target_pci_ids,
            dry_run=dry_run,
            index=index,
            ws=ws,
            on_progress=on_progress,
        )


def _provision_inforom_locked(
    bdf: str,
    backup_parent: Path,
    *,
    nvflash: str = "nvflash",
    enable_ecc: bool | None = None,
    allow_disable_ecc: bool = False,
    match_adapter_ids: bool = False,
    target_pci_ids: tuple[int, int, int, int] | None = None,
    dry_run: bool = False,
    index: int | None = None,
    ws: FleetWorkspace | None = None,
    on_progress=None,
) -> dict[str, Any]:
    def _prog(msg: str) -> None:
        if on_progress is not None:
            on_progress(msg)

    from .a100_vbios import resolve_adapter_index_for_bdf
    from .sim import SimFuseBank, active_sim

    taint = active_volatile_probe_taint()
    if taint is not None:
        raise RuntimeError(
            f"REFUSED InfoROM provision on tainted boot {taint.get('boot_id')}: volatile SW-IFF probe ran on "
            f"{taint.get('bdf')}. Cold-cycle before touching InfoROM."
        )

    bdf = normalize_bdf(bdf)
    require_driverless(bdf, allow_bound_for_read=False)

    sim = active_sim()
    if sim is not None:
        card = sim.get_card(bdf)
        vendor = 0x10DE
        chip = int(card["pci_device"])
        sub_ven = 0x10DE
        sub_dev = int(card["subsys_device"])
        sbank = SimFuseBank(bdf, allow_writes=False)
        try:
            live_sw = detect_live_sw_iff(sbank)
            if live_sw:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf}: live volatile SW-IFF override active ({'; '.join(live_sw)})"
                )
            ecid_human, _, _ = read_ecid(sbank)
            g_hold = get_global_partial_hold(ecid_human) or find_unmatched_journal_begin(ecid_human)
            if g_hold:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf} ({ecid_human}): active partial-burn hold ({g_hold})"
                )
            r6 = sbank.read_row(6)
            r7 = sbank.read_row(7)
            sim_ecid, _, _ = read_ecid(sbank)
            sim_hold = get_global_partial_hold(sim_ecid) or find_unmatched_journal_begin(sim_ecid)
            sim_bip = get_burn_in_progress(sim_ecid)
            sim_pend = get_pending_cold_verify(sim_ecid)
            if sim_hold or sim_bip:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf} ({sim_ecid}): active partial-burn hold or burn-in-progress ({sim_hold or sim_bip})"
                )
            if sim_pend:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf} ({sim_ecid}): cold-boot verification is still pending ({sim_pend.get('plan_path', 'verify-cold owed')})"
                )
            opt_ecc_on = (sbank.rd(C.OPT_REGS["opt_ecc_en"]) & 1) == 1
            gfw_boot = sbank.rd(C.REG_GFW_BOOT)
        finally:
            sbank.close()
    else:
        dev_dir = Path(_PCI_SYSFS_DEVICES_ROOT) / bdf
        if not dev_dir.is_dir():
            raise ValueError(f"PCI device {bdf} not found in sysfs")
        vendor = int((dev_dir / "vendor").read_text().strip(), 16)
        chip = int((dev_dir / "device").read_text().strip(), 16)
        sub_ven = int((dev_dir / "subsystem_vendor").read_text().strip(), 16)
        sub_dev = int((dev_dir / "subsystem_device").read_text().strip(), 16)
        if vendor != 0x10DE or chip not in SUPPORTED_INFOROM_DEVICES:
            raise ValueError(f"Unsupported InfoROM PCI device {vendor:04x}:{chip:04x} at {bdf}")
        bank = FuseBank(bdf, allow_writes=False)
        try:
            live_sw = detect_live_sw_iff(bank)
            if live_sw:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf}: live volatile SW-IFF override active ({'; '.join(live_sw)})"
                )
            ecid_human, _, _ = read_ecid(bank)
            g_hold = get_global_partial_hold(ecid_human) or find_unmatched_journal_begin(ecid_human)
            bip = get_burn_in_progress(ecid_human)
            pend = get_pending_cold_verify(ecid_human)
            if g_hold or bip:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf} ({ecid_human}): active partial-burn hold or burn-in-progress "
                    f"marker ({g_hold or bip})"
                )
            if pend:
                raise RuntimeError(
                    f"REFUSED InfoROM provision on {bdf} ({ecid_human}): cold-boot verification is still pending "
                    f"({pend.get('plan_path', 'verify-cold owed')}). Complete `cimp 10g verify-cold` first."
                )
            r6 = bank.read_row(6)
            r7 = bank.read_row(7)
            opt_ecc_on = (bank.rd(C.OPT_REGS["opt_ecc_en"]) & 1) == 1
            gfw_boot = bank.rd(C.REG_GFW_BOOT)
        finally:
            bank.close()

    # R20-6: Refuse InfoROM writes on the same boot as a VBIOS flash (cold-cycle onto new VBIOS first).
    cur_boot_id = host_binding()["boot_id"]
    same_boot_flash_warnings: list[str] = []
    vfb_global = get_vbios_flash_boot(ecid_human)
    if isinstance(vfb_global, dict) and "corrupt_state_file" in vfb_global:
        raise RuntimeError(
            f"REFUSED InfoROM provision on {bdf} ({ecid_human}): corrupt vbios_flash state file ({vfb_global})"
        )
    recorded_flash_boots: list[str] = []
    if isinstance(vfb_global, dict) and vfb_global.get("boot_id"):
        recorded_flash_boots.append(str(vfb_global["boot_id"]))
    if ws is not None:
        try:
            _wrec = ws.load_card(ecid_human)
            _wvf = _wrec.get("vbios_flashed")
            if isinstance(_wvf, dict) and _wvf.get("boot_id"):
                recorded_flash_boots.append(str(_wvf["boot_id"]))
        except Exception:
            pass
    if cur_boot_id and cur_boot_id != "unknown" and cur_boot_id in recorded_flash_boots:
        msg_sb = (
            f"VBIOS was flashed on this same boot (boot_id={cur_boot_id}) for {bdf} ({ecid_human}). "
            "Perform a full S5/AC cold power cycle onto the flashed A100 VBIOS before writing InfoROM."
        )
        if not dry_run:
            raise RuntimeError(f"REFUSED InfoROM write on {bdf} ({ecid_human}): {msg_sb}")
        same_boot_flash_warnings.append(msg_sb)

    # Check BOTH OTP fuse rows 6/7 bit 28 AND bit 29 OR lock (never trust volatile OPT_ECC_EN alone!)
    ecc_locked_11 = ((r6 >> 29) & 1) == 1 or ((r7 >> 29) & 1) == 1
    fuse_ecc_bits_on = ((r6 >> 28) & 1) == 1 and ((r7 >> 28) & 1) == 1
    fuse_ecc_active = fuse_ecc_bits_on and opt_ecc_on and not ecc_locked_11

    if enable_ecc is None:
        eff_enable_ecc = fuse_ecc_active
    elif enable_ecc is True:
        if not fuse_ecc_active:
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on {bdf}: OTP fuse ECC is not active "
                f"(r6/7_b28={((r6 >> 28) & 1, (r7 >> 28) & 1)}, OPT_ECC_EN={int(opt_ecc_on)}, ecc_locked_11={ecc_locked_11}). "
                "Setting EEN ON without live fuse ECC triggers GSP Booter error 0x57."
            )
        eff_enable_ecc = True
    else:
        eff_enable_ecc = False

    # Enforce exact GFW==0x000003FF AND booted A100 device/subsys guards in BOTH explicit and derived EEN=ON modes!
    if eff_enable_ecc:
        if chip in (0x2082, 0x20C2):
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on stock CMP device 0x{chip:04X} ({bdf}): "
                "complete A100 VBIOS conversion and cold power cycle first."
            )
        if gfw_boot != 0x000003FF:
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on {bdf}: GFW_BOOT=0x{gfw_boot:08X} != 0x000003FF. "
                "Complete cold power cycle onto the active A100 VBIOS before enabling EEN."
            )
        if chip == 0x20F1 and sub_dev not in C.A100_40G_SUBSYS_ALLOWLIST:
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on 0x20F1 ({bdf}) while live PCI subsys is 0x{sub_dev:04X} "
                f"(expected {[hex(x) for x in sorted(C.A100_40G_SUBSYS_ALLOWLIST)]}); "
                "cold-cycle onto the flashed A100-PCIE-40GB VBIOS before enabling EEN."
            )
        if chip == 0x20B5 and sub_dev == 0x1585:
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on 0x20B5 ({bdf}) while live PCI subsys is still stock CMP 0x1585; "
                "cold-cycle onto the flashed A100-80GB VBIOS before enabling EEN."
            )
        if chip == 0x20F5 and sub_dev in (0x1557, 0x1585):
            raise RuntimeError(
                f"REFUSED InfoROM EEN=ON on 0x20F5 ({bdf}) while live PCI subsys is still stock CMP 0x{sub_dev:04X}; "
                "cold-cycle onto the active A100 VBIOS before enabling EEN."
            )

    def _record_ws_inforom(res_obj: dict[str, Any]) -> None:
        if ws is None or dry_run:
            return
        try:
            _rec_if = ws.load_card(ecid_human)
            _rec_if["last_inforom"] = {
                "run_id": secrets.token_hex(8),
                "utc": utc_now(),
                "bdf": bdf,
                "flashed": bool(res_obj.get("flashed")),
                "changed": bool(res_obj.get("changed")),
                "verified": bool(res_obj.get("verified")),
                "enable_ecc": bool(eff_enable_ecc),
                "een_enabled_after": res_obj.get("een_enabled_after"),
                "img_pci_ids_updated": bool(res_obj.get("img_pci_ids_updated")),
            }
            if res_obj.get("img_pci_ids_updated") or match_adapter_ids:
                _rec_if["inforom_img_matched"] = True
            ws.save_card(ecid_human, _rec_if)
        except Exception:
            pass

    if sim is not None:
        if index is not None:
            resolve_adapter_index_for_bdf("nvflash", bdf, requested_index=index, ws=ws)
        before_sim = bytes.fromhex(card["inforom_hex"])
        before_sim_objs = parse_ifr(before_sim)
        een_before_sim = een_is_enabled(before_sim_objs[b"EEN"]) if b"EEN" in before_sim_objs else None
        would_disable_sim = (not eff_enable_ecc) and (een_before_sim is True)
        if would_disable_sim and (not dry_run) and (not allow_disable_ecc):
            raise RuntimeError(
                f"REFUSED InfoROM write on {bdf} ({ecid_human}): ECC is ON now, this will turn it OFF. "
                "Default `--no-ecc` will not disable an active EEN flag; pass `--disable-ecc` explicitly "
                f"(and confirm `DISABLE ECC {bdf}`) to turn ECC OFF."
            )
        _prog(f"{bdf}: InfoROM -> saving original.ifr backup...")
        res = sim.provision_inforom(
            bdf,
            backup_parent,
            enable_ecc=eff_enable_ecc,
            dry_run=dry_run,
            match_adapter_ids=match_adapter_ids,
            target_pci_ids=target_pci_ids,
        )
        res["ecid"] = ecid_human
        res["fuse_opt_ecc_en"] = opt_ecc_on
        res["fuse_ecc_bits_on"] = fuse_ecc_bits_on
        res["fuse_ecc_locked_11"] = ecc_locked_11
        res["would_disable_ecc"] = would_disable_sim
        if same_boot_flash_warnings:
            res.setdefault("warnings", []).extend(same_boot_flash_warnings)
        if would_disable_sim and dry_run:
            res.setdefault("warnings", []).append(
                f"ECC is ON now, this will turn it OFF (pass --disable-ecc and confirm `DISABLE ECC {bdf}` to execute)."
            )
        _record_ws_inforom(res)
        if not dry_run and res.get("changed"):
            _prog(f"{bdf}: InfoROM -> flashed patched.ifr & verified readback.ifr")
        return res

    exe = find_tool_binary(nvflash, ws=ws)
    if not exe:
        raise ValueError(f"NVFlash executable not found/executable: {nvflash!r}")
    # Fail-closed BDF -> adapter index verification (refuses any user --index mismatch!)
    resolved_idx, _listed_dev, _nv_list = resolve_adapter_index_for_bdf(
        exe,
        bdf,
        requested_index=index,
        expected_devids=(chip,),
        ws=ws,
    )

    Path(backup_parent).mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    directory = Path(tempfile.mkdtemp(prefix=f"inforom-{bdf.replace(':', '_')}-{stamp}-", dir=str(backup_parent))).resolve()
    os.chmod(str(directory), 0o700)
    _sync_dir(directory.parent)
    orig = directory / "original.ifr"
    cand = directory / "patched.ifr"
    rb = directory / "readback.ifr"
    log = directory / "nvflash.log"

    _prog(f"{bdf}: InfoROM -> backing up original.ifr via nvflash --save...")
    if _run_nvflash(exe, bdf, log, "--save", orig, index=resolved_idx):
        raise RuntimeError(f"NVFlash --save failed on {bdf}; see {log}")
    before = _seal_export(orig)

    # Preserve lab-verified Pass-1/Pass-2 IMG subsys (0x1557) on 0x20F1 unless explicit target_pci_ids was passed
    if target_pci_ids is not None:
        target_ids: tuple[int, int, int, int] | None = target_pci_ids
    elif match_adapter_ids:
        eff_sub_dev = sub_dev
        if chip == 0x20F1:
            try:
                cur_img = parse_ifr(before).get(b"IMG", b"")
                if len(cur_img) == 64 and cur_img[:8] == b"IMG\x01\x00\x40\x00\x00":
                    cur_ids = struct.unpack_from("<HHHH", cur_img, 24)
                    if cur_ids[2] == 0x1557:
                        eff_sub_dev = 0x1557
            except ValueError:
                pass
        target_ids = (chip, vendor, eff_sub_dev, sub_ven)
    else:
        target_ids = None

    before_objs = parse_ifr(before)
    een_before = een_is_enabled(before_objs[b"EEN"]) if b"EEN" in before_objs else None
    would_disable_ecc = (not eff_enable_ecc) and (een_before is True)
    if would_disable_ecc and (not dry_run) and (not allow_disable_ecc):
        raise RuntimeError(
            f"REFUSED InfoROM write on {bdf} ({ecid_human}): ECC is ON now, this will turn it OFF. "
            "Default `--no-ecc` will not disable an active EEN flag; pass `--disable-ecc` explicitly "
            f"(and confirm `DISABLE ECC {bdf}`) to turn ECC OFF."
        )
    _prog(f"{bdf}: InfoROM -> patching IFR objects (EEN={'ON' if eff_enable_ecc else 'OFF'}{' + IMG IDs' if target_ids else ''})...")
    patched, added, img_updated = patch_ifr(
        before,
        enable_ecc=eff_enable_ecc,
        disable_ecc=(not eff_enable_ecc),
        match_pci_ids=target_ids,
    )
    after_objs = parse_ifr(patched)
    een_after = een_is_enabled(after_objs[b"EEN"]) if b"EEN" in after_objs else None
    _write_exclusive(cand, patched)
    warnings_live: list[str] = list(same_boot_flash_warnings)
    if would_disable_ecc and dry_run:
        warnings_live.append(
            f"ECC is ON now, this will turn it OFF (pass --disable-ecc and confirm `DISABLE ECC {bdf}` to execute)."
        )
    manifest = {
        "bdf": bdf,
        "ecid": ecid_human,
        "adapter_index": resolved_idx,
        "device": f"0x{chip:04X}",
        "subsys": f"0x{sub_ven:04X}:0x{sub_dev:04X}",
        "added": added,
        "enable_ecc": eff_enable_ecc,
        "een_enabled_before": een_before,
        "een_enabled_after": een_after,
        "een_changed": een_before != een_after,
        "would_disable_ecc": would_disable_ecc,
        "fuse_opt_ecc_en": opt_ecc_on,
        "fuse_ecc_bits_on": fuse_ecc_bits_on,
        "fuse_ecc_locked_11": ecc_locked_11,
        "img_pci_ids_updated": img_updated,
        "dry_run": dry_run,
        "changed": patched != before,
        "sha256_original": hashlib.sha256(before).hexdigest(),
        "sha256_patched": hashlib.sha256(patched).hexdigest(),
        "backup_dir": str(directory),
    }
    if warnings_live:
        manifest["warnings"] = warnings_live
    _write_exclusive(directory / "backup.json", (json.dumps(manifest, indent=2) + "\n").encode())

    if patched == before or dry_run:
        manifest["flashed"] = False
        manifest["verified"] = patched == before
        _record_ws_inforom(manifest)
        return manifest

    with _uninterrupted():
        _prog(f"{bdf}: InfoROM -> flashing patched.ifr via nvflash --flashinforom (do not interrupt)...")
        w_rc = _run_nvflash(exe, bdf, log, "--flashinforom", cand, index=resolved_idx)
        _prog(f"{bdf}: InfoROM -> reading back readback.ifr via nvflash --save to verify...")
        r_rc = _run_nvflash(exe, bdf, log, "--save", rb, index=resolved_idx)
    if r_rc:
        raise RuntimeError(f"NVFlash write rc={w_rc}; readback failed rc={r_rc}; see {log}")
    actual = parse_ifr(rb.read_bytes())
    expected = parse_ifr(patched)
    diffs = sorted(
        tag.decode("ascii")
        for tag in actual.keys() | expected.keys()
        if actual.get(tag) != expected.get(tag)
    )
    non_rom_diffs = [t for t in diffs if t != "ROM"]
    if w_rc or non_rom_diffs:
        raise RuntimeError(f"InfoROM verify failed on {bdf}: rc={w_rc}, diffs={diffs}; see {log}")
    manifest["flashed"] = True
    manifest["verified"] = True
    manifest["rom_timestamp_updated"] = diffs == ["ROM"]
    manifest["sha256_readback"] = hashlib.sha256(rb.read_bytes()).hexdigest()
    _record_ws_inforom(manifest)
    return manifest

# ---- Read-Only InfoROM Blackbox Decoder (BBX / DEM / OMS) -----------------
# Adapted from matstatman/gpcprobe blackbox.py (strictly read-only).
BI_MAGIC = b"\x00" * 8 + b"BI"
FLASH_TOP = 0x100000
SLOT_LO = 0xC1080
SLOT_END = 0xF2000
SLOT_SZ = 0x80


def decode_blackbox_bytes(rom_bytes: bytes) -> dict[str, Any]:
    """Decode InfoROM filesystem nodes (BBX / DEM / OMS / EEN / ECC / RPR) from a 1 MiB PROM capture."""
    summary: dict[str, Any] = {
        "rom_size": len(rom_bytes),
        "objects": {},
        "ascii_markers": [],
    }
    # Locate BI zlib container (copy B) near 0xF2000
    bi_off = rom_bytes.find(BI_MAGIC, 0xF0000, min(len(rom_bytes), 0xFC000))
    if bi_off >= 0 and bi_off + 16 <= len(rom_bytes):
        alloc = struct.unpack_from("<I", rom_bytes, bi_off + 10)[0]
        summary["bi_offset"] = f"0x{bi_off:X}"
        summary["bi_alloc"] = alloc
        # Try decompressing zlib stream starting after header
        z_end = min(len(rom_bytes), bi_off + 64)
        z_hits = [rom_bytes.find(sig, bi_off, z_end) for sig in (b"\x78\xda", b"\x78\x9c", b"\x78\x5e", b"\x78\x01")]
        z_valid = [pos for pos in z_hits if pos >= 0]
        z_start = min(z_valid) if z_valid else -1
        if z_start >= 0:
            try:
                decompressed = zlib.decompress(rom_bytes[z_start : min(len(rom_bytes), bi_off + alloc + 32)])
                summary["bi_decompressed_bytes"] = len(decompressed)
                # Scan known 3-letter InfoROM object headers inside container
                for tag in (b"BBX", b"DEM", b"OMS", b"EEN", b"ECC", b"RPR", b"RRL", b"OBD", b"IMG", b"OEM", b"PBL"):
                    pos = decompressed.find(tag)
                    if pos >= 0 and pos + 8 <= len(decompressed):
                        ver, subver, sz = struct.unpack_from("<BBH", decompressed, pos + 3)
                        summary["objects"][tag.decode()] = {
                            "offset_in_bi": f"0x{pos:X}",
                            "version": f"{ver}.{subver}",
                            "size": sz,
                        }
            except zlib.error as exc:
                summary["bi_zlib_error"] = str(exc)

    # Also scan JFS/PROM slots (0xC1080..0xF2000) for latest live object records (BBX/DEM/OMS/EEN/ECC/RPR)
    slot_counts: dict[str, int] = {}
    if len(rom_bytes) >= SLOT_END:
        for off in range(SLOT_LO, SLOT_END, SLOT_SZ):
            hdr = rom_bytes[off : off + 16]
            if hdr == b"\xff" * 16 or hdr == b"\x00" * 16:
                continue
            for tag in (b"BBX", b"DEM", b"OMS", b"EEN", b"ECC", b"RPR", b"RRL", b"PBL"):
                if tag in hdr[:8]:
                    k = tag.decode()
                    slot_counts[k] = slot_counts.get(k, 0) + 1
                    break
    summary["prom_journal_slot_counts"] = slot_counts
    # Extract board part/serial ASCII strings if present in OBD
    # Board part number and VBIOS version only (never emit 13-digit GPU board serials!).
    for m in re.finditer(rb"(?:900-[0-9A-Z]{5}-[0-9A-Z]{4}-[0-9A-Z]{3}(?![0-9A-Z])|92\.00\.[0-9A-F]{2}\.[0-9A-F]{2}\.[0-9A-F]{2})", rom_bytes):
        val = m.group(0).decode("ascii", errors="ignore")
        if val not in summary["ascii_markers"]:
            summary["ascii_markers"].append(val)
    return summary


def read_blackbox_live(bdf: str, *, bank_cls=GpcProbeBank) -> dict[str, Any]:
    """Read 1 MiB PROM aperture live via /dev/gpcprobe (driver stays loaded) and decode."""
    from .sim import SimGpcProbeBank, active_sim

    if bank_cls is GpcProbeBank and active_sim() is not None:
        bank_cls = SimGpcProbeBank
    bank = bank_cls(bdf)
    try:
        data = bank.read_prom(0, FLASH_TOP)
        res = decode_blackbox_bytes(data)
        res["source"] = f"live:/dev/gpcprobe:{normalize_bdf(bdf)}"
        return res
    finally:
        bank.close()
