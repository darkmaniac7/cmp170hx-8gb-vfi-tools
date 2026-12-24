"""Optional A100 PCIe VBIOS conversion route (0x20F1 40GB PCIe & 0x20B5 80GB PCIe).

Key hardware architecture facts encoded here (verified from open-gpu-kernel-modules
and serv vbios-research-20261124):
  - There is NO 0x20B1 PCIe ROM: official NVIDIA A100-PCIE-40GB is PCI Device ID
    0x20F1 (subsystem 10DE:145F, e.g. HPE 92.00.90.00.08).
  - Retail A100-PCIE-40GB straps DEVID_SEL=1 to select DEVIDB (0x20F1) over
    DEVIDA (0x20B1). A CMP 170HX 10GB (0x2082) straps DEVID_SEL=0 (LLL), so it
    ALWAYS boots from DEVIDA. Therefore, converting a 10GB card to A100 40GB
    PCIe burns DEVIDA = 0x20F1 (and optionally DEVIDB = 0x20F1).
  - The 10GB CMP 170HX (0x2082) and A100-PCIE-40GB (0x20F1) share the exact same
    RAMCFG strap pattern (LLLLH = Samsung HBM2 8Gb 8Hi) and 10/12 FBPs (40 GiB).
  - A100 40GB VBIOS is stricter than 80GB: SM-speed (C2/O78+O79) and column fuses
    MUST be burned first, host BIOS MUST enable Above-4G Decoding with >=64 GiB
    64-bit MMIO per 40GB card (512 GiB for an 8-card server!), and you should
    ALWAYS canary one card before flashing an 8-card fleet.
  - SXM4 (0x20B0, 0x20B2) and DRIVE PG199 (0x20BB) ROMs are HARD-REFUSED!
"""
from __future__ import annotations

from contextlib import nullcontext
import os
from pathlib import Path
import re
import struct
import subprocess
from typing import Any

from . import constants as C
from .bar0 import BDF_RE, FuseBank, discover_pci_ga100, hardware_lock, normalize_bdf, read_ecid, require_driverless
from .state import find_tool_binary
from .state import (
    FleetWorkspace,
    _ensure_secure_dir,
    _global_state_root,
    _read_secure_json,
    atomic_write_json,
    find_unmatched_journal_begin,
    get_burn_in_progress,
    get_global_partial_hold,
    get_pending_cold_verify,
    host_binding,
    record_vbios_flash_boot,
    sha256_bytes,
    utc_now,
)

_PCI_SYSFS_DEVICES_ROOT = "/sys/bus/pci/devices"

A100_TARGETS: dict[str, dict[str, Any]] = {
    "a100-40g": {
        "name": "NVIDIA A100-PCIE-40GB",
        "expected_rom_devid": 0x20F1,
        "expected_subsys": 0x145F,
        "source_sku": 0x2082,
        "min_mmio64_gib_per_card": 64,
        "reference_vbios": "92.00.90.00.08 (HPE A100 40GB PCIe)",
    },
    "a100-80g": {
        "name": "NVIDIA A100 80GB PCIe",
        "expected_rom_devid": 0x20B5,
        "expected_subsys": 0x1533,
        "source_sku": 0x20C2,
        "min_mmio64_gib_per_card": 128,
        "reference_vbios": "92.00.A0.00.03 (HPE A100 80GB PCIe)",
    },
}


def inspect_vbios_rom(rom_path: Path) -> dict[str, Any]:
    """Parse PCIR headers, version strings, and reject SXM4/DRIVE ROMs fail-closed."""
    data = Path(rom_path).read_bytes()
    if len(data) < 0x40000 or len(data) > 0x200000:
        raise ValueError(f"Unexpected VBIOS ROM size {len(data)} bytes (expected 256 KiB .. 2 MiB)")

    pcirs: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = data.find(b"PCIR", pos)
        if idx < 0 or idx + 8 > len(data):
            break
        ven, dev = struct.unpack_from("<HH", data, idx + 4)
        if ven == C.NVIDIA_VENDOR_ID:
            pcirs.append({"offset": f"0x{idx:X}", "vendor": f"0x{ven:04X}", "device": f"0x{dev:04X}", "device_int": dev})
        pos = idx + 4

    if not pcirs:
        raise ValueError(f"No NVIDIA (0x10DE) PCIR header found in {rom_path}")

    dev_ids = sorted({p["device_int"] for p in pcirs})
    forbidden_hits = [
        f"0x{d:04X}: {C.FORBIDDEN_PCIE_ROM_DEVIDS[d]}"
        for d in dev_ids
        if d in C.FORBIDDEN_PCIE_ROM_DEVIDS
    ]
    versions_set: set[str] = set(
        m.group(0).decode("ascii")
        for m in re.finditer(rb"92\.00\.[0-9A-F]{2}\.[0-9A-F]{2}\.[0-9A-F]{2}", data)
    )
    # Also parse binary NVIDIA BIT 'B' (BIOSDATA) tokens used in real GA100 NVGI ROMs
    bpos = 0
    while True:
        bit = data.find(b"\xff\xb8BIT\x00", bpos)
        if bit < 0 or bit + 12 > len(data):
            break
        hdr_sz, tok_sz, tok_cnt = struct.unpack_from("<BBB", data, bit + 8)
        rom_base = data.rfind(b"\x55\xaa", max(0, bit - 0x400), bit)
        if rom_base >= 0 and tok_sz >= 6:
            for i in range(tok_cnt):
                off = bit + hdr_sz + i * tok_sz
                if off + 6 > len(data):
                    break
                tid, _tver, _tsz, tptr = struct.unpack_from("<BBHH", data, off)
                if tid == ord("B") and rom_base + tptr + 5 <= len(data):
                    v32, oem = struct.unpack_from("<IB", data, rom_base + tptr)
                    versions_set.add(
                        f"{(v32 >> 24) & 0xFF:02X}.{(v32 >> 16) & 0xFF:02X}."
                        f"{(v32 >> 8) & 0xFF:02X}.{v32 & 0xFF:02X}.{oem:02X}"
                    )
        bpos = bit + 6
    versions = sorted(versions_set)
    return {
        "path": str(Path(rom_path).resolve()),
        "size": len(data),
        "sha256": sha256_bytes(data),
        "pcir_headers": pcirs,
        "device_ids": [f"0x{d:04X}" for d in dev_ids],
        "primary_device_id": dev_ids[0],
        "versions": versions,
        "forbidden": forbidden_hits,
        "safe_for_pcie": len(forbidden_hits) == 0 and dev_ids[0] in (0x20F1, 0x20B5, 0x2082, 0x20C2),
    }


def check_host_mmio64_gib(iomem_path: Path = Path("/proc/iomem")) -> float | None:
    """Estimate total 64-bit PCI MMIO window size visible in /proc/iomem."""
    from .sim import active_sim

    sim = active_sim()
    if sim is not None and iomem_path == Path("/proc/iomem"):
        return float(sim.host["host_mmio64_gib"])
    if not iomem_path.exists():
        return None
    total_above_4g = 0
    saw_pci_bus = False
    saw_nonzero = False
    try:
        for line in iomem_path.read_text().splitlines():
            if not line.startswith(" ") and "PCI Bus" in line:
                m = re.match(r"([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:", line.strip())
                if m:
                    saw_pci_bus = True
                    start = int(m.group(1), 16)
                    end = int(m.group(2), 16)
                    if start or end:
                        saw_nonzero = True
                    if start >= (1 << 32):
                        total_above_4g += (end - start + 1)
    except OSError:
        return None
    if saw_pci_bus and not saw_nonzero:
        return None  # Non-root redacted /proc/iomem (00000000-00000000)
    return round(total_above_4g / (1024 ** 3), 2)


def check_root_bus_mmio64_gib(bdf: str, iomem_path: Path = Path("/proc/iomem")) -> tuple[str | None, float | None]:
    """Return (root_bus_id, above_4g_gib) for the PCI root bus hosting `bdf`."""
    from .sim import active_sim

    if active_sim() is not None and iomem_path == Path("/proc/iomem"):
        return None, None
    bdf = normalize_bdf(bdf)
    dev_link = Path(_PCI_SYSFS_DEVICES_ROOT) / bdf
    if not dev_link.exists() or not iomem_path.exists():
        return None, None
    try:
        resolved = dev_link.resolve()
    except OSError:
        return None, None
    root_bus: str | None = None
    for part in resolved.parts:
        m = re.fullmatch(r"pci([0-9a-fA-F]{4}:[0-9a-fA-F]{2})", part)
        if m:
            root_bus = m.group(1).lower()
            break
    if not root_bus:
        return None, None
    total = 0
    saw_match = False
    saw_nonzero = False
    try:
        for line in iomem_path.read_text().splitlines():
            if not line.startswith(" ") and f"pci bus {root_bus}" in line.lower():
                m = re.match(r"([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:", line.strip())
                if m:
                    saw_match = True
                    start = int(m.group(1), 16)
                    end = int(m.group(2), 16)
                    if start or end:
                        saw_nonzero = True
                    if start >= (1 << 32):
                        total += (end - start + 1)
    except OSError:
        return root_bus, None
    if saw_match and not saw_nonzero:
        return root_bus, None
    return root_bus, round(total / (1024 ** 3), 2)


def _find_upstream_bridge(bdf: str) -> str | None:
    dev_link = Path(_PCI_SYSFS_DEVICES_ROOT) / normalize_bdf(bdf)
    if not dev_link.exists():
        return None
    try:
        parent = dev_link.resolve().parent.name.lower()
    except OSError:
        return None
    return parent if BDF_RE.fullmatch(parent) else None


def _parse_pci_resource_lines(path: Path) -> list[tuple[int, int, int]]:
    out: list[tuple[int, int, int]] = []
    if not path.exists():
        return out
    for ln in path.read_text().splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            out.append((int(parts[0], 16), int(parts[1], 16), int(parts[2], 16)))
    return out


def _find_pcie_cap_offset(cfg: bytes) -> int | None:
    if len(cfg) < 0x40 or not (cfg[0x06] & 0x10):
        return None
    pos = cfg[0x34] & 0xFC
    seen: set[int] = set()
    while pos >= 0x40 and pos + 2 <= len(cfg) and pos not in seen and len(seen) < 48:
        seen.add(pos)
        cap_id = cfg[pos]
        if cap_id == 0x10:
            return pos
        pos = cfg[pos + 1] & 0xFC
    return None


def inspect_pci_bridge_readiness(bdf: str, *, _locked: bool = False) -> dict[str, Any]:
    with (nullcontext() if _locked else hardware_lock()):
        return _inspect_pci_bridge_readiness_locked(bdf)


def _inspect_pci_bridge_readiness_locked(bdf: str) -> dict[str, Any]:
    """Check upstream PCIe bridge MEM32/PREF64 hardware windows and Gen1 LnkCtl2 safety."""
    from .sim import active_sim

    bdf = normalize_bdf(bdf)
    if active_sim() is not None:
        return {
            "bdf": bdf,
            "bridge_bdf": None,
            "ok": True,
            "needs_repair": False,
            "gfw_boot": None,
            "issues": [],
            "warnings": [],
            "repair_writes": [],
        }
    bridge_bdf = _find_upstream_bridge(bdf)
    if not bridge_bdf:
        return {
            "bdf": bdf,
            "bridge_bdf": None,
            "ok": True,
            "needs_repair": False,
            "gfw_boot": None,
            "issues": [],
            "warnings": [f"Could not resolve upstream PCIe bridge for {bdf}"],
            "repair_writes": [],
        }
    bdir = Path(_PCI_SYSFS_DEVICES_ROOT) / bridge_bdf
    cfg_path = bdir / "config"
    res_path = bdir / "resource"
    issues: list[str] = []
    warnings: list[str] = []
    repair_writes: list[dict[str, Any]] = []

    try:
        cfg = cfg_path.read_bytes()
    except OSError as exc:
        return {
            "bdf": bdf,
            "bridge_bdf": bridge_bdf,
            "ok": True,
            "needs_repair": False,
            "gfw_boot": None,
            "issues": [],
            "warnings": [f"Cannot read {cfg_path} ({exc}) - run as root for full PCIe bridge audit"],
            "repair_writes": [],
        }

    header_type = cfg[0x0E] & 0x7F
    if header_type != 1 or len(cfg) < 0x40:
        return {
            "bdf": bdf,
            "bridge_bdf": bridge_bdf,
            "ok": True,
            "needs_repair": False,
            "gfw_boot": None,
            "issues": [],
            "warnings": [],
            "repair_writes": [],
        }

    cmd_reg = struct.unpack_from("<H", cfg, 0x04)[0]
    mem_base_raw, mem_lim_raw = struct.unpack_from("<HH", cfg, 0x20)
    pref_base_raw, pref_lim_raw = struct.unpack_from("<HH", cfg, 0x24)
    pref_bu32, pref_lu32 = struct.unpack_from("<II", cfg, 0x28)
    hw_mem_base = (mem_base_raw & 0xFFF0) << 16
    hw_mem_lim = ((mem_lim_raw & 0xFFF0) << 16) | 0xFFFFF
    hw_pref_base = (pref_bu32 << 32) | ((pref_base_raw & 0xFFF0) << 16)
    hw_pref_lim = (pref_lu32 << 32) | ((pref_lim_raw & 0xFFF0) << 16) | 0xFFFFF

    res_lines = _parse_pci_resource_lines(res_path)
    # Linux bridge sysfs resource indices: 14 = 32-bit MEM window, 15 = 64-bit PREF window
    if len(res_lines) > 14:
        m_start, m_end, m_flags = res_lines[14]
        if m_flags != 0 and m_end > m_start:
            exp_mb = (m_start >> 16) & 0xFFF0
            exp_ml = (m_end >> 16) & 0xFFF0
            if hw_mem_base > hw_mem_lim or mem_base_raw != exp_mb or mem_lim_raw != exp_ml:
                issues.append(
                    f"Upstream bridge {bridge_bdf} 32-bit MEMORY window mismatch/closed in HW "
                    f"(0x20=0x{mem_base_raw:04X}/0x{mem_lim_raw:04X}, expected 0x{exp_mb:04X}/0x{exp_ml:04X})"
                )
                repair_writes.append({"offset": 0x20, "width": "w", "value": exp_mb, "name": "MEMORY_BASE"})
                repair_writes.append({"offset": 0x22, "width": "w", "value": exp_ml, "name": "MEMORY_LIMIT"})

    if len(res_lines) > 15:
        p_start, p_end, p_flags = res_lines[15]
        if p_flags != 0 and p_end > p_start:
            is_64 = ((pref_base_raw & 0xF) == 1) or (p_end >= (1 << 32))
            low_nib = 0x1 if is_64 else 0x0
            exp_pb = ((p_start >> 16) & 0xFFF0) | low_nib
            exp_pl = ((p_end >> 16) & 0xFFF0) | low_nib
            exp_bu = (p_start >> 32) & 0xFFFFFFFF
            exp_lu = (p_end >> 32) & 0xFFFFFFFF
            if (
                hw_pref_base > hw_pref_lim
                or (pref_base_raw & 0xFFF0) != (exp_pb & 0xFFF0)
                or (pref_lim_raw & 0xFFF0) != (exp_pl & 0xFFF0)
                or pref_bu32 != exp_bu
                or pref_lu32 != exp_lu
            ):
                issues.append(
                    f"Upstream bridge {bridge_bdf} 64-bit PREF_MEMORY window is CLOSED/unflushed in HW "
                    f"(0x24..0x2F={pref_base_raw:04X}/{pref_lim_raw:04X} U32={pref_bu32:X}/{pref_lu32:X}, "
                    f"Linux assigned 0x{p_start:x}-0x{p_end:x})"
                )
                repair_writes.extend([
                    {"offset": 0x24, "width": "w", "value": exp_pb, "name": "PREF_MEMORY_BASE"},
                    {"offset": 0x26, "width": "w", "value": exp_pl, "name": "PREF_MEMORY_LIMIT"},
                    {"offset": 0x28, "width": "l", "value": exp_bu, "name": "PREF_BASE_UPPER32"},
                    {"offset": 0x2C, "width": "l", "value": exp_lu, "name": "PREF_LIMIT_UPPER32"},
                ])

    if (cmd_reg & 0x6) != 0x6:
        issues.append(f"Upstream bridge {bridge_bdf} COMMAND=0x{cmd_reg:04X} lacks Mem+BusMaster (0x6)")

    gfw_boot: int | None = None
    try:
        bank = FuseBank(bdf, allow_writes=False)
        try:
            gfw_boot = bank.rd(C.REG_GFW_BOOT)
        finally:
            bank.close()
    except Exception:
        gfw_boot = None

    cap_off = _find_pcie_cap_offset(cfg)
    cur_speed = cur_width = target_speed = None
    lnkctl2_off: int | None = None
    if cap_off is not None and cap_off + 0x32 <= len(cfg):
        lnksta = struct.unpack_from("<H", cfg, cap_off + 0x12)[0]
        lnkctl2_off = cap_off + 0x30
        lnkctl2 = struct.unpack_from("<H", cfg, lnkctl2_off)[0]
        cur_speed = lnksta & 0xF
        cur_width = (lnksta >> 4) & 0x3F
        target_speed = lnkctl2 & 0xF
        # If GPU is on a Gen1 link with unbooted GFW (e.g. FWSEC 0x4C after DEVIDA rebrand),
        # leaving upstream LnkCtl2 at Gen3/Gen4 risks a link drop if nvflashk triggers a link event.
        if cur_speed == 1 and target_speed > 1 and gfw_boot is not None and (gfw_boot & 0x3FF) != 0x3FF:
            clamped = (lnkctl2 & ~0xF) | 0x1
            issues.append(
                f"Upstream bridge {bridge_bdf} LnkCtl2 (0x{lnkctl2_off:02X}.w)=0x{lnkctl2:04X} targets Gen{target_speed} "
                f"while {bdf} is at Gen1 (GFW_BOOT=0x{gfw_boot:X}); clamp to Gen1 (0x{clamped:04X}) before nvflashk"
            )
            repair_writes.append({
                "offset": lnkctl2_off,
                "width": "w",
                "value": clamped,
                "orig_value": lnkctl2,
                "name": "LnkCtl2",
            })

    return {
        "bdf": bdf,
        "bridge_bdf": bridge_bdf,
        "command": f"0x{cmd_reg:04X}",
        "mem_window": f"0x{hw_mem_base:08x}-0x{hw_mem_lim:08x}",
        "pref_window": f"0x{hw_pref_base:x}-0x{hw_pref_lim:x}",
        "cur_speed": cur_speed,
        "cur_width": cur_width,
        "target_speed": target_speed,
        "lnkctl2_offset": f"0x{lnkctl2_off:02X}" if lnkctl2_off is not None else None,
        "gfw_boot": f"0x{gfw_boot:08X}" if gfw_boot is not None else None,
        "ok": len(issues) == 0,
        "needs_repair": len(repair_writes) > 0,
        "issues": issues,
        "warnings": warnings,
        "repair_writes": repair_writes,
    }


def _bridge_lnkctl2_save_path(bridge_bdf: str) -> Path:
    safe_br = bridge_bdf.replace(":", "_").replace(".", "_")
    return _global_state_root() / "bridge" / f"lnkctl2_{safe_br}.json"


def _save_bridge_orig_lnkctl2(gpu_bdf: str, bridge_bdf: str, lnkctl2_off: int, orig_val: int) -> Path:
    _ensure_secure_dir(_global_state_root() / "bridge")
    p = _bridge_lnkctl2_save_path(bridge_bdf)
    payload = {
        "utc": utc_now(),
        "boot_id": host_binding().get("boot_id", "unknown"),
        "gpu_bdf": normalize_bdf(gpu_bdf),
        "bridge_bdf": bridge_bdf,
        "lnkctl2_offset": lnkctl2_off,
        "orig_lnkctl2": orig_val & 0xFFFF,
        "orig_target_speed": orig_val & 0xF,
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def _load_bridge_orig_lnkctl2(bridge_bdf: str) -> dict[str, Any] | None:
    p = _bridge_lnkctl2_save_path(bridge_bdf)
    exists, data = _read_secure_json(p)
    if not exists or not data or "corrupt_state_file" in data:
        return None
    return data


def repair_pci_bridge_for_flash(bdf: str, *, execute: bool = False, _locked: bool = False) -> dict[str, Any]:
    """Flush closed upstream bridge MEM/PREF64 windows and clamp Gen1 LnkCtl2 before nvflashk.

    Persists the original pre-clamp LnkCtl2 value under /var/lib/cimp/bridge/ before applying
    a Gen1 clamp so `restore_pci_bridge_after_flash(bdf)` can restore it automatically.
    """
    with (nullcontext() if _locked else hardware_lock()):
        return _repair_pci_bridge_for_flash_locked(bdf, execute=execute)


def _repair_pci_bridge_for_flash_locked(bdf: str, *, execute: bool = False) -> dict[str, Any]:
    bdf = normalize_bdf(bdf)
    before = inspect_pci_bridge_readiness(bdf, _locked=True)
    out: dict[str, Any] = {
        "bdf": bdf,
        "bridge_bdf": before["bridge_bdf"],
        "before": before,
        "repair_writes": before["repair_writes"],
        "executed": False,
        "ok": before["ok"],
    }
    if not execute or not before["repair_writes"] or not before["bridge_bdf"]:
        return out
    if os.geteuid() != 0:
        raise PermissionError("PCIe bridge config write requires root")
    # Read upstream bridge LnkCap max speed so we never overwrite a valid saved Gen-max original with a lowered value
    br_cfg_bytes = (Path(_PCI_SYSFS_DEVICES_ROOT) / before["bridge_bdf"] / "config").read_bytes()
    br_cap_off = _find_pcie_cap_offset(br_cfg_bytes)
    br_lnkcap = struct.unpack_from("<I", br_cfg_bytes, br_cap_off + 0x0C)[0] if (br_cap_off is not None and len(br_cfg_bytes) >= br_cap_off + 0x10) else 0
    br_max_speed = br_lnkcap & 0xF
    has_lnkctl2_write = any(w.get("name") == "LnkCtl2" for w in before["repair_writes"])
    if has_lnkctl2_write and not (2 <= br_max_speed <= 5):
        raise ValueError(
            f"REFUSED bridge Gen1 clamp on {before['bridge_bdf']}: unreadable or non-Gen2..Gen5 LnkCap "
            f"(LnkCap=0x{br_lnkcap:08X}); cannot guarantee safe post-flash restore"
        )
    existing_saved = _load_bridge_orig_lnkctl2(before["bridge_bdf"])
    cur_boot = host_binding().get("boot_id", "unknown")
    keep_existing = (
        existing_saved is not None
        and existing_saved.get("boot_id") == cur_boot
        and "orig_lnkctl2" in existing_saved
        and (int(existing_saved["orig_lnkctl2"]) & 0xF) == br_max_speed
    )
    # Persist original LnkCtl2 value BEFORE clamping it to Gen1 (never overwrite a valid Gen-max saved original!)
    for w in before["repair_writes"]:
        if w.get("name") == "LnkCtl2" and "orig_value" in w:
            orig_v = int(w["orig_value"])
            if keep_existing:
                out["saved_orig_lnkctl2"] = f"0x{int(existing_saved['orig_lnkctl2']):04X}"
            elif (orig_v & 0xF) == br_max_speed:
                sp = _save_bridge_orig_lnkctl2(bdf, before["bridge_bdf"], int(w["offset"]), orig_v)
                out["saved_lnkctl2_path"] = str(sp)
                out["saved_orig_lnkctl2"] = f"0x{orig_v:04X}"
    cfg_path = Path(_PCI_SYSFS_DEVICES_ROOT) / before["bridge_bdf"] / "config"
    applied_writes: list[dict[str, Any]] = []
    cur = before
    for _pass in range(2):
        if not cur["repair_writes"]:
            break
        fd = os.open(str(cfg_path), os.O_RDWR)
        try:
            for w in cur["repair_writes"]:
                off = int(w["offset"])
                val = int(w["value"])
                data = struct.pack("<H", val) if w["width"] == "w" else struct.pack("<I", val)
                os.pwrite(fd, data, off)
                applied_writes.append(w)
        finally:
            os.close(fd)
        pwr_ctrl = Path(_PCI_SYSFS_DEVICES_ROOT) / bdf / "power" / "control"
        try:
            if pwr_ctrl.exists():
                pwr_ctrl.write_text("on\n", encoding="utf-8")
        except OSError:
            pass
        cur = inspect_pci_bridge_readiness(bdf, _locked=True)
        if cur["ok"]:
            break
    out["repair_writes"] = applied_writes
    out["executed"] = True
    out["after"] = cur
    out["ok"] = cur["ok"]
    if not cur["ok"]:
        raise RuntimeError("Bridge repair readback still shows issues: " + "; ".join(cur["issues"]))
    return out


def restore_pci_bridge_after_flash(
    bdf: str,
    orig_lnkctl2: int | None = None,
    *,
    execute: bool = False,
    _locked: bool = False,
) -> dict[str, Any]:
    """Restore upstream PCIe bridge LnkCtl2 after Gen1 flash clamp so Gen3/Gen4 links are not stranded.

    When orig_lnkctl2 is None, loads the value saved by repair_pci_bridge_for_flash().
    Refuses Gen1 (target speed <= 1, which triggers the Gen3 0x56 trap), invalid speed encodings (> 5),
    or poisoned 0xFFFF values.
    """
    with (nullcontext() if _locked else hardware_lock()):
        return _restore_pci_bridge_after_flash_locked(bdf, orig_lnkctl2, execute=execute)


def _restore_pci_bridge_after_flash_locked(
    bdf: str,
    orig_lnkctl2: int | None = None,
    *,
    execute: bool = False,
) -> dict[str, Any]:
    norm = normalize_bdf(bdf)
    info = inspect_pci_bridge_readiness(norm, _locked=True)
    br = info.get("bridge_bdf")
    if not br:
        return {"bdf": norm, "ok": False, "issues": ["Upstream bridge not found"]}
    cfg_p = Path(_PCI_SYSFS_DEVICES_ROOT) / br / "config"
    if not cfg_p.is_file():
        return {"bdf": norm, "bridge_bdf": br, "ok": False, "issues": [f"Missing {cfg_p}"]}
    cfg_bytes = cfg_p.read_bytes()
    cap_off = _find_pcie_cap_offset(cfg_bytes)
    if cap_off is None:
        return {"bdf": norm, "bridge_bdf": br, "ok": False, "issues": ["PCIe capability not found"]}
    lnkcap = struct.unpack_from("<I", cfg_bytes, cap_off + 0x0C)[0] if len(cfg_bytes) >= cap_off + 0x10 else 0
    max_speed = lnkcap & 0xF
    if max_speed < 2 or max_speed > 5:
        raise ValueError(
            f"REFUSED bridge restore on {br}: unreadable or non-Gen2..Gen5 LnkCap max speed (LnkCap=0x{lnkcap:08X})"
        )

    saved = _load_bridge_orig_lnkctl2(br)
    saved_val: int | None = None
    if saved and "orig_lnkctl2" in saved:
        sv = int(saved["orig_lnkctl2"])
        if 0 <= sv < 0xFFFF and (sv & 0xF) == max_speed:
            saved_val = sv

    val_source = "explicit"
    if orig_lnkctl2 is None:
        if saved_val is None:
            return {
                "bdf": norm,
                "bridge_bdf": br,
                "ok": False,
                "issues": [
                    f"No valid saved pre-clamp LnkCtl2 record found for bridge {br} (LnkCap max Gen{max_speed}); "
                    f"pass --restore-lnkctl2 0x{max_speed:04X}"
                ],
            }
        orig_lnkctl2 = saved_val
        val_source = "saved"

    if isinstance(orig_lnkctl2, bool) or not isinstance(orig_lnkctl2, int) or not (0 <= orig_lnkctl2 <= 0xFFFF):
        raise ValueError(f"REFUSED invalid LnkCtl2 restore value: {orig_lnkctl2!r}")
    if orig_lnkctl2 == 0xFFFF:
        raise ValueError("REFUSED poisoned LnkCtl2 restore value 0xFFFF")
    target_speed = orig_lnkctl2 & 0xF
    if target_speed <= 1 or target_speed > 5:
        raise ValueError(
            f"REFUSED unsafe LnkCtl2 restore value 0x{orig_lnkctl2:04X} (target link speed Gen{target_speed}): "
            "Gen1 (<=1) triggers the Gen3 0x56 trap and strands the card"
        )
    # Restore ONLY the saved pre-clamp original (matching LnkCap max) OR clean LnkCap max speed!
    matches_saved = (saved_val is not None and orig_lnkctl2 == saved_val)
    matches_lnkcap_max = (orig_lnkctl2 == max_speed)
    if not (matches_saved or matches_lnkcap_max):
        raise ValueError(
            f"REFUSED LnkCtl2 restore value 0x{orig_lnkctl2:04X} on bridge {br} (LnkCap max Gen{max_speed}): "
            f"only the saved original ({f'0x{saved_val:04X}' if saved_val is not None else 'none'}) or "
            f"LnkCap max (0x{max_speed:04X}) is permitted (below-max speeds trigger the Gen3 0x56 trap)"
        )

    lnkctl2_off = cap_off + 0x30
    cmd = ["setpci", "-s", br, f"0x{lnkctl2_off:x}.w=0x{orig_lnkctl2 & 0xFFFF:04x}"]
    out: dict[str, Any] = {
        "bdf": norm,
        "bridge_bdf": br,
        "lnkctl2_offset": f"0x{lnkctl2_off:x}",
        "restore_value": f"0x{orig_lnkctl2 & 0xFFFF:04X}",
        "target_speed_gen": target_speed,
        "value_source": val_source,
        "cmd": cmd,
        "executed": False,
        "ok": True,
    }
    if execute:
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
        out["executed"] = True
        out["rc"] = res.returncode
        out["ok"] = res.returncode == 0
        if res.returncode != 0:
            out["stderr"] = res.stderr.strip()
        else:
            # Verify LnkCtl2 readback from bridge config space matches restored target!
            rb_bytes = cfg_p.read_bytes()
            if len(rb_bytes) < lnkctl2_off + 2:
                out["ok"] = False
                out["issues"] = [f"Bridge config truncated on LnkCtl2 readback ({cfg_p})"]
            else:
                rb_val = struct.unpack_from("<H", rb_bytes, lnkctl2_off)[0]
                out["readback_lnkctl2"] = f"0x{rb_val:04X}"
                if (rb_val & 0xF) != target_speed:
                    out["ok"] = False
                    out["issues"] = [
                        f"Bridge {br} LnkCtl2 readback mismatch after setpci: "
                        f"wrote 0x{orig_lnkctl2 & 0xFFFF:04X} (Gen{target_speed}), read back 0x{rb_val:04X} (Gen{rb_val & 0xF})"
                    ]
    return out


def a100_preflight(
    bdf: str,
    target_profile: str,
    rom_path: Path,
    *,
    nvflashk: str = "nvflashk",
    card_count: int | None = None,
    ws: FleetWorkspace | None = None,
    _locked: bool = False,
) -> dict[str, Any]:
    """Fail-closed preflight before flashing an A100 40GB (0x20F1) or 80GB (0x20B5) VBIOS."""
    with (nullcontext() if _locked else hardware_lock()):
        return _a100_preflight_locked(
            bdf,
            target_profile,
            rom_path,
            nvflashk=nvflashk,
            card_count=card_count,
            ws=ws,
        )


def _a100_preflight_locked(
    bdf: str,
    target_profile: str,
    rom_path: Path,
    *,
    nvflashk: str = "nvflashk",
    card_count: int | None = None,
    ws: FleetWorkspace | None = None,
) -> dict[str, Any]:
    if target_profile not in A100_TARGETS:
        raise ValueError(f"Unknown A100 target {target_profile!r} (valid: {', '.join(A100_TARGETS)})")
    spec = A100_TARGETS[target_profile]
    bdf = normalize_bdf(bdf)
    rom = inspect_vbios_rom(rom_path)
    issues: list[str] = []

    if rom["forbidden"]:
        issues.append("FORBIDDEN ROM DEVICE ID: " + "; ".join(rom["forbidden"]))
    if rom["primary_device_id"] != spec["expected_rom_devid"]:
        issues.append(
            f"ROM device ID 0x{rom['primary_device_id']:04X} != expected 0x{spec['expected_rom_devid']:04X} "
            f"for {target_profile}"
        )

    try:
        require_driverless(bdf, allow_bound_for_read=False)
        driverless_ok = True
    except Exception as exc:
        driverless_ok = False
        issues.append(str(exc))

    gpus = discover_pci_ga100()
    n_cards = card_count if card_count is not None else max(1, len(gpus))
    live_gpu = next((g for g in gpus if g["bdf"] == bdf), None)
    live_devid = int(live_gpu["device"]) if live_gpu else None
    warnings: list[str] = []
    if live_devid is not None and live_devid != spec["expected_rom_devid"]:
        warnings.append(
            f"Live PCI device ID on {bdf} is 0x{live_devid:04X} (expected 0x{spec['expected_rom_devid']:04X}) - "
            f"burn PCIe DEVIDA Rebrand = {target_profile} in Stage 3+4 and cold-boot BEFORE flashing A100 VBIOS!"
        )
    needed_mmio_gib = n_cards * spec["min_mmio64_gib_per_card"]
    host_mmio_gib = check_host_mmio64_gib()
    if host_mmio_gib is not None and host_mmio_gib < needed_mmio_gib:
        issues.append(
            f"Host 64-bit PCI MMIO window ({host_mmio_gib} GiB) < required {needed_mmio_gib} GiB "
            f"for {n_cards} card(s) - enable Above-4G Decoding / 64-bit MMIO in host BIOS first!"
        )
    root_bus, root_mmio_gib = check_root_bus_mmio64_gib(bdf)
    if root_mmio_gib is not None and root_mmio_gib < spec["min_mmio64_gib_per_card"]:
        issues.append(
            f"Root PCI Bus {root_bus} 64-bit MMIO ({root_mmio_gib} GiB) < {spec['min_mmio64_gib_per_card']} GiB "
            f"needed for {target_profile} BAR1 on {bdf}"
        )

    bridge = inspect_pci_bridge_readiness(bdf, _locked=True)
    issues.extend(bridge["issues"])
    warnings.extend(bridge["warnings"])

    from .sim import active_sim

    sim = active_sim()
    if sim is not None and nvflashk == "nvflashk":
        exe = "/usr/local/bin/nvflashk (sim)"
    else:
        exe = find_tool_binary(nvflashk, ws=ws)
    if not exe:
        issues.append(f"Cross-flasher not found: {nvflashk!r} (place nvflashk in PATH, /usr/local/bin, ~/.config/cimp/a100-kit, or ~/.config/cimp/ten-gb)")

    return {
        "bdf": bdf,
        "target_profile": target_profile,
        "target_name": spec["name"],
        "live_devid": f"0x{live_devid:04X}" if live_devid is not None else None,
        "expected_devid": f"0x{spec['expected_rom_devid']:04X}",
        "expected_subsys": f"0x{spec['expected_subsys']:04X}",
        "rom": rom,
        "driverless_ok": driverless_ok,
        "host_mmio64_gib": host_mmio_gib,
        "root_bus": root_bus,
        "root_bus_mmio64_gib": root_mmio_gib,
        "required_mmio64_gib": needed_mmio_gib,
        "detected_ga100_count": len(gpus),
        "bridge": bridge,
        "nvflashk": exe,
        "issues": issues,
        "warnings": warnings,
        "ready": len(issues) == 0,
    }


def list_nvflash_adapters(nvflashk: str = "nvflashk", *, ws: FleetWorkspace | None = None) -> dict[str, Any]:
    """Run read-only `nvflashk --auto --noconfirm --list` and map BDF -> adapter index and PCI device ID."""
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        lines = ["Simulated nvflashk --list:"]
        bdf_to_idx: dict[str, int] = {}
        bdf_to_devid: dict[str, int] = {}
        for idx, g in enumerate(discover_pci_ga100()):
            bdf = g["bdf"]
            bdf_to_idx[bdf] = idx
            bdf_to_devid[bdf] = int(g["device"])
            seg, bus, devfn = bdf.split(":")
            dev, fn = devfn.split(".")
            lines.append(
                f" <{idx}> GA100 (10DE,{g['device']:04X},10DE,{g.get('subsys_device', 0):04X}) "
                f"S:{seg[-2:].upper()},B:{bus.upper()},D:{dev.upper()},F:{fn}"
            )
        return {"ok": True, "lines": lines, "bdf_to_index": bdf_to_idx, "bdf_to_devid": bdf_to_devid}

    exe = find_tool_binary(nvflashk, ws=ws)
    if not exe:
        return {"ok": False, "lines": [f"nvflashk not found: {nvflashk}"], "bdf_to_index": {}, "bdf_to_devid": {}}
    proc = subprocess.run(
        [exe, "--auto", "--noconfirm", "--list"],
        input="",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    raw_lines = [ln.rstrip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    bdf_to_idx: dict[str, int] = {}
    bdf_to_devid: dict[str, int] = {}
    duplicate_bdfs: set[str] = set()
    pat = re.compile(
        r"[\[<]\s*(\d+)\s*[\]>].*?S\s*:\s*([0-9A-Fa-f]{2,8})\s*,\s*B\s*:\s*([0-9A-Fa-f]{2})"
        r"\s*,\s*D\s*:\s*([0-9A-Fa-f]{2})\s*,\s*F\s*:\s*([0-9A-Fa-f]{1,2})(?![0-9A-Fa-f])",
        re.I,
    )
    dev_pat = re.compile(r"\(\s*10DE\s*,\s*([0-9A-Fa-f]{4})\s*,", re.I)
    for ln in raw_lines:
        m = pat.search(ln)
        if m:
            idx = int(m.group(1))
            seg_raw = m.group(2).lower()
            seg = seg_raw.zfill(4) if len(seg_raw) <= 4 else seg_raw.zfill(8)
            bus = m.group(3).lower().zfill(2)
            dev = m.group(4).lower().zfill(2)
            fn_val = int(m.group(5), 16)
            if fn_val > 7:
                continue
            fn = f"{fn_val:x}"
            try:
                bdf_key = normalize_bdf(f"{seg}:{bus}:{dev}.{fn}")
            except ValueError:
                continue
            if bdf_key in bdf_to_idx:
                duplicate_bdfs.add(bdf_key)
                continue
            bdf_to_idx[bdf_key] = idx
            dm = dev_pat.search(ln)
            if dm:
                bdf_to_devid[bdf_key] = int(dm.group(1), 16)
    return {
        "ok": proc.returncode == 0,
        "lines": raw_lines,
        "bdf_to_index": bdf_to_idx,
        "bdf_to_devid": bdf_to_devid,
        "duplicate_bdfs": sorted(duplicate_bdfs),
    }


def resolve_adapter_index_for_bdf(
    exe: str,
    bdf: str,
    *,
    requested_index: int | None = None,
    expected_devids: tuple[int, ...] | None = None,
    ws: FleetWorkspace | None = None,
) -> tuple[int, int | None, dict[str, Any]]:
    """Fail-closed BDF -> nvflash adapter index lookup (refuses missing, duplicate, index mismatch, or missing/wrong device ID)."""
    norm = normalize_bdf(bdf)
    nv_list = list_nvflash_adapters(exe, ws=ws)
    if not nv_list.get("ok"):
        raise RuntimeError(
            f"REFUSED: {exe} --list failed; cannot verify adapter index for {norm} "
            f"(output: {' | '.join(nv_list.get('lines', [])[:4])})"
        )
    dups = set(nv_list.get("duplicate_bdfs") or ())
    if norm in dups:
        raise RuntimeError(
            f"REFUSED: {exe} --list returned duplicate adapter entries for target BDF {norm}; refusing ambiguous flash"
        )
    bmap = nv_list.get("bdf_to_index") or {}
    if norm not in bmap:
        raise RuntimeError(
            f"REFUSED: target BDF {norm} not found in {exe} --list (visible BDFs: {sorted(bmap.keys())})"
        )
    resolved_idx = int(bmap[norm])
    if requested_index is not None and int(requested_index) != resolved_idx:
        raise RuntimeError(
            f"REFUSED: requested --index {requested_index} does NOT match {exe} --list index {resolved_idx} for {norm}"
        )
    listed_dev = (nv_list.get("bdf_to_devid") or {}).get(norm)
    if expected_devids is not None:
        exp_str = ", ".join(f"0x{d:04X}" for d in expected_devids)
        if listed_dev is None:
            raise RuntimeError(
                f"REFUSED: {exe} --list entry for {norm} (index {resolved_idx}) omitted PCI device ID; "
                f"cannot verify expected [{exp_str}]"
            )
        if listed_dev not in expected_devids:
            raise RuntimeError(
                f"REFUSED: {exe} --list reports device 0x{listed_dev:04X} at {norm} (index {resolved_idx}), "
                f"expected one of [{exp_str}]"
            )
    return resolved_idx, listed_dev, nv_list


def flash_a100_vbios(
    bdf: str,
    target_profile: str,
    rom_path: Path,
    ws: FleetWorkspace,
    *,
    nvflashk: str = "nvflashk",
    adapter_index: int | None = None,
    allow_multi_card: bool = False,
    allow_devid_mismatch: bool = False,
    yes_flash: bool = False,
    interactive_tty: bool = True,
    suspend_ui=None,
    on_progress=None,
) -> dict[str, Any]:
    """Back up stock VBIOS via zero-Falcon BAR0 NV_PROM mmap and cross-flash via single-op nvflashk.

    Enforces GA100 one-window-one-op discipline:
      - Zero nvflashk --save or --protectoff calls precede -6 in the flash boot.
      - Runs the verified single-op command:
        `nvflashk --index=N -6 --reallocateglob --mergeinforom <rom>`
      - Hands the real TTY to nvflashk (via suspend_ui when called from TUI) so the operator
        confirms the adapter/ROM prompt interactively instead of piping stdin.
      - Does NOT run post-flash InfoROM IMG patching in the same boot; operator MUST S5 cold-cycle
        onto the new A100 VBIOS (GFW_BOOT=0x3FF, live subsys match) before updating InfoROM IMG.
    """
    with hardware_lock():
        return _flash_a100_vbios_locked(
            bdf,
            target_profile,
            rom_path,
            ws,
            nvflashk=nvflashk,
            adapter_index=adapter_index,
            allow_multi_card=allow_multi_card,
            allow_devid_mismatch=allow_devid_mismatch,
            yes_flash=yes_flash,
            interactive_tty=interactive_tty,
            suspend_ui=suspend_ui,
            on_progress=on_progress,
        )


def _flash_a100_vbios_locked(
    bdf: str,
    target_profile: str,
    rom_path: Path,
    ws: FleetWorkspace,
    *,
    nvflashk: str = "nvflashk",
    adapter_index: int | None = None,
    allow_multi_card: bool = False,
    allow_devid_mismatch: bool = False,
    yes_flash: bool = False,
    interactive_tty: bool = True,
    suspend_ui=None,
    on_progress=None,
) -> dict[str, Any]:
    def _prog(msg: str) -> None:
        if on_progress is not None:
            on_progress(msg)

    norm_bdf = normalize_bdf(bdf)

    def _enforce_ecid_flash_gates(live_ecid: str) -> None:
        if not live_ecid:
            raise RuntimeError(
                f"REFUSED A100 VBIOS flash on {norm_bdf}: could not read live silicon ECID over BAR0 to verify "
                "host-global holds and Pass-1 cold-verify gates."
            )
        g_hold = get_global_partial_hold(live_ecid) or find_unmatched_journal_begin(live_ecid, ws=ws)
        bip = get_burn_in_progress(live_ecid)
        pend = get_pending_cold_verify(live_ecid)
        if g_hold or bip:
            raise RuntimeError(
                f"REFUSED A100 VBIOS flash on {norm_bdf} ({live_ecid}): active partial-burn hold or burn-in-progress "
                f"marker ({g_hold or bip}). DO NOT COLD-BOOT or flash before inspecting the hardware journal."
            )
        if pend:
            raise RuntimeError(
                f"REFUSED A100 VBIOS flash on {norm_bdf} ({live_ecid}): Pass-1 cold-boot verification is still pending "
                f"({pend.get('plan_path', 'verify-cold owed')}). Run `cimp 10g verify-cold` on a cold boot first."
            )

    from .sim import SimFuseBank, active_sim
    sim_cur = active_sim()
    if sim_cur is not None:
        sb = SimFuseBank(norm_bdf)
        try:
            sim_ecid, _, _ = read_ecid(sb)
        finally:
            sb.close()
        _enforce_ecid_flash_gates(sim_ecid)

    _prog(f"{bdf}: Running A100 VBIOS preflight (PCIR, MMIO64, PCIe bridge, driverless)...")
    pf = a100_preflight(bdf, target_profile, rom_path, nvflashk=nvflashk, ws=ws, _locked=True)
    if not pf["ready"]:
        raise RuntimeError("A100 VBIOS preflight failed: " + "; ".join(pf["issues"]))
    if yes_flash and not allow_devid_mismatch and pf.get("live_devid") and pf["live_devid"] != pf["expected_devid"]:
        raise RuntimeError(
            f"REFUSING VBIOS FLASH on {bdf}: live PCI device ID is {pf['live_devid']}, not {pf['expected_devid']}! "
            f"Run Stage 3 Plan with PCIe DEVIDA Rebrand = {target_profile}, burn Stage 4, and cold-boot first."
        )
    if pf["detected_ga100_count"] > 1 and not allow_multi_card:
        raise RuntimeError(
            f"{pf['detected_ga100_count']} GA100 cards present! Cross-flashing is safest one card at a time; "
            "pass --allow-multi-card with an explicit --index N only if you verified nvflashk adapter indices."
        )
    if pf["detected_ga100_count"] > 1 and adapter_index is None:
        raise RuntimeError("Multi-card flash requires explicit --index N matching nvflashk --list")

    exe = pf["nvflashk"]
    stamp = utc_now().replace(":", "").replace("-", "")
    bdir = ws.root / "backups" / "vbios" / f"{bdf.replace(':', '_')}_{stamp}"
    bdir.mkdir(parents=True, exist_ok=True)
    stock_rom = bdir / "stock_backup.rom"
    log_path = bdir / "nvflashk.log"

    spec = A100_TARGETS[target_profile]
    exp_devs = None if allow_devid_mismatch else (int(spec["expected_rom_devid"]),)
    resolved_idx, listed_dev, _nv_list = resolve_adapter_index_for_bdf(
        exe,
        bdf,
        requested_index=adapter_index,
        expected_devids=exp_devs,
        ws=ws,
    )
    idx_args = [f"--index={resolved_idx}"]
    flash_cmd = [exe, *idx_args, "-6", "--reallocateglob", "--mergeinforom", str(Path(rom_path).resolve())]
    result: dict[str, Any] = {
        "utc": utc_now(),
        "boot_id": host_binding()["boot_id"],
        "bdf": normalize_bdf(bdf),
        "target_profile": target_profile,
        "rom_sha256": pf["rom"]["sha256"],
        "backup_dir": str(bdir),
        "backup_method": "bar0_nv_prom_mmap",
        "flash_cmd": flash_cmd,
        "interactive_tty": interactive_tty,
        "mode": "flash" if yes_flash else "dry-run",
        "preflight": pf,
    }
    if not yes_flash:
        if sim_cur is None:
            try:
                bank_dry = FuseBank(bdf, allow_writes=False)
                try:
                    dry_ecid, _, _ = read_ecid(bank_dry)
                finally:
                    bank_dry.close()
            except Exception as exc:
                raise RuntimeError(
                    f"REFUSED A100 VBIOS flash dry-run on {norm_bdf}: unable to read live silicon ECID via BAR0 ({exc})"
                ) from exc
            _enforce_ecid_flash_gates(dry_ecid)
            result["ecid"] = dry_ecid
        result["status"] = "dry_run_ok"
        return result

    def _record_card_flash(res_obj: dict[str, Any]) -> None:
        rec = ws.find_card_by_bdf(normalize_bdf(bdf))
        flash_ecid = str(res_obj.get("ecid") or (rec.get("ecid") if rec else "") or "").strip()
        if flash_ecid:
            record_vbios_flash_boot(
                flash_ecid,
                {
                    "bdf": norm_bdf,
                    "boot_id": res_obj["boot_id"],
                    "target_profile": target_profile,
                    "rom_name": rom_path.name,
                    "rom_sha256": res_obj["rom_sha256"],
                },
            )
        if rec and rec.get("ecid"):
            spec_t = A100_TARGETS[target_profile]
            rec["sku_id"] = int(spec_t["expected_rom_devid"])
            rec["sku_name"] = C.SKU_INFO.get(rec["sku_id"], {}).get("name", spec_t["name"])
            rec["vbios_flashed"] = {
                "utc": res_obj["utc"],
                "boot_id": res_obj["boot_id"],
                "target_profile": target_profile,
                "rom_name": rom_path.name,
                "rom_version": pf["rom"]["versions"][0] if pf["rom"]["versions"] else None,
                "rom_sha256": res_obj["rom_sha256"],
                "stock_rom_backup": str(stock_rom),
                "backup_method": res_obj["backup_method"],
            }
            rec["inforom_img_matched"] = False
            ws.save_card(rec["ecid"], rec)

    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        card = sim.get_card(bdf)
        _prog(f"{bdf}: Backing up stock VBIOS via BAR0 NV_PROM mmap -> stock_backup.rom (zero Falcon touch)...")
        stock_bytes = sim.build_prom_image(bdf)[:0xFF000]
        stock_rom.write_bytes(stock_bytes)
        result["ecid"] = sim_ecid
        result["simulated"] = True
        result["stock_rom_sha256"] = sha256_bytes(stock_bytes)
        _prog(f"{bdf}: Running single-op nvflashk -6 --reallocateglob --mergeinforom {rom_path.name}...")
        spec = A100_TARGETS[target_profile]
        card["pending_subsys_device"] = int(spec["expected_subsys"])
        if pf["rom"]["versions"]:
            card["vbios_version"] = pf["rom"]["versions"][0]
        sim.save()
        result["flash_rc"] = 0
        atomic_write_json(bdir / "flash_receipt.json", result)
        _record_card_flash(result)
        result["status"] = "flashed_needs_cold_boot"
        return result

    if not interactive_tty:
        raise RuntimeError(
            "REFUSED: live nvflashk -6 cross-flash requires an interactive TTY "
            "(never pairs -6 with --auto --noconfirm on real hardware)"
        )

    # Keep unbound GPU awake (prevent D3 / 0xFFFFFFFF during BAR0 backup & SPI write)
    _prog(f"{bdf}: Waking GPU (power/control=on)...")
    pwr_ctrl = Path(_PCI_SYSFS_DEVICES_ROOT) / normalize_bdf(bdf) / "power" / "control"
    try:
        if pwr_ctrl.exists():
            pwr_ctrl.write_text("on\n", encoding="utf-8")
    except OSError:
        pass

    # 1. Zero-Falcon-touch stock VBIOS capture from BAR0 NV_PROM (0x300000..0x3FEFFF, 1,044,480 B)
    _prog(f"{bdf}: Backing up stock VBIOS via BAR0 NV_PROM mmap -> stock_backup.rom (zero Falcon touch)...")
    bank = FuseBank(bdf, allow_writes=False)
    try:
        live_ecid, _, _ = read_ecid(bank)
        _enforce_ecid_flash_gates(live_ecid)
        result["ecid"] = live_ecid
        prom_bytes = bank.read_prom(0, 0xFF000)
    finally:
        bank.close()
    if len(prom_bytes) != 0xFF000 or b"PCIR" not in prom_bytes[:0x40000]:
        raise RuntimeError(f"BAR0 NV_PROM readback invalid on {bdf} (len={len(prom_bytes)}); aborting before nvflashk")
    stock_rom.write_bytes(prom_bytes)
    result["stock_rom_sha256"] = sha256_bytes(prom_bytes)

    # 2. Single-op nvflashk cross-flash (NO --protectoff, NO prior nvflashk --save!)
    _prog(f"{bdf}: Launching single-op nvflashk -6 --reallocateglob --mergeinforom (do not power off)...")
    with log_path.open("a", encoding="utf-8") as f:
        f.write(f"# utc={result['utc']} bdf={bdf} stock_prom_sha256={result['stock_rom_sha256']}\n")
        f.write(f"$ {' '.join(flash_cmd)}\n")

    if interactive_tty:
        def _exec_interactive() -> subprocess.CompletedProcess[Any]:
            print("\n" + "=" * 78)
            print(f"cmpctl A100 VBIOS FLASH - {bdf} -> {target_profile} ({A100_TARGETS[target_profile]['name']})")
            print(f"  Stock NV_PROM saved: {stock_rom} (SHA256 {result['stock_rom_sha256'][:16]}...)")
            print(f"  Target ROM:          {rom_path.name} (SHA256 {result['rom_sha256'][:16]}...)")
            print(f"  Command:             {' '.join(flash_cmd)}")
            print("Verify adapter index & IDs on screen, then press 'y' at nvflashk's prompt (Enter alone cancels with rc=2!). Do NOT power off.")
            print("=" * 78 + "\n", flush=True)
            proc = subprocess.run(flash_cmd, check=False)
            print(f"\n[cimp 10g] nvflashk exited with code {proc.returncode}.", flush=True)
            if suspend_ui is not None:
                try:
                    input("Press Enter to return to cmpctl...")
                except EOFError:
                    pass
            return proc

        if suspend_ui is not None:
            with suspend_ui():
                f_proc = _exec_interactive()
        else:
            f_proc = _exec_interactive()
        with log_path.open("a", encoding="utf-8") as f:
            f.write(f"# interactive_tty=True returncode={f_proc.returncode}\n")
    else:
        raise RuntimeError(
            "REFUSED: live nvflashk -6 cross-flash requires an interactive TTY "
            "(never pairs -6 with --auto --noconfirm on real hardware)"
        )

    result["flash_rc"] = f_proc.returncode
    result["log_path"] = str(log_path)
    atomic_write_json(bdir / "flash_receipt.json", result)
    if f_proc.returncode != 0:
        raise RuntimeError(
            f"nvflashk -6 failed (rc={f_proc.returncode}); stock NV_PROM backup preserved at {stock_rom}; see {log_path}"
        )
    _record_card_flash(result)
    result["status"] = "flashed_needs_cold_boot"
    return result
