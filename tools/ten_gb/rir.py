"""Stage 2: Guarded 10GB CMP 170HX RIR gate opener (DSOV 1 -> 0).

Clears both PRI (row 0 bit 5 -> 0x0015) and RED (row 1 bit 5 -> 0x0095) copies
of DISABLE_SW_OVERRIDE using blank RIR row 0 (combined 0x00950015 word) on 10GB 0x2082 cards.

Volatile PLM Opener (for fresh factory DSOV=1 10GB cards):
  Cold-booted production GA100s gate DEBUGCTRL_PLM (0x8200E0) and
  FUSEWDATA_PLM (0x8200F4) at level 3 (0xFFFFFF8F). On 10GB 0x2082 cards,
  `open_plm_via_gpu_unlock()` loads our bundled `gpu_unlock.ko` (which runs the
  signed GA100 SEC2 Booter ROP `ga100_privileged[]`, opening 0x8200E0, 0x8200F4,
  and 0x8200FC to 0xFFFFFFFF without re-locking them in `ga100_handover[]`),
  immediately calls `rmmod gpu_unlock` to restore clean driverless state, and
  verifies all PLM/controller readbacks over BAR0 before any RIR read or write.

Safety properties:
  - Refuses 8GB (0x20C2) or any card with spent/insufficient RIR slots.
  - Skips cards that already have DSOV == 0 (or both 0x0015 & 0x0095 burned).
  - Proven direct row-0 RIR write (matches lab-verified ga100_rir.c):
      Writes combined PRI+RED DSOV clear record (0x00950015) directly to blank
      RIR row 0 (FUSEADDR == 0 under DEBUGCTRL.RWL=1). Refuses non-zero RIR rows
      until another row is silicon-proven, refuses conflicting DSOV=1 records,
      and checks main row 0 before/after to catch any freak RWL drop.
  - Always writes pre-burn and post-burn 512+8-row backups + fsynced JSONL journal.
  - Default is DRY RUN; requires explicit --yes-burn to touch OTP.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import lzma
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

from . import constants as C
from .bar0 import (
    FuseBank,
    HardwareError,
    PartialBurnError,
    hardware_lock,
    loaded_gpu_modules,
    normalize_bdf,
    read_ecid,
)
from .state import sha256_bytes

_PCI_SYSFS_DEVICES_ROOT = "/sys/bus/pci/devices"
def _run_quiet(cmd: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, check=False)


def _discover_deb(pattern: str) -> Path | None:
    cimp_cfg = Path(os.environ.get("CIMP_CONFIG_DIR") or (Path.home() / ".config" / "cimp"))
    for d in (
        cimp_cfg / "ten-gb" / "debs",
        cimp_cfg / "debs",
        Path("/var/lib/cmpctl/debs"),
        Path("/opt/cmpctl/debs"),
    ):
        if not d.is_dir():
            continue
        hits = sorted(d.glob(pattern))
        if hits:
            return hits[-1].resolve()
    return None
from .intake import decode_rir_rows
from .state import FleetWorkspace, atomic_write_json, clear_burn_in_progress, set_burn_in_progress, utc_now

GA100_BOOTER_FW_CANDIDATES: tuple[Path, ...] = (
    Path("/lib/firmware/gpu-unlock/610.43.03/booter_load_ga100.bin"),
    Path("/usr/lib/firmware/gpu-unlock/610.43.03/booter_load_ga100.bin"),
)


def _cmdline_blocks_gpu_unlock(cmdline_path: Path = Path("/proc/cmdline")) -> bool:
    """Return True if kernel module_blacklist= explicitly blocks gpu_unlock (blocks even insmod)."""
    if not cmdline_path.exists():
        return False
    text = cmdline_path.read_text(encoding="utf-8", errors="ignore")
    for tok in text.split():
        if tok.startswith("module_blacklist="):
            mods = [m.strip() for m in tok.split("=", 1)[1].split(",") if m.strip()]
            if "gpu_unlock" in mods:
                return True
    return False


def _find_gpu_unlock_ko() -> Path | None:
    """Return path to installed gpu_unlock kernel module (.ko / .ko.zst / .ko.xz / .ko.gz)."""
    if shutil.which("modinfo"):
        res = subprocess.run(
            ["modinfo", "-n", "gpu_unlock"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            p = Path(res.stdout.strip())
            if p.is_file():
                return p
    krel = os.uname().release
    base = Path(f"/lib/modules/{krel}")
    if base.is_dir():
        for ext in ("ko", "ko.zst", "ko.xz", "ko.gz"):
            hits = list(base.rglob(f"gpu_unlock.{ext}"))
            if hits:
                return hits[0]
    return None


def _has_ga100_booter_firmware() -> bool:
    return any(p.is_file() for p in GA100_BOOTER_FW_CANDIDATES)


def _ensure_gpu_unlock_installed(*, on_progress=None) -> Path:
    """Verify gpu-unlock firmware and DKMS module are installed (never runs apt-get/dpkg silently)."""
    ko = _find_gpu_unlock_ko()
    fw_ok = _has_ga100_booter_firmware()
    if ko is not None and fw_ok:
        return ko

    dkms_deb = _discover_deb("gpu-unlock-dkms*.deb")
    fw_deb = _discover_deb("gpu-unlock-firmware*.deb")
    hint = (
        f"Install manually first: sudo apt-get install {fw_deb} {dkms_deb}"
        if (dkms_deb and fw_deb)
        else "Install gpu-unlock-firmware and gpu-unlock-dkms (610.43.03) manually before running open-plm."
    )
    raise HardwareError(
        f"gpu_unlock.ko or booter_load_ga100.bin is not installed (ko={ko}, fw={fw_ok}). {hint}"
    )


def _prepare_ko_for_insmod(ko_path: Path) -> tuple[Path, Path | None]:
    """Return (plain_ko_path, optional_temp_path_to_unlink) decompressing .zst/.xz/.gz if needed."""
    name = ko_path.name
    if name.endswith(".ko"):
        return ko_path, None
    fd, tmp_name = tempfile.mkstemp(prefix="cmpctl_gpu_unlock_", suffix=".ko")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        if name.endswith(".ko.zst"):
            zstd = shutil.which("zstd") or shutil.which("unzstd")
            if not zstd:
                raise HardwareError(f"Cannot decompress {ko_path}: zstd not found in PATH")
            res = subprocess.run(
                [zstd, "-dc", str(ko_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                raise HardwareError(f"zstd decompression failed for {ko_path}: {res.stderr.decode(errors='ignore')}")
            tmp_path.write_bytes(res.stdout)
        elif name.endswith(".ko.xz"):
            tmp_path.write_bytes(lzma.decompress(ko_path.read_bytes()))
        elif name.endswith(".ko.gz"):
            tmp_path.write_bytes(gzip.decompress(ko_path.read_bytes()))
        else:
            raise HardwareError(f"Unsupported kernel module compression format: {ko_path}")
        return tmp_path, tmp_path
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def open_plm_via_gpu_unlock(
    bdfs: list[str],
    ws: FleetWorkspace,
    *,
    on_progress=None,
    _locked: bool = False,
) -> dict[str, Any]:
    from contextlib import nullcontext

    lock_cm = nullcontext() if _locked else hardware_lock()
    with lock_cm:
        return _open_plm_via_gpu_unlock_locked(bdfs, ws, on_progress=on_progress)


def _open_plm_via_gpu_unlock_locked(
    bdfs: list[str],
    ws: FleetWorkspace,
    *,
    on_progress=None,
) -> dict[str, Any]:
    """Volatile Stage 2 PLM opener: unlock DEBUGCTRL_PLM (0x8200E0) & FUSEWDATA_PLM (0x8200F4).

    Uses the bundled signed GA100 SEC2 Booter ROP (`gpu_unlock.ko targets=<bdfs> vram_temps=0`)
    and immediately unloads `gpu_unlock` via `rmmod`, leaving the host cleanly driverless
    with 0x8200E0=0xFFFFFFFF and 0x8200F4=0xFFFFFFFF live until power cycle.
    """
    norm_bdfs = [normalize_bdf(b) for b in bdfs]
    if not norm_bdfs:
        return {"opened": [], "method": "noop"}

    from .sim import active_sim

    sim = active_sim()
    # Strict 0x2082 allow-list BEFORE loading gpu_unlock.ko (refuses 0x20C2, 0x20B5, 0x20F1, etc.)
    for bdf in norm_bdfs:
        if sim is not None:
            dev_id = int(sim.get_card(bdf)["pci_device"])
        else:
            dev_p = Path(_PCI_SYSFS_DEVICES_ROOT) / bdf / "device"
            if not dev_p.is_file():
                raise HardwareError(f"Cannot read PCI device ID for {bdf} ({dev_p})")
            dev_id = int(dev_p.read_text(encoding="utf-8").strip(), 16)
        if dev_id != 0x2082:
            raise HardwareError(
                f"REFUSED open_plm on {bdf}: PCI device ID is 0x{dev_id:04X}, "
                "not stock 10 GB CMP 170HX (0x2082)"
            )

    if sim is not None:
        if not sim.host["driverless"]:
            raise HardwareError("[SIM] Host must be driverless before opening PLM for RIR")
        opened_sim: list[dict[str, Any]] = []
        for bdf in norm_bdfs:
            c = sim.get_card(bdf)
            regs = c["latched_regs"]
            regs[f"0x{C.REG_DEBUGCTRL_PLM:06X}"] = 0xFFFFFFFF
            regs[f"0x{C.REG_FUSEWDATA_PLM:06X}"] = 0xFFFFFFFF
            regs[f"0x{C.REG_FUSECTRL_PLM:06X}"] = 0xFFFFFFFF
            regs[f"0x{C.REG_PRIV_MASK:06X}"] = 0xFFFFFFFF
            opened_sim.append({
                "bdf": bdf,
                "debugctrl_plm": "0xFFFFFFFF",
                "fusewdata_plm": "0xFFFFFFFF",
                "priv_mask": "0xFFFFFFFF",
            })
        sim.save()
        return {"simulated": True, "method": "gpu_unlock_booter_rop", "opened": opened_sim}

    if os.geteuid() != 0:
        raise PermissionError("Opening volatile GA100 PLMs via gpu_unlock.ko requires root")
    mods = loaded_gpu_modules()
    if mods:
        raise HardwareError(
            f"Host is not driverless ({', '.join(mods)} loaded) - refusing Stage 2 PLM opener"
        )
    if _cmdline_blocks_gpu_unlock():
        raise HardwareError(
            "Kernel cmdline contains `gpu_unlock` inside `module_blacklist=`, which blocks `insmod`. "
            "Re-run Stage 0 Enable Driverless Mode ([0] -> Enable Driverless Mode) and warm-reboot "
            "so kernel module_blacklist= only blocks nvidia*/nouveau while modprobe.d blocks boot autoload."
        )

    ko_path = _ensure_gpu_unlock_installed(on_progress=on_progress)
    plain_ko, tmp_ko = _prepare_ko_for_insmod(ko_path)
    targets_csv = ",".join(norm_bdfs)
    if on_progress is not None:
        on_progress(f"Running volatile SEC2 Booter PLM opener (gpu_unlock.ko) on {targets_csv}...")

    insmod_err: Exception | None = None
    try:
        res = subprocess.run(
            ["insmod", str(plain_ko), f"targets={targets_csv}", "vram_temps=0"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if res.returncode != 0:
            dm = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=5, check=False)
            dm_tail = "\n".join(
                ln for ln in (dm.stdout or "").splitlines()[-20:] if "gpu_unlock" in ln or "NVRM" in ln or "0000:" in ln
            )
            insmod_err = HardwareError(
                f"insmod {plain_ko} failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}\n{dm_tail}".strip()
            )
    finally:
        if "gpu_unlock" in loaded_gpu_modules():
            subprocess.run(
                ["rmmod", "gpu_unlock"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        if tmp_ko is not None:
            tmp_ko.unlink(missing_ok=True)

    if insmod_err is not None:
        raise insmod_err

    rem_mods = loaded_gpu_modules()
    if rem_mods:
        raise HardwareError(f"gpu_unlock failed to unload cleanly after PLM open: {rem_mods}")

    # Mechanically verify BAR0 PLM & fuse controller readbacks on every target BDF
    verified: list[dict[str, Any]] = []
    for bdf in norm_bdfs:
        bank = FuseBank(bdf, allow_writes=False)
        try:
            dc_plm = bank.rd(C.REG_DEBUGCTRL_PLM)
            wd_plm = bank.rd(C.REG_FUSEWDATA_PLM)
            fc_plm = bank.rd(C.REG_FUSECTRL_PLM)
            priv_m = bank.rd(C.REG_PRIV_MASK)
            dc = bank.rd(C.REG_DEBUGCTRL)
            crc = bank.rd(C.REG_CRC_STATUS)
            en_p = bank.rd(C.REG_EN_PROGRAM)
            dis_p = bank.rd(C.REG_DIS_PROGRAM)
            if (dc_plm & 0x10) == 0 or (wd_plm & 0x10) == 0 or (fc_plm & 0x10) == 0:
                raise HardwareError(
                    f"PLM opener completed on {bdf}, but PLMs are still write-gated: "
                    f"DEBUGCTRL_PLM=0x{dc_plm:08X} FUSEWDATA_PLM=0x{wd_plm:08X} FUSECTRL_PLM=0x{fc_plm:08X}"
                )
            if dc != 0 or crc != 0x55 or en_p != 1 or dis_p != 0:
                raise HardwareError(
                    f"Unexpected fuse controller state on {bdf} after PLM open: "
                    f"DEBUGCTRL=0x{dc:08X} CRC=0x{crc:X} EN_PROG={en_p} DIS_PROG={dis_p}"
                )
            verified.append({
                "bdf": bdf,
                "debugctrl_plm": f"0x{dc_plm:08X}",
                "fusewdata_plm": f"0x{wd_plm:08X}",
                "fusectrl_plm": f"0x{fc_plm:08X}",
                "priv_mask": f"0x{priv_m:08X}",
            })
        finally:
            bank.close()

    return {"method": "gpu_unlock_booter_rop", "opened": verified}


@dataclass(frozen=True)
class RirWriteOp:
    label: str
    rir_row: int
    half: int  # 0 = low 16 bits, 1 = high 16 bits
    record16: int
    expected_current: int
    delta: int
    expected_after: int
    alias_fuseaddr: int
    alias_reason: str


def choose_failsafe_alias(
    rir_row: int,
    main_rows: dict[int, int],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
    delta: int,
) -> tuple[int, str]:
    """Return the lab-proven direct RIR row address (FUSEADDR == rir_row, matching ga100_rir.c).

    Unproven high-row mod-8 aliases (e.g. row 472/464) are no longer used because an RWL drop
    writes a valid non-no-op FF record into the FF pool and shrinks remaining FF headroom.
    """
    if isinstance(rir_row, bool) or not isinstance(rir_row, int) or not (0 <= rir_row < C.RIR_ROW_COUNT):
        raise ValueError(f"RIR row out of range: {rir_row}")
    return rir_row, f"ga100_rir_direct_row_{rir_row}"


def _find_conflicting_dsov_rir(rir_rows: list[int]) -> list[dict[str, Any]]:
    """Detect any active RIR record targeting DSOV PRI (row 0 bit 5) or RED (row 1 bit 5) with data != 0."""
    conflicts: list[dict[str, Any]] = []
    for r_idx, word in enumerate(rir_rows):
        for half, shift in ((0, 0), (1, 16)):
            rec16 = (word >> shift) & 0xFFFF
            if not (rec16 & 1):
                continue
            data = (rec16 >> 1) & 1
            abs_bit = (rec16 >> 2) & 0x3FFF
            if abs_bit in (5, 37) and data != 0:
                conflicts.append({
                    "rir_row": r_idx,
                    "half": half,
                    "record16": f"0x{rec16:04X}",
                    "abs_bit": abs_bit,
                    "target": "DSOV_PRI (0:5)" if abs_bit == 5 else "DSOV_RED (1:5)",
                    "data": data,
                })
    return conflicts


def plan_rir_dsov_clear(
    main_rows: dict[int, int],
    rir_rows: list[int],
    *,
    dsov: int,
    sku_id: int,
    pci_device: int | None = None,
    devidb: int | None = None,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
) -> dict[str, Any]:
    """Compute a guarded RIR plan using the exact lab-proven ga100_rir.c direct write (FUSEADDR=row).

    Strict safety rules:
      - Stock 10 GB CMP 170HX (DEVIDA == 0x2082, PCI device == 0x2082, DEVIDB in {0x2082, 0x20C2}) only.
      - Refuses any conflicting active RIR record targeting DSOV PRI/RED with data=1 (e.g. 0x0017/0x0097).
      - Requires a completely blank RIR row (0x00000000); never uses half-row layouts in partially used rows.
      - Uses direct FUSEADDR == rir_row (0..7) matching ga100_rir.c.
    """
    decoded = decode_rir_rows(rir_rows)
    if dsov == 0:
        return {
            "status": "already_open",
            "reason": "DISABLE_SW_OVERRIDE (0x820084) is already 0",
            "ops": [],
            "rir": decoded,
        }
    if sku_id != 0x2082:
        return {
            "status": "refused_8gb_sku" if sku_id == 0x20C2 else "refused_unsupported_sku",
            "reason": f"RIR DSOV open is restricted to stock 10 GB CMP 170HX (0x2082); got DEVIDA=0x{sku_id:04X}",
            "ops": [],
            "rir": decoded,
        }
    if pci_device is not None and pci_device != 0x2082:
        return {
            "status": "refused_unsupported_sku",
            "reason": f"RIR DSOV open requires PCI device 0x2082; live PCI device is 0x{pci_device:04X}",
            "ops": [],
            "rir": decoded,
        }
    if devidb is not None and devidb not in (0x2082, 0x20C2):
        return {
            "status": "refused_unsupported_sku",
            "reason": f"RIR DSOV open expects stock 10 GB DEVIDB (0x2082 or 0x20C2); got 0x{devidb:04X}",
            "ops": [],
            "rir": decoded,
        }
    if not rir_rows:
        return {
            "status": "needs_plm_opener",
            "reason": "DEBUGCTRL_PLM (0x8200E0) is level-3 gated (0xFFFFFF8F) - open PLM access before RIR read/burn",
            "ops": [],
            "rir": decoded,
        }

    conflicts = _find_conflicting_dsov_rir(rir_rows)
    if conflicts:
        return {
            "status": "refused_conflicting_rir_record",
            "reason": (
                f"Conflicting active RIR record(s) force DSOV=1 ({conflicts}); "
                "refusing to write around conflicting RIR state"
            ),
            "conflicts": conflicts,
            "ops": [],
            "rir": decoded,
        }

    if decoded["dsov_pri_present"] and decoded["dsov_red_present"]:
        return {
            "status": "already_burned_needs_cold_boot",
            "reason": "Both 0x0015 (PRI) and 0x0095 (RED) are already in RIR - perform full cold AC power cycle to latch DSOV=0",
            "ops": [],
            "rir": decoded,
        }

    need_pri = not decoded["dsov_pri_present"]
    need_red = not decoded["dsov_red_present"]
    slots_needed = int(need_pri) + int(need_red)
    if decoded["free_slots"] < slots_needed + 1:
        return {
            "status": "refused_insufficient_rir_slots",
            "reason": (
                f"Need {slots_needed} free RIR slot(s) + 1 safety reserve, "
                f"but only {decoded['free_slots']} free slot(s) remain"
            ),
            "ops": [],
            "rir": decoded,
        }

    if rir_rows[0] != 0:
        return {
            "status": "refused_rir_row0_occupied",
            "reason": (
                f"RIR row 0 is non-zero (0x{rir_rows[0]:08X}); only blank RIR row 0 (0x00000000) is "
                "silicon-proven (refusing non-zero RIR rows 1..7 and half-row layouts)"
            ),
            "ops": [],
            "rir": decoded,
        }

    rir_row = 0
    cur = rir_rows[rir_row]
    if need_pri and need_red:
        delta = C.RIR_DSOV_COMBINED_ROW0  # 0x00950015
        label = "DSOV_PRI+RED proven direct row layout (0x00950015)"
        rec16 = C.RIR_DSOV_PRI_RECORD
    elif need_pri:
        delta = C.RIR_DSOV_PRI_RECORD  # 0x00000015
        label = "DSOV_PRI direct blank row (0x00000015)"
        rec16 = C.RIR_DSOV_PRI_RECORD
    else:
        delta = C.RIR_DSOV_RED_RECORD  # 0x00000095
        label = "DSOV_RED direct blank row (0x00000095)"
        rec16 = C.RIR_DSOV_RED_RECORD

    fuseaddr, reason_addr = choose_failsafe_alias(rir_row, main_rows, iff_lo=iff_lo, delta=delta)
    ops = [
        RirWriteOp(
            label=label,
            rir_row=rir_row,
            half=0,
            record16=rec16,
            expected_current=cur,
            delta=delta,
            expected_after=cur | delta,
            alias_fuseaddr=fuseaddr,
            alias_reason=reason_addr,
        )
    ]
    return {
        "status": "ready",
        "reason": f"Planned proven ga100_rir.c direct RIR write (row {rir_row} = 0x{delta:08X}; cold cycle required after burn)",
        "ops": [op.__dict__ for op in ops],
        "rir": decoded,
    }


def execute_rir_open(
    bdf: str,
    ws: FleetWorkspace,
    *,
    yes_burn: bool = False,
    auto_open_plm: bool = True,
    bank_cls=FuseBank,
    plm_opener=None,
    on_progress=None,
) -> dict[str, Any]:
    """Dry-run (default; NEVER loads gpu_unlock.ko) or burn proven row-0 RIR DSOV record on one 10GB card."""
    from .sim import SimFuseBank, active_sim

    sim = active_sim()
    using_default_bank = bank_cls is FuseBank
    if using_default_bank and sim is not None:
        bank_cls = SimFuseBank
    bdf = normalize_bdf(bdf)
    plm_open_receipt: dict[str, Any] | None = None

    pci_dev: int | None = None
    if sim is not None:
        pci_dev = int(sim.get_card(bdf)["pci_device"])
    else:
        dev_p = Path(_PCI_SYSFS_DEVICES_ROOT) / bdf / "device"
        if dev_p.is_file():
            pci_dev = int(dev_p.read_text(encoding="utf-8").strip(), 16)

    with hardware_lock():
        bank = bank_cls(bdf, allow_writes=yes_burn)
        try:
            ecid_human, ecid_hex24, _ = read_ecid(bank)
            active_hold = ws.get_partial_hold(ecid_human)
            if active_hold:
                raise HardwareError(
                    f"REFUSED RIR operation on {bdf} ({ecid_human}): active partial-burn hold ({active_hold}). "
                    "Inspect hardware journal and clear hold explicitly before retrying."
                )

            dsov = bank.rd(C.REG_DSOV) & 1
            sku_id = bank.rd(C.OPT_REGS["devida"]) & 0xFFFF
            devidb = bank.rd(C.OPT_REGS["devidb"]) & 0xFFFF
            if (pci_dev is not None and pci_dev != 0x2082) or sku_id != 0x2082:
                raise HardwareError(
                    f"REFUSED RIR operation on {bdf}: PCI=0x{(pci_dev or 0):04X} DEVIDA=0x{sku_id:04X}; "
                    "software RIR DSOV unlock allow-lists stock 10 GB CMP 170HX (0x2082) only"
                )
            dc_plm = bank.rd(C.REG_DEBUGCTRL_PLM)
            wd_plm = bank.rd(C.REG_FUSEWDATA_PLM)

            # Dry-run MUST NEVER load gpu_unlock.ko even when auto_open_plm=True!
            can_open_plm = (plm_opener is not None) or using_default_bank
            if (
                yes_burn
                and auto_open_plm
                and can_open_plm
                and dsov != 0
                and sku_id == 0x2082
                and (pci_dev is None or pci_dev == 0x2082)
                and ((dc_plm & 0x10) == 0 or (wd_plm & 0x10) == 0)
            ):
                bank.close()
                if plm_opener is not None:
                    plm_open_receipt = plm_opener([bdf], ws)
                else:
                    plm_open_receipt = open_plm_via_gpu_unlock([bdf], ws, on_progress=on_progress, _locked=True)
                bank = bank_cls(bdf, allow_writes=yes_burn)
                dsov = bank.rd(C.REG_DSOV) & 1
                sku_id = bank.rd(C.OPT_REGS["devida"]) & 0xFFFF
                devidb = bank.rd(C.OPT_REGS["devidb"]) & 0xFFFF
                dc_plm = bank.rd(C.REG_DEBUGCTRL_PLM)
                wd_plm = bank.rd(C.REG_FUSEWDATA_PLM)

            iff_reg = bank.rd(C.REG_IFF_RECORD)
            iff_lo = iff_reg & 0x1FF
            if iff_lo < C.FF_FIRST_RECORD_ROW or iff_lo > C.ROW_COUNT:
                iff_lo = C.IFF_WINDOW_LO_DEFAULT

            rows = bank.read_all_rows()
            rir_rows: list[int] = []
            if (dc_plm & 0x10) != 0 and (wd_plm & 0x10) != 0:
                rir_rows = bank.read_rir_rows()

            plan = plan_rir_dsov_clear(
                rows,
                rir_rows,
                dsov=dsov,
                sku_id=sku_id,
                pci_device=pci_dev,
                devidb=devidb,
                iff_lo=iff_lo,
            )

            receipt: dict[str, Any] = {
                "utc": utc_now(),
                "bdf": bdf,
                "ecid": ecid_human,
                "ecid_hex24": ecid_hex24,
                "sku_id": f"0x{sku_id:04X}",
                "devidb": f"0x{devidb:04X}",
                "mode": "burn" if yes_burn else "dry-run",
                "plm_opener": plm_open_receipt,
                "plan": plan,
                "pre_rir_rows": [f"0x{w:08X}" for w in rir_rows],
                "burned": [],
            }
            if not yes_burn or plan["status"] != "ready":
                return receipt

            stamp = receipt["utc"].replace(":", "").replace("-", "")
            pre_path = ws.card_dir(ecid_human) / f"pre_rir_{stamp}_{bdf.replace(':', '_')}.json"
            atomic_write_json(
                pre_path,
                {
                    "utc": receipt["utc"],
                    "bdf": bdf,
                    "ecid": ecid_human,
                    "rows_512": [f"0x{rows[r]:08X}" for r in range(C.ROW_COUNT)],
                    "rir_rows_8": [f"0x{w:08X}" for w in rir_rows],
                },
            )
            receipt["pre_backup_path"] = str(pre_path)

            set_burn_in_progress(ecid_human, {"kind": "rir", "bdf": bdf, "rir_row": 0, "pre_backup_path": str(pre_path)})
            with ws.new_journal("rir", f"{ecid_human}_{bdf}", ecid=ecid_human) as journal:
                journal.log("rir_burn_start", bdf=bdf, ecid=ecid_human, op_count=len(plan["ops"]))
                for idx, op in enumerate(plan["ops"], 1):
                    rrow = int(op["rir_row"])
                    alias = int(op["alias_fuseaddr"])
                    exp_cur = int(op["expected_current"])
                    delta = int(op["delta"])
                    if on_progress is not None:
                        on_progress(f"{bdf}: Burning RIR row {rrow} (alias 0x{alias:03X}, delta 0x{delta:08X})...")
                    journal.log("rir_program_begin", index=idx, rir_row=rrow, alias=alias, delta=f"0x{delta:08X}")
                    try:
                        got = bank.burn_rir_row(rrow, alias, exp_cur, delta)
                    except BaseException as exc:
                        journal.log(
                            "rir_burn_hold_error",
                            rir_row=rrow,
                            alias=alias,
                            delta=f"0x{delta:08X}",
                            error_type=type(exc).__name__,
                            error=str(exc),
                        )
                        ws.set_partial_hold(
                            ecid_human,
                            {
                                "kind": "rir",
                                "bdf": bdf,
                                "rir_row": rrow,
                                "alias": alias,
                                "delta": f"0x{delta:08X}",
                                "error_type": type(exc).__name__,
                                "error": str(exc),
                            },
                        )
                        raise
                    entry = {
                        "rir_row": rrow,
                        "alias_fuseaddr": alias,
                        "delta": f"0x{delta:08X}",
                        "readback": f"0x{got:08X}",
                        "ok": got == (exp_cur | delta),
                    }
                    receipt["burned"].append(entry)
                    journal.log("rir_program_done", **entry)

                post_rir = bank.read_rir_rows()
                receipt["post_rir_rows"] = [f"0x{w:08X}" for w in post_rir]
                journal.log("rir_burn_complete", post_rir=receipt["post_rir_rows"])

            rir_plan_sha = sha256_bytes(json.dumps(plan, sort_keys=True).encode("utf-8"))
            ws.record_burn_gate(
                ecid_human,
                "rir",
                details={
                    "bdf": bdf,
                    "pre_backup_path": str(pre_path),
                    "ops": len(receipt["burned"]),
                    "plan_sha256": rir_plan_sha,
                },
            )
            clear_burn_in_progress(ecid_human)
            return receipt
        finally:
            bank.close()
