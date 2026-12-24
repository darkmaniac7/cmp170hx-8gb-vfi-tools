"""Persistent virtual GA100 / CMP 170HX multi-card server emulator (`cmpctl sim`).

Lets an operator walk through the ENTIRE real `cmpctl` workflow end to end on a
virtual 8-card (or custom) server - using the exact same CLI commands, curses
TUI, 8x8 TPC matrix editor, RIR/FF/column planners & burners, cold-boot gates,
InfoROM/Blackbox decoders, 48 GiB PRAMIN probe, A100 40GB (0x20F1) canary flash,
qualification + auto-remediation, and serving preflight - with zero root and
zero real GPU touches.

Activation is strictly explicit and in-process via `sim_session(sim)` (used by
automated tests and offline validation harnesses). Production CLI entry points
never auto-bind to a simulator workspace, so a workspace file can never divert
production runs away from host-global locks and state.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import struct
from typing import Any
import zlib

from . import constants as C
from .bar0 import HardwareError, PartialBurnError, normalize_bdf, rir_two_layout_safe
from .ff_plan import encode_ff, get_field, replay_ff
from .inforom import een_is_enabled, parse_ifr, patch_ifr
from .intake import popcount
from .state import FleetWorkspace, atomic_write_json, sha256_bytes, utc_now

SIM_FILENAME = "sim_machine.json"
_ACTIVE_SIM: "SimMachine | None" = None


def active_sim() -> "SimMachine | None":
    return _ACTIVE_SIM


def is_sim_workspace(ws: FleetWorkspace) -> bool:
    return (ws.root / SIM_FILENAME).exists()


@contextmanager
def sim_session(ws: FleetWorkspace):
    """Activate simulator backend if `ws` contains sim_machine.json."""
    global _ACTIVE_SIM
    prev = _ACTIVE_SIM
    if is_sim_workspace(ws):
        _ACTIVE_SIM = SimMachine.load(ws.root)
    else:
        _ACTIVE_SIM = None
    try:
        yield _ACTIVE_SIM
    finally:
        _ACTIVE_SIM = prev


def _build_synthetic_ifr(dev: int, subdev: int) -> bytes:
    """Build a valid ROM v1.2 flat IFR containing ROM + IMG (stock CMP lacks EEN/ECC)."""
    rom = bytearray(112)
    rom[:8] = b"ROM\x01\x02\x70\x00\x00"
    rom[14:19] = struct.pack("<3sH", b"IMG", 112)
    img = bytearray(64)
    img[:8] = b"IMG\x01\x00\x40\x00\x00"
    struct.pack_into("<HHHH", img, 24, dev, C.NVIDIA_VENDOR_ID, subdev, C.NVIDIA_VENDOR_ID)
    return bytes(rom + img)


def _build_synthetic_vbios(dev_id: int, version: bytes) -> bytes:
    """Build a synthetic 512 KiB VBIOS ROM with a valid NVIDIA PCIR header."""
    buf = bytearray(0x80000)
    buf[0x100:0x104] = b"PCIR"
    struct.pack_into("<HH", buf, 0x104, C.NVIDIA_VENDOR_ID, dev_id)
    buf[0x200 : 0x200 + len(version)] = version
    return bytes(buf)


def _make_factory_rows(
    *,
    sku_id: int,
    gpc_defective: int,
    tpc_defectives: list[int],
    fbp_disable: int,
    fbp_defective: int = 0,
    ecc_locked_11: bool,
    dsov_open: bool,
    spent_rir: bool,
    sys_pipe_defective: int,
) -> tuple[list[int], list[int]]:
    rows = [0] * C.ROW_COUNT
    rows[0] = (1 << 5) | 0x00010000
    rows[1] = (1 << 5) | 0x00010000
    rows[2] = 1 << 20  # OPT_SM_TTU_EN = 1 (undo b21 = 0)
    rows[3] = 1 << 20
    r6 = 1 << 26  # OPT_SM_SPEED_SELECT_DP = 1 (undo b27 = 0)
    if ecc_locked_11:
        r6 |= (1 << 28) | (1 << 29)  # (1,1) permanently fused off
    rows[6] = r6
    rows[7] = r6
    rows[26] = (fbp_defective & 0xFFF) << 16
    rows[27] = (fbp_defective & 0xFFF) << 16
    rows[48] = 0
    rows[49] = 0

    blocks: dict[int, dict[int, int]] = {
        1: {
            5: 0x0005, 6: 0, 7: 0, 8: 0, 9: 0xA000,
            11: 0x00A5, 12: 0, 13: 0, 14: 0, 15: 0, 16: 0, 17: 0xA000,
            19: 0x0005, 20: 0, 21: 0xC000, 23: 0xE000,
            24: 0x0055, 25: 0, 26: 0, 27: 0, 28: 0xAA00,
        },
        2: {
            37: 0x0001, 38: 0, 39: 0x0404, 47: 0x0101, 49: 0x0015,
            78: 0, 79: 0xAA00,
        },
    }

    def _set(fname: str, val: int) -> None:
        ff = C.FF_FIELDS[fname]
        for i in range(ff.width):
            b = ff.bit + i
            off = b // 16
            cur = blocks[ff.chain].get(off, 0)
            blocks[ff.chain][off] = (cur & ~(1 << (b % 16))) | (((val >> i) & 1) << (b % 16))

    # Factory CMP 170HX bins down to ~70 SMs (e.g. disables GPCs 0,1,4 + extra TPCs)
    cmp_gpc_dis = gpc_defective | 0x13
    if popcount(cmp_gpc_dis & 0xFF) >= 7:
        cmp_gpc_dis = gpc_defective | 0x03
    _set("gpc_disable", cmp_gpc_dis & 0xFF)
    pes_dis = 0
    for g in range(8):
        if (cmp_gpc_dis >> g) & 1:
            _set(f"tpc_gpc{g}_disable", 0xFF)
            pes_dis |= 0x7 << (3 * g)
        else:
            _set(f"tpc_gpc{g}_disable", (tpc_defectives[g] | 0x01) & 0xFF)
            _set(f"tpc_gpc{g}_reconfig", 0x01)
    _set("pes_disable", pes_dis)

    pair24 = 0
    for f in range(12):
        if (fbp_disable >> f) & 1:
            pair24 |= 0x3 << (2 * f)
    _set("fbp_disable", fbp_disable)
    _set("fbio_disable", pair24)
    _set("fbpa_disable", pair24)
    _set("rop_l2_disable", pair24)

    _set("nvlink_disable", 0x7)
    _set("sys_pipe_disable", (0xFE | sys_pipe_defective) & 0xFF)
    _set("nvdec_disable", 0x1F)
    _set("nvjpg_ofa_bit146", 1)
    _set("nvjpg_ofa_bit371", 1)
    _set("devida", sku_id)
    _set("devidb", sku_id | 0x40)
    _set("disable_gen2_speed", 1)
    _set("disable_gen3_speed", 1)
    # Real 10GB Kahuna factory blocks: C2/B46 = 0xA000 (bit13 + bit15), C2/B47 = 0x0059 (bits 0,3,4,6)
    blocks[2][46] = 0xA000
    _set("pcie_magic_gen4_b19", 1)
    _set("pcie_magic_gen4_b22", 1)
    _set("pcie_magic_gen4_dis", 1)
    _set("pcie_magic_gen4_b26", 1)
    _set("pcie_magic_gen4_b28", 1)
    _set("pcie_boot_gen23_dis", 1)
    _set("pcie_boot_gen3_dis", 1)
    _set("sm_speed", 0x555555)

    r = C.FF_FIRST_RECORD_ROW
    for chain in sorted(blocks):
        for off in sorted(blocks[chain]):
            rows[r] = encode_ff(chain, off, blocks[chain][off])
            r += 1

    if spent_rir:
        rir = [0xFFFFFFFF] * C.RIR_ROW_COUNT
    elif dsov_open:
        rir = [0] * C.RIR_ROW_COUNT
        rir[0] = C.RIR_DSOV_PRI_RECORD << 16
        rir[1] = C.RIR_DSOV_RED_RECORD << 16
    else:
        rir = [0] * C.RIR_ROW_COUNT
    return rows, rir


def _effective_row(rows: list[int], rir: list[int], r: int) -> int:
    val = rows[r]
    for w in rir:
        for half in (0, 1):
            rec = (w >> (16 * half)) & 0xFFFF
            if rec in (0, 0xFFFF):
                continue
            if rec & 1:
                data = (rec >> 1) & 1
                ab = (rec >> 2) & 0x3FFF
                if ab // 32 == r:
                    b = ab % 32
                    if data:
                        val |= 1 << b
                    else:
                        val &= ~(1 << b)
    return val


def _cold_sense_card(card: dict[str, Any]) -> None:
    """Re-sense virtual OTP main rows + RIR into live latched BAR0/OPT registers."""
    rows = [int(x) for x in card["rows_512"]]
    rir = [int(x) for x in card["rir_rows_8"]]
    eff0 = _effective_row(rows, rir, 0)
    eff1 = _effective_row(rows, rir, 1)
    dsov = 1 if (((eff0 >> 5) & 1) or ((eff1 >> 5) & 1)) else 0

    rows_map = {i: rows[i] for i in range(C.ROW_COUNT)}
    blocks = replay_ff(rows_map, iff_lo=C.IFF_WINDOW_LO_DEFAULT)

    regs: dict[str, int] = {}
    def put(addr: int, val: int) -> None:
        regs[f"0x{addr:06X}"] = val & 0xFFFFFFFF

    put(C.REG_PMC_BOOT_0, 0x170000A1)
    put(C.REG_GFW_BOOT, 0x000003FF)
    put(C.REG_FUSECTRL, C.FUSECTRL_IDLE_EXACT)
    put(C.REG_DEBUGCTRL, 0)
    put(C.REG_DSOV, dsov)
    put(C.REG_EN_SW_OVERRIDE, 0)
    put(C.REG_WR_SECURE, 1)
    put(C.REG_DEBUGCTRL_PLM, 0xFFFFFF8F)
    put(C.REG_FUSEWDATA_PLM, 0xFFFFFF8F)
    put(C.REG_FUSECTRL_PLM, 0xFFFFFFFF)
    put(C.REG_PRIV_MASK, 0xFFFFFF8F)
    put(C.REG_SBFE, 1)
    put(C.REG_EN_PROGRAM, 1)
    put(C.REG_DIS_PROGRAM, 0)
    put(C.REG_CRC_STATUS, 0x55)
    put(C.REG_IFF_RECORD, 0x01FB01E8)

    for k, addr in C.ECID_REGS.items():
        put(addr, int(card["ecid_words"][k]))

    for fname, ff in C.FF_FIELDS.items():
        if ff.opt_reg is not None:
            put(ff.opt_reg, get_field(blocks, fname))

    # Update live PCI device ID from DEVIDA (CMP 170HX straps DEVID_SEL=0)
    devida = get_field(blocks, "devida")
    card["pci_device"] = devida

    gpc_def = int(card["gpc_defective"])
    fbp_def = int(card["fbp_defective"])
    tpc_defs = [int(x) for x in card["tpc_defectives"]]
    put(C.OPT_REGS["gpc_defective"], gpc_def)
    put(C.OPT_REGS["gpc_status"], get_field(blocks, "gpc_disable"))
    put(C.OPT_REGS["pes_defective"], int(card["pes_defective"]))
    put(C.OPT_REGS["fbp_defective"], fbp_def)
    put(C.OPT_REGS["fbp_status"], get_field(blocks, "fbp_disable"))

    fbp_def24 = 0
    for f in range(12):
        if (fbp_def >> f) & 1:
            fbp_def24 |= 0x3 << (2 * f)
    put(C.OPT_REGS["fbpa_defective"], fbp_def24)
    put(C.OPT_REGS["fbio_defective"], fbp_def24)
    put(C.OPT_REGS["rop_l2_defective"], fbp_def24)
    put(C.OPT_REGS["fbpa_status"], get_field(blocks, "fbpa_disable"))
    put(C.OPT_REGS["fbio_status"], get_field(blocks, "fbio_disable"))
    put(0x8202E4, int(card.get("l2_cp_mask", 0)))  # OPT_ROP_L2_DISABLE_CP

    put(C.OPT_REGS["nvlink_defective"], int(card.get("nvlink_defective", 0)))
    put(C.OPT_REGS["nvlink_status"], get_field(blocks, "nvlink_disable"))
    put(C.OPT_REGS["sys_pipe_defective"], int(card.get("sys_pipe_defective", 0)))
    put(C.OPT_REGS["sys_pipe_status"], get_field(blocks, "sys_pipe_disable"))
    put(C.OPT_REGS["nvdec_status"], get_field(blocks, "nvdec_disable"))
    put(C.OPT_REGS["nvjpg_status"], get_field(blocks, "nvjpg_ofa_bit146"))
    put(C.OPT_REGS["ofa_status"], get_field(blocks, "nvjpg_ofa_bit371"))
    put(C.OPT_REGS["pcie_lane_disable"], 0)
    put(C.OPT_REGS["pcie_lane_defective"], 0)

    for g in range(8):
        put(C.TPC_DEFECTIVE_REGS[g], tpc_defs[g])
        put(C.TPC_STATUS_REGS[g], get_field(blocks, f"tpc_gpc{g}_disable"))

    magic_d = (
        ((blocks.get(2, {}).get(46, 0) >> 15) & 1) << 21
        | ((get_field(blocks, "pcie_magic_gen4_b19") & 1) << 19)
        | ((get_field(blocks, "pcie_magic_gen4_b22") & 1) << 22)
        | ((get_field(blocks, "pcie_magic_gen4_dis") & 1) << 25)
        | ((get_field(blocks, "pcie_magic_gen4_b26") & 1) << 26)
        | ((get_field(blocks, "pcie_magic_gen4_b28") & 1) << 28)
    )
    put(C.OPT_REGS["pcie_magic_bits_d"], magic_d)
    sm_spd = get_field(blocks, "sm_speed")
    for idx, k in enumerate((
        "sm_speed_ffma",
        "sm_speed_fmla16",
        "sm_speed_fmla32",
        "sm_speed_imla0",
        "sm_speed_imla1",
        "sm_speed_imla2",
        "sm_speed_imla3",
        "sm_speed_imla4",
    )):
        put(C.OPT_REGS[k], (sm_spd >> (3 * idx)) & 0x7)

    r2, r3 = rows[2], rows[3]
    r6, r7 = rows[6], rows[7]
    r22, r23 = rows[22], rows[23]
    r48, r49 = rows[48], rows[49]
    put(C.OPT_REGS["opt_sm_ttu_en"], 0 if (((r2 >> 21) & 1) or ((r3 >> 21) & 1)) else ((r2 >> 20) & 1))
    put(C.OPT_REGS["sm_speed_dp"], 0 if (((r6 >> 27) & 1) or ((r7 >> 27) & 1)) else ((r6 >> 26) & 1))
    ecc_ctrl = ((r6 >> 29) & 1) or ((r7 >> 29) & 1)
    ecc_en = 0 if ecc_ctrl else (((r6 >> 28) & 1) or ((r7 >> 28) & 1))
    put(C.OPT_REGS["opt_ecc_en"], ecc_en)
    put(C.OPT_REGS["opt_row_remapper_en"], ((r48 >> 5) & 1) or ((r49 >> 5) & 1))
    put(C.OPT_REGS["opt_vgx_en"], ((r22 >> 19) & 1) or ((r23 >> 19) & 1))

    gen3_dis = get_field(blocks, "disable_gen3_speed")
    gen4_clear = (magic_d & 0x16480000) == 0
    gen = 4 if (gen3_dis == 0 and gen4_clear) else (3 if gen3_dis == 0 else 1)
    width = 16 if devida in (0x20F1, 0x20B5) else 4
    put(C.OPT_REGS["lnkcap2"], 0x1E if gen3_dis == 0 else 0x06)
    put(C.OPT_REGS["lnksta"], (gen << 16) | (width << 20))
    put(C.OPT_REGS["feat_readout_1"], 0)
    put(C.OPT_REGS["fbpa_cfg1"], 0x12345678)
    put(C.OPT_REGS["fbpa_ecc_ctrl"], 1 if ecc_en else 0)
    fbp_active = 12 - popcount(get_field(blocks, "fbp_disable") & 0xFFF)
    put(C.OPT_REGS["mmu_lmr"], 0x30A if fbp_active == 12 else 0x280)
    for k, addr in C.I1500_REGS.items():
        put(addr, 0x00000000)

    card["latched_regs"] = regs
    card["volatile_48g_active"] = False


def _make_card_spec(
    *,
    bdf: str,
    seed: int,
    numa_node: int,
    sku_id: int = 0x2082,
    gpc_defective: int = 0x00,
    tpc_defectives: list[int] | None = None,
    fbp_disable: int = 0x840,
    fbp_defective: int = 0x840,
    ecc_locked_11: bool = False,
    dsov_open: bool = False,
    spent_rir: bool = False,
    sys_pipe_defective: int = 0x00,
    l2_cp_mask: int = 0,
    flaky_tpcs: list[list[int]] | None = None,
    pramin_mode: str = "dead_16pct",
    vram_fault: str | None = None,
    idle_power_w: float = 31.0,
    note: str = "",
) -> dict[str, Any]:
    bdf = normalize_bdf(bdf)
    tpc_defs = list(tpc_defectives) if tpc_defectives is not None else [0] * 8
    pes_def = 0
    for g in range(8):
        if (gpc_defective >> g) & 1:
            tpc_defs[g] = 0xFF
            pes_def |= 0x7 << (3 * g)
    rows, rir = _make_factory_rows(
        sku_id=sku_id,
        gpc_defective=gpc_defective,
        tpc_defectives=tpc_defs,
        fbp_disable=fbp_disable,
        fbp_defective=fbp_defective,
        ecc_locked_11=ecc_locked_11,
        dsov_open=dsov_open,
        spent_rir=spent_rir,
        sys_pipe_defective=sys_pipe_defective,
    )
    subsys = 0x1557 if sku_id == 0x2082 else 0x1585
    vbios = "92.00.82.00.01" if sku_id == 0x2082 else "92.00.99.00.01"
    ifr = _build_synthetic_ifr(sku_id, subsys)
    serial = f"132242100{1000 + seed}"
    card: dict[str, Any] = {
        "bdf": bdf,
        "numa_node": numa_node,
        "sku_id": sku_id,
        "pci_device": sku_id,
        "subsys_device": subsys,
        "vbios_version": vbios,
        "board_serial": serial,
        "note": note,
        "ecid_words": {
            "vendor": 0x1,
            "fab": 0x4,
            "lot0": 0xA10000 + seed,
            "lot1": 0x2,
            "wafer": 4,
            "x": 10 + seed,
            "y": 20 + seed,
        },
        "gpc_defective": gpc_defective,
        "tpc_defectives": tpc_defs,
        "pes_defective": pes_def,
        "fbp_defective": fbp_defective,
        "nvlink_defective": 0,
        "sys_pipe_defective": sys_pipe_defective,
        "l2_cp_mask": l2_cp_mask,
        "rows_512": rows,
        "rir_rows_8": rir,
        "inforom_hex": ifr.hex(),
        "power_limit_w": 250,
        "persistence": False,
        "idle_power_w": idle_power_w,
        "temp_gpu_c": 41.0 + (seed % 5),
        "temp_hbm_c": 52.0 + (seed % 7),
        "faults": {
            "flaky_tpcs": list(flaky_tpcs or []),
            "pramin_mode": pramin_mode,
            "vram_fault": vram_fault,
            "inject_partial_ff_index": None,
            "aer_uncorrectable": False,
        },
        "latched_regs": {},
        "volatile_48g_active": False,
    }
    _cold_sense_card(card)
    return card


SIM_BUS_POOL: tuple[int, ...] = (
    0x1A, 0x1B, 0x3D, 0x3E, 0x5E, 0x88, 0x89, 0xDA,
    0x1C, 0x1D, 0x3F, 0x40, 0x5F, 0x8A, 0x8B, 0xDB,
    0x21, 0x22, 0x41, 0x42, 0x61, 0x8C, 0x8D, 0xDC,
    0x23, 0x24, 0x43, 0x44, 0x62, 0x8E, 0x8F, 0xDD,
)


def _sim_bdf(index: int) -> str:
    bus = SIM_BUS_POOL[index] if index < len(SIM_BUS_POOL) else (0x90 + index) & 0xFF
    return f"0000:{bus:02x}:00.0"


def preset_cards(preset: str, count: int | None = None) -> list[dict[str, Any]]:
    """Build a realistic N-card GA100 server (supports any count 1..32)."""
    alias_map = {
        "fleet8": ("realistic", 8),
        "clean8": ("clean", 8),
        "mixed2": ("mixed", 2),
        "realistic": ("realistic", 8),
        "clean": ("clean", 8),
        "mixed": ("mixed", 2),
    }
    if preset not in alias_map:
        raise ValueError(f"Unknown simulator preset {preset!r} (valid: realistic, clean, mixed, fleet8, clean8, mixed2)")
    mode, default_n = alias_map[preset]
    n = default_n if count is None else int(count)
    if not (1 <= n <= 32):
        raise ValueError(f"Simulator card count must be 1..32, got {n}")

    def _numa(i: int) -> int:
        return 0 if n <= 2 else (0 if i < (n + 1) // 2 else 1)

    if mode == "clean":
        return [
            _make_card_spec(
                bdf=_sim_bdf(i),
                seed=i + 1,
                numa_node=_numa(i),
                fbp_disable=0x840,
                fbp_defective=0x840,
                note="Clean 128-SM 10GB 0x2082 card",
            )
            for i in range(n)
        ]

    if mode == "mixed":
        out: list[dict[str, Any]] = []
        for i in range(n):
            is_8gb = (i % 2 == 1)
            out.append(
                _make_card_spec(
                    bdf=_sim_bdf(i),
                    seed=i + 1,
                    numa_node=_numa(i),
                    sku_id=0x20C2 if is_8gb else 0x2082,
                    fbp_disable=0x840,
                    fbp_defective=0x840 if is_8gb else 0x000,
                    spent_rir=is_8gb,
                    pramin_mode="dead_16pct" if is_8gb else "clean",
                    note="8GB 0x20C2 (spent RIR - `cmpctl rir` must refuse)" if is_8gb else "Clean 10GB 0x2082 (RIR-openable, 48G candidate)",
                )
            )
        return out

    # mode == "realistic": draws from the full Kahuna/Vulcan silicon diversity pool
    templates: list[dict[str, Any]] = [
        dict(
            gpc_defective=0x00, fbp_disable=0x840, fbp_defective=0x000,
            pramin_mode="clean",
            note="Clean 128-SM + FBP_DEF=0 (48 GiB full-ECC candidate & ideal A100 40GB canary)",
        ),
        dict(
            gpc_defective=1 << 6, fbp_disable=0x012, fbp_defective=0x012,
            note="112-SM (HW-defective GPC6), clean 40 GiB 5-stack",
        ),
        dict(
            gpc_defective=1 << 7, fbp_disable=0x600, fbp_defective=0x600,
            l2_cp_mask=0xC0000, pramin_mode="split_ecc",
            flaky_tpcs=[[3, 0]],
            note="112-SM w/ silent flaky GPC3:TPC0 (triggers SM census auto-remediation) + 48G split-ECC candidate",
        ),
        dict(
            gpc_defective=0x00, fbp_disable=0x840, fbp_defective=0x840,
            ecc_locked_11=True,
            note="128-SM (1,1) ECC-locked die (auto-skips ecc & row_remap to prevent Booter 0x57)",
        ),
        dict(
            gpc_defective=0x00, tpc_defectives=[0, 0, 1 << 5, 0, 0, 0, 0, 0],
            fbp_disable=0x009, fbp_defective=0x009,
            pramin_mode="dead_16pct",
            note="126-SM (GPC2:TPC5 def) + half-stack 0x009 w/ dummy 6th stack (PRAMIN flags 40 GiB max)",
        ),
        dict(
            gpc_defective=1 << 0, fbp_disable=0x012, fbp_defective=0x012,
            sys_pipe_defective=0x00,
            note="112-SM (GPC0 HW-defective) - tests MIG SYS_PIPE GPC0 rule",
        ),
        dict(
            gpc_defective=0x00, fbp_disable=0x840, fbp_defective=0x840,
            dsov_open=True,
            note="128-SM already RIR-open (DSOV=0) - verifies `cmpctl rir` cleanly skips open cards",
        ),
        dict(
            gpc_defective=0x00, tpc_defectives=[0, 1 << 3, 0, 0, 0, 1 << 7, 0, 0],
            fbp_disable=0x840, fbp_defective=0x840,
            note="124-SM (2 defective TPCs) clean 40 GiB",
        ),
    ]
    cards: list[dict[str, Any]] = []
    for i in range(n):
        if i < len(templates):
            kw = dict(templates[i])
        else:
            kw = dict(
                gpc_defective=0x00,
                tpc_defectives=[0] * 8,
                fbp_disable=0x840,
                fbp_defective=0x840,
                note=f"Clean 128-SM 10GB 0x2082 card #{i + 1}",
            )
        cards.append(_make_card_spec(bdf=_sim_bdf(i), seed=i + 1, numa_node=_numa(i), **kw))
    return cards


class SimMachine:
    """Persistent state of a simulated multi-GPU GA100 server."""

    def __init__(self, root: Path, data: dict[str, Any]):
        self.root = root
        self.path = root / SIM_FILENAME
        self.data = data

    @classmethod
    def init(
        cls,
        ws: FleetWorkspace,
        *,
        preset: str = "realistic",
        card_count: int | None = None,
        start_driverless: bool = False,
        mmio64_gib: float | None = None,
    ) -> "SimMachine":
        card_list = preset_cards(preset, count=card_count)
        cards = {c["bdf"]: c for c in card_list}
        n = len(card_list)
        eff_mmio = float(mmio64_gib) if mmio64_gib is not None else max(256.0, 128.0 * n)
        label = f"{preset}({n})" if card_count is not None else preset
        data: dict[str, Any] = {
            "schema": "cmpctl-sim-v2",
            "created_utc": utc_now(),
            "preset": label,
            "card_count": n,
            "host": {
                "hostname": f"sim-{n}xga100",
                "kernel": "6.8.0-49-generic-sim",
                "machine_id": f"sim-machine-{n}xga100",
                "boot_seq": 1,
                "boot_id": "sim-boot-0001",
                "iomem_relaxed": True,
                "secure_boot": "SecureBoot disabled",
                "kernel_headers": True,
                "driverless": start_driverless,
                "driverless_blacklist_present": start_driverless,
                "loaded_gpu_modules": [] if start_driverless else ["nouveau"],
                "cutover_applied": False,
                "gpu_unlock_in_dkms": False,
                "nvidia_driver_version": "",
                "gpcprobe_built": False,
                "gpcprobe_loaded": False,
                "host_mmio64_gib": eff_mmio,
            },
            "cards": cards,
        }
        sim = cls(ws.root, data)
        sim.save()

        # Generate sample A100 40GB (0x20F1) & forbidden SXM4 (0x20B0) ROMs for canary practice
        rom_dir = ws.root / "sim_roms"
        rom_dir.mkdir(parents=True, exist_ok=True)
        (rom_dir / "a100_pcie_40gb_92.00.90.00.08.rom").write_bytes(
            _build_synthetic_vbios(0x20F1, b"92.00.90.00.08")
        )
        (rom_dir / "a100_pcie_80gb_92.00.A0.00.03.rom").write_bytes(
            _build_synthetic_vbios(0x20B5, b"92.00.A0.00.03")
        )
        (rom_dir / "FORBIDDEN_a100_sxm4_40gb_20b0.rom").write_bytes(
            _build_synthetic_vbios(0x20B0, b"92.00.1E.00.01")
        )
        return sim

    @classmethod
    def load(cls, root: Path) -> "SimMachine":
        p = root / SIM_FILENAME
        return cls(root, json.loads(p.read_text(encoding="utf-8")))

    def save(self) -> None:
        atomic_write_json(self.path, self.data)

    @property
    def host(self) -> dict[str, Any]:
        return self.data["host"]

    @property
    def cards(self) -> dict[str, dict[str, Any]]:
        return self.data["cards"]

    def get_card(self, bdf: str) -> dict[str, Any]:
        nb = normalize_bdf(bdf)
        if nb not in self.cards:
            raise HardwareError(f"[SIM] Unknown PCI BDF {nb} (available: {', '.join(sorted(self.cards))})")
        return self.cards[nb]

    def host_binding(self) -> dict[str, str]:
        h = self.host
        return {
            "host": h["hostname"],
            "kernel": h["kernel"],
            "boot_id": h["boot_id"],
            "machine_id": h["machine_id"],
        }

    def reboot(self, *, cold: bool = False) -> dict[str, Any]:
        """Simulate warm reboot or S5 cold AC power cycle (cold=True re-senses OTP+RIR!)."""
        h = self.host
        h["boot_seq"] = int(h["boot_seq"]) + 1
        h["boot_id"] = f"sim-boot-{h['boot_seq']:04d}"
        h["gpcprobe_loaded"] = False

        if h["driverless_blacklist_present"]:
            h["driverless"] = True
            h["loaded_gpu_modules"] = []
            h["nvidia_driver_version"] = ""
        elif h["cutover_applied"]:
            h["driverless"] = False
            h["loaded_gpu_modules"] = ["nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_uvm"]
            h["nvidia_driver_version"] = "615.71.09"
        else:
            h["driverless"] = False
            h["loaded_gpu_modules"] = ["nouveau"]
            h["nvidia_driver_version"] = ""

        if cold:
            for c in self.cards.values():
                if c.get("pending_subsys_device") is not None:
                    c["subsys_device"] = int(c.pop("pending_subsys_device"))
                _cold_sense_card(c)
        else:
            for c in self.cards.values():
                c["volatile_48g_active"] = False
        self.save()
        return {
            "simulated": True,
            "kind": "cold_s5_power_cycle" if cold else "warm_reboot",
            "boot_id": h["boot_id"],
            "driverless": h["driverless"],
            "loaded_gpu_modules": h["loaded_gpu_modules"],
            "nvidia_driver_version": h["nvidia_driver_version"],
            "otp_resensed": cold,
        }

    def discover_pci_ga100(self) -> list[dict[str, object]]:
        drv = None
        if not self.host["driverless"]:
            drv = "nvidia" if "nvidia" in self.host["loaded_gpu_modules"] else "nouveau"
        out: list[dict[str, object]] = []
        for bdf in sorted(self.cards):
            c = self.cards[bdf]
            dev = int(c["pci_device"])
            sku_name = str(C.SKU_INFO.get(dev, {}).get("name", f"GA100 (0x{dev:04X})"))
            lnksta = int(c["latched_regs"].get(f"0x{C.REG_LNKSTA:06X}", (1 << 16) | (4 << 20)))
            gen = (lnksta >> 16) & 0xF
            width = (lnksta >> 20) & 0x3F
            speed_map = {1: "2.5 GT/s PCIe", 2: "5.0 GT/s PCIe", 3: "8.0 GT/s PCIe", 4: "16.0 GT/s PCIe"}
            out.append({
                "bdf": bdf,
                "vendor": C.NVIDIA_VENDOR_ID,
                "device": dev,
                "subsys_vendor": C.NVIDIA_VENDOR_ID,
                "subsys_device": int(c["subsys_device"]),
                "sku": sku_name,
                "driver": drv,
                "power_state": "D0",
                "numa_node": int(c["numa_node"]),
                "link_speed": speed_map.get(gen, "2.5 GT/s PCIe"),
                "link_width": str(width),
                "physical_path": f"/sim/sys/devices/pci0000:00/{bdf}",
            })
        return out

    def check_host_readiness(self) -> dict[str, Any]:
        h = self.host
        gpus = self.discover_pci_ga100()
        warnings: list[str] = []
        if not h["iomem_relaxed"]:
            warnings.append("Kernel cmdline lacks iomem=relaxed")
        return {
            "simulated": True,
            "preset": self.data["preset"],
            "boot_id": h["boot_id"],
            "kernel": h["kernel"],
            "cmdline": "BOOT_IMAGE=/vmlinuz-sim iomem=relaxed" + (" gpu_unlock.hbm_governor=0" if h["cutover_applied"] else ""),
            "iomem_relaxed": h["iomem_relaxed"],
            "secure_boot": h["secure_boot"],
            "kernel_headers": h["kernel_headers"],
            "gcc": "/usr/bin/gcc (sim)",
            "nvcc": "/usr/local/cuda/bin/nvcc (sim)",
            "dkms_installed": True,
            "dkms_status": "gpu-unlock/3.0.0, 6.8.0-49-generic-sim, x86_64: installed" if h["gpu_unlock_in_dkms"] else "",
            "gpu_unlock_in_dkms": h["gpu_unlock_in_dkms"],
            "gpcprobe_loaded": h["gpcprobe_loaded"],
            "loaded_gpu_modules": list(h["loaded_gpu_modules"]),
            "driverless": bool(h["driverless"]),
            "driverless_blacklist_present": bool(h["driverless_blacklist_present"]),
            "cutover_staged": bool(h["driverless"] and not h["driverless_blacklist_present"] and h["cutover_applied"]),
            "nvidia_driver_version": h["nvidia_driver_version"],
            "host_mmio64_gib": h["host_mmio64_gib"],
            "detected_ga100_count": len(gpus),
            "detected_ga100_bdfs": [str(g["bdf"]) for g in gpus],
            "legacy_modprobe_conflicts": [],
            "warnings": warnings,
        }

    def _card_ecc_enabled_live(self, c: dict[str, Any]) -> bool:
        opt_ecc = int(c["latched_regs"].get(f"0x{C.OPT_REGS['opt_ecc_en']:06X}", 0)) & 1
        if not opt_ecc:
            return False
        ifr = bytes.fromhex(c["inforom_hex"])
        objs = parse_ifr(ifr)
        if b"EEN" not in objs:
            return False
        try:
            return een_is_enabled(objs[b"EEN"])
        except ValueError:
            return False

    def _card_active_sm_count(self, c: dict[str, Any]) -> int:
        regs = c["latched_regs"]
        gpc_dis = int(regs[f"0x{C.OPT_REGS['gpc_disable']:06X}"]) & 0xFF
        tpcs = 0
        for g in range(8):
            if not ((gpc_dis >> g) & 1):
                tdis = int(regs[f"0x{C.TPC_DISABLE_REGS[g]:06X}"]) & 0xFF
                tpcs += 8 - popcount(tdis)
        return tpcs * 2

    def query_nvidia_smi_fleet(self) -> list[dict[str, Any]]:
        if self.host["driverless"] or "nvidia" not in self.host["loaded_gpu_modules"]:
            return []
        out: list[dict[str, Any]] = []
        for idx, bdf in enumerate(sorted(self.cards)):
            c = self.cards[bdf]
            regs = c["latched_regs"]
            dev = int(c["pci_device"])
            fbp_dis = int(regs[f"0x{C.OPT_REGS['fbp_disable']:06X}"]) & 0xFFF
            active_fbps = 12 - popcount(fbp_dis)
            gib_per = int(C.SKU_INFO.get(dev, {}).get("gib_per_fbp", 4))
            mem_mib = active_fbps * gib_per * 1024 if (self.host["gpu_unlock_in_dkms"] or dev in (0x20F1, 0x20B5)) else 10240
            ecc_on = self._card_ecc_enabled_live(c)
            lnksta = int(regs[f"0x{C.REG_LNKSTA:06X}"])
            gen = (lnksta >> 16) & 0xF
            width = (lnksta >> 20) & 0x3F
            vf = c["faults"].get("vram_fault")
            remap_pending = "Yes" if vf == "xid63_remap_pending" else "No"
            remap_fail = "Yes" if vf == "xid64_remap_failure" else "No"
            uncorr = "1" if vf in ("xid64_remap_failure", "uncorrected_ecc", "thermal_95c") else "0"
            corr = "4" if vf == "xid63_remap_pending" else "0"
            hbm_t = 95.0 if vf == "thermal_95c" else float(c["temp_hbm_c"])
            uuid = "GPU-" + hashlib.md5(f"sim-{bdf}".encode()).hexdigest()[:16]
            out.append({
                "index": str(idx),
                "pci.bus_id": bdf.upper(),
                "pci.device_id": f"0x{dev:04X}10DE",
                "pci_device": dev,
                "is_ga100": dev in (0x2082, 0x20C2, 0x20F1, 0x20B5, 0x20F5),
                "pstate": str(c.get("pstate", "P8")),
                "bdf": bdf,
                "uuid": uuid,
                "name": str(C.SKU_INFO.get(dev, {}).get("name", f"GA100 0x{dev:04X}")),
                "vbios_version": c["vbios_version"],
                "memory.total": str(mem_mib),
                "memory.free": str(max(1024, mem_mib - 512)),
                "ecc.mode.current": "Enabled" if ecc_on else "Disabled",
                "ecc.errors.corrected.volatile.dram": corr,
                "ecc.errors.uncorrected.volatile.dram": uncorr,
                "ecc.errors.corrected.volatile.sram": "0",
                "ecc.errors.uncorrected.volatile.sram": "0",
                "ecc.errors.corrected.aggregate.dram": corr,
                "ecc.errors.uncorrected.aggregate.dram": uncorr,
                "ecc.errors.corrected.volatile.total": corr,
                "ecc.errors.uncorrected.volatile.total": uncorr,
                "ecc.errors.corrected.aggregate.total": corr,
                "ecc.errors.uncorrected.aggregate.total": uncorr,
                "pcie.link.gen.current": str(gen),
                "pcie.link.gen.max": str(gen if gen < 3 else (4 if dev in (0x20F1, 0x20B5) else 3)),
                "pcie.link.width.current": str(width),
                "pcie.link.width.max": str(width),
                "power.draw": f"{float(c['idle_power_w']):.2f}",
                "power.limit": f"{float(c['power_limit_w']):.2f}",
                "power.min_limit": "150.00" if dev == 0x20F1 else "100.00",
                "power.max_limit": "250.00" if dev == 0x20F1 else "300.00",
                "temperature.gpu": f"{float(c['temp_gpu_c']):.0f}",
                "temperature.memory": f"{hbm_t:.0f}",
                "mig.mode.current": "Disabled",
                "remapped_rows": {
                    "correctable": "0",
                    "uncorrectable": "1" if remap_fail == "Yes" else "0",
                    "pending": remap_pending,
                    "failure": remap_fail,
                },
            })
        return out

    def build_prom_image(self, bdf: str) -> bytes:
        """Synthesize a real 1 MiB PROM image with compressed BI/BBX/DEM/OMS + OBD markers."""
        c = self.get_card(bdf)
        rom = bytearray(b"\xff" * 0x100000)
        objs = parse_ifr(bytes.fromhex(c["inforom_hex"]))
        inner = bytearray()
        inner += b"BBX\x01\x00" + struct.pack("<H", 128) + b"\x00" * 120
        inner += b"DEM\x02\x01" + struct.pack("<H", 64) + b"\x00" * 56
        inner += b"OMS\x01\x00" + struct.pack("<H", 32) + b"\x00" * 24
        for tag in (b"IMG", b"EEN", b"ECC"):
            if tag in objs:
                inner += objs[tag]
        comp = zlib.compress(bytes(inner))
        bi_off = 0xF2000
        rom[bi_off : bi_off + 10] = b"\x00" * 8 + b"BI"
        struct.pack_into("<I", rom, bi_off + 10, len(comp) + 16)
        rom[bi_off + 16 : bi_off + 16 + len(comp)] = comp
        # JFS slots + OBD serial / VBIOS ASCII markers
        rom[0xC1080:0xC1088] = b"BBX\x01\x00\x80\x00\x00"
        rom[0xC1100:0xC1108] = b"DEM\x02\x01\x40\x00\x00"
        ser = c["board_serial"].encode("ascii")
        rom[0xC2000 : 0xC2000 + len(ser)] = ser
        vb = c["vbios_version"].encode("ascii")
        rom[0xC2100 : 0xC2100 + len(vb)] = vb
        return bytes(rom)

    def provision_inforom(
        self,
        bdf: str,
        backup_parent: Path,
        *,
        enable_ecc: bool = True,
        dry_run: bool = True,
        match_adapter_ids: bool = False,
        target_pci_ids: tuple[int, int, int, int] | None = None,
    ) -> dict[str, Any]:
        if not self.host["driverless"]:
            raise HardwareError("[SIM] GPU driver loaded - boot driverless before InfoROM flash")
        c = self.get_card(bdf)
        before = bytes.fromhex(c["inforom_hex"])
        dev = int(c["pci_device"])
        subdev = int(c["subsys_device"])
        if enable_ecc and dev in (0x20F1, 0x20B5, 0x20F5) and subdev in (0x1557, 0x1585):
            raise RuntimeError(
                f"REFUSING InfoROM EEN=ON on {c['bdf']}: live PCI subsystem is still stock CMP 0x{subdev:04X}. "
                "Pass-1 IMG update must keep EEN OFF until A100 VBIOS cold-boots and Pass-2 ECC columns latch."
            )
        target_ids = target_pci_ids if target_pci_ids is not None else (
            (dev, C.NVIDIA_VENDOR_ID, subdev, C.NVIDIA_VENDOR_ID) if match_adapter_ids else None
        )
        before_objs = parse_ifr(before)
        een_before = een_is_enabled(before_objs[b"EEN"]) if b"EEN" in before_objs else None
        patched, added, img_upd = patch_ifr(
            before,
            enable_ecc=enable_ecc,
            disable_ecc=(not enable_ecc),
            match_pci_ids=target_ids,
        )
        after_objs = parse_ifr(patched)
        een_after = een_is_enabled(after_objs[b"EEN"]) if b"EEN" in after_objs else None

        bdir = backup_parent / f"sim-inforom-{c['bdf'].replace(':', '_')}-{utc_now().replace(':', '').replace('-', '')}"
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "original.ifr").write_bytes(before)
        (bdir / "patched.ifr").write_bytes(patched)
        manifest = {
            "simulated": True,
            "bdf": c["bdf"],
            "device": f"0x{dev:04X}",
            "subsys": f"0x10DE:0x{subdev:04X}",
            "added": added,
            "enable_ecc": enable_ecc,
            "een_enabled_before": een_before,
            "een_enabled_after": een_after,
            "een_changed": een_before != een_after,
            "img_pci_ids_updated": img_upd,
            "dry_run": dry_run,
            "changed": patched != before,
            "sha256_original": sha256_bytes(before),
            "sha256_patched": sha256_bytes(patched),
            "backup_dir": str(bdir),
            "flashed": False,
            "verified": patched == before,
        }
        if not dry_run and patched != before:
            c["inforom_hex"] = patched.hex()
            self.save()
            (bdir / "readback.ifr").write_bytes(patched)
            manifest["flashed"] = True
            manifest["verified"] = True
        atomic_write_json(bdir / "backup.json", manifest)
        return manifest

    def run_pramin_sim(self, bdf: str, sweep_mib: int) -> tuple[int, int, int]:
        """Return simulated (gfw_boot, total_words, bad_words) for volatile 48 GiB PRAMIN probe."""
        c = self.get_card(bdf)
        total_words = (sweep_mib * 1024 * 1024) // 4
        mode = c["faults"].get("pramin_mode", "dead_16pct")
        if mode == "fwsec_trap":
            return 0x00000001, 0, 0
        if mode in ("clean", "split_ecc"):
            return 0x000003FF, total_words, 0
        # ~16.67% bad words (2 of 12 FBPs unpopulated/dead)
        return 0x000003FF, total_words, total_words // 6

    def sim_sm_census(self, bdf: str) -> dict[str, Any]:
        """Simulate sm_census.cu honoring any planted flaky (gpc, tpc) that is STILL enabled!"""
        c = self.get_card(bdf)
        regs = c["latched_regs"]
        gpc_dis = int(regs[f"0x{C.OPT_REGS['gpc_disable']:06X}"]) & 0xFF
        flaky = {(int(g), int(t)) for g, t in c["faults"].get("flaky_tpcs", [])}
        failing_smids: list[int] = []
        sm_idx = 0
        for g in range(8):
            if (gpc_dis >> g) & 1:
                continue
            tdis = int(regs[f"0x{C.TPC_DISABLE_REGS[g]:06X}"]) & 0xFF
            for t in range(8):
                if not ((tdis >> t) & 1):
                    if (g, t) in flaky:
                        failing_smids.extend([sm_idx, sm_idx + 1])
                    sm_idx += 2
        passed = len(failing_smids) == 0
        return {
            "simulated": True,
            "sm_count": sm_idx,
            "observed_sms": sm_idx,
            "missing_smids": [],
            "failing_smids": failing_smids,
            "passed": passed,
            "exit_code": 0 if passed else 1,
        }

    def query_remapped_rows(self) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        for bdf, c in sorted(self.cards.items()):
            vf = c["faults"].get("vram_fault")
            if vf == "remapped_na":
                out[bdf] = {
                    "correctable": "[N/A]",
                    "uncorrectable": "[N/A]",
                    "pending": "[N/A]",
                    "failure": "[N/A]",
                }
            else:
                out[bdf] = {
                    "correctable": "1" if vf == "xid63_remap_pending" else "0",
                    "uncorrectable": "1" if vf == "xid64_remap_failure" else "0",
                    "pending": "Yes" if vf == "xid63_remap_pending" else "No",
                    "failure": "Yes" if vf == "xid64_remap_failure" else "No",
                }
        return out

    def sim_vram_stress(self, bdf: str, fraction: float, passes: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        c = self.get_card(bdf)
        vf = c["faults"].get("vram_fault")
        dev = int(c["pci_device"])
        fbp_dis = int(c["latched_regs"][f"0x{C.OPT_REGS['fbp_disable']:06X}"]) & 0xFFF
        gib = (12 - popcount(fbp_dis)) * int(C.SKU_INFO.get(dev, {}).get("gib_per_fbp", 4))
        tested = round(gib * fraction, 2)
        errs = 4 if vf in ("uncorrected_ecc", "thermal_95c") else 0
        xids: list[dict[str, Any]] = []
        if vf == "xid63_remap_pending":
            xids.append({"pci": bdf, "xid": 63, "line": f"[SIM] NVRM: Xid (PCI:{bdf}): 63, Row remapping event"})
        elif vf == "xid64_remap_failure":
            xids.append({"pci": bdf, "xid": 64, "line": f"[SIM] NVRM: Xid (PCI:{bdf}): 64, Row remapping failure"})
        elif vf == "uncorrected_ecc":
            xids.append({"pci": bdf, "xid": 48, "line": f"[SIM] NVRM: Xid (PCI:{bdf}): 48, DBE"})
        res = {
            "simulated": True,
            "bdf": bdf,
            "tested_gib": tested,
            "passes": passes,
            "sm_errors": errs,
            "ce_errors": 0,
            "errors": errs,
            "passed": errs == 0 and not xids,
            "exit_code": 0 if errs == 0 else 1,
        }
        return res, xids

    def sim_p2p_matrix(self, smi_cards: list[dict[str, Any]]) -> dict[str, Any]:
        host_bw = []
        matrix = []
        for idx, sc in enumerate(smi_cards):
            c = self.get_card(sc["bdf"])
            gen = int(sc["pcie.link.gen.current"])
            bw = 24.8 if gen >= 4 else (12.4 if gen == 3 else 3.1)
            host_bw.append({"index": idx, "bdf": sc["bdf"], "h2d_gbs": bw, "d2h_gbs": bw})
        for i, a in enumerate(smi_cards):
            ca = self.get_card(a["bdf"])
            row = []
            for j, b in enumerate(smi_cards):
                if i == j:
                    row.append(0.0)
                else:
                    cb = self.get_card(b["bdf"])
                    same_numa = ca["numa_node"] == cb["numa_node"]
                    if not same_numa:
                        row.append(0.0)
                    else:
                        gen = min(int(a["pcie.link.gen.current"]), int(b["pcie.link.gen.current"]))
                        base = 23.5 if gen >= 4 else (11.6 if gen == 3 else 2.8)
                        row.append(round(base, 2))
            matrix.append(row)
        return {
            "simulated": True,
            "gpu_count": len(smi_cards),
            "cross_numa_skipped": True,
            "host_bw_gbs": host_bw,
            "p2p_matrix_gbs": matrix,
        }

    def set_fault(
        self,
        bdf: str,
        kind: str,
        *,
        gpc: int | None = None,
        tpc: int | None = None,
        row_index: int = 1,
        watts: float = 76.0,
    ) -> dict[str, Any]:
        c = self.get_card(bdf)
        f = c["faults"]
        if kind == "clear":
            f["flaky_tpcs"] = []
            f["vram_fault"] = None
            f["inject_partial_ff_index"] = None
            f["aer_uncorrectable"] = False
            c["idle_power_w"] = 31.0
        elif kind == "flaky-tpc":
            if gpc is None or tpc is None:
                raise ValueError("flaky-tpc requires --gpc and --tpc")
            pair = [int(gpc), int(tpc)]
            if pair not in f["flaky_tpcs"]:
                f["flaky_tpcs"].append(pair)
        elif kind == "partial-ff":
            f["inject_partial_ff_index"] = int(row_index)
        elif kind == "vram-xid63":
            f["vram_fault"] = "xid63_remap_pending"
        elif kind == "vram-xid64":
            f["vram_fault"] = "xid64_remap_failure"
        elif kind == "vram-thermal":
            f["vram_fault"] = "thermal_95c"
        elif kind == "leaky-idle":
            c["idle_power_w"] = float(watts)
        elif kind == "aer-ue":
            f["aer_uncorrectable"] = True
        else:
            raise ValueError(f"Unknown fault kind: {kind!r}")
        self.save()
        return {"bdf": c["bdf"], "faults": f, "idle_power_w": c["idle_power_w"]}

    def summary(self) -> dict[str, Any]:
        cards_out = []
        for bdf in sorted(self.cards):
            c = self.cards[bdf]
            regs = c["latched_regs"]
            dsov = int(regs[f"0x{C.REG_DSOV:06X}"]) & 1
            sms = self._card_active_sm_count(c)
            cards_out.append({
                "bdf": bdf,
                "pci_device": f"0x{int(c['pci_device']):04X}",
                "vbios": c["vbios_version"],
                "numa": c["numa_node"],
                "dsov_latched": dsov,
                "sms_latched": sms,
                "ecc_live": self._card_ecc_enabled_live(c),
                "faults": c["faults"],
                "note": c["note"],
            })
        return {
            "simulated": True,
            "workspace": str(self.root),
            "preset": self.data["preset"],
            "host": self.host,
            "sample_roms_dir": str(self.root / "sim_roms"),
            "cards": cards_out,
        }


class SimFuseBank:
    """FuseBank-compatible virtual BAR0 engine backed by SimMachine (zero real hardware)."""

    def __init__(self, bdf: str, *, allow_writes: bool = False):
        sim = active_sim()
        if sim is None:
            raise HardwareError("SimFuseBank instantiated without an active simulator session")
        if not sim.host["driverless"]:
            raise HardwareError(
                f"[SIM] GPU driver modules loaded ({', '.join(sim.host['loaded_gpu_modules'])}). "
                "Run `cmpctl host driverless --enable --execute` and `cmpctl sim reboot` first."
            )
        self.sim = sim
        self.bdf = normalize_bdf(bdf)
        self.card = sim.get_card(self.bdf)
        self.allow_writes = allow_writes
        self._ff_burns_this_session = 0

    def rd(self, off: int) -> int:
        return int(self.card["latched_regs"].get(f"0x{off:06X}", 0))

    def rd_checked(self, off: int) -> int:
        return self.rd(off)

    def wr(self, off: int, val: int) -> None:
        val &= 0xFFFFFFFF
        regs = self.card["latched_regs"]
        if off == C.REG_WR_SECURE:
            regs[f"0x{off:06X}"] = val
            if val == 0 and regs.get(f"0x{C.REG_EN_SW_OVERRIDE:06X}", 0) == 1:
                regs[f"0x{C.REG_FUSEWDATA_PLM:06X}"] = 0xFFFFFFFF
        elif off == C.REG_FUSECTRL and val == C.CMD_SENSE_CTRL:
            regs[f"0x{C.REG_SBFE:06X}"] = 1
            regs[f"0x{C.REG_FUSECTRL:06X}"] = C.FUSECTRL_IDLE_EXACT
        else:
            regs[f"0x{off:06X}"] = val

    def idle(self) -> bool:
        c = self.rd(C.REG_FUSECTRL)
        return ((c >> 16) & 0x1F) == C.STATE_IDLE and (c & 3) == 0

    def wait_idle(self, timeout_s: float = 2.0) -> None:
        if not self.idle():
            raise HardwareError(f"[SIM] FUSECTRL not idle on {self.bdf}")

    def read_row(self, row: int) -> int:
        return int(self.card["rows_512"][row])

    def read_all_rows(self) -> dict[int, int]:
        return {i: int(self.card["rows_512"][i]) for i in range(C.ROW_COUNT)}

    def read_rir_rows(self) -> list[int]:
        return [int(x) for x in self.card["rir_rows_8"]]

    def read_all_rows_two_pass(self) -> tuple[dict[int, int], list[int]]:
        dc_plm = self.rd(C.REG_DEBUGCTRL_PLM)
        rir = self.read_rir_rows() if (dc_plm & 0x10) != 0 else []
        return self.read_all_rows(), rir

    def read_prom(self, offset: int, length: int) -> bytes:
        img = self.sim.build_prom_image(self.bdf)
        return img[offset : offset + length]

    def _check_preflight(self, ctx: str) -> None:
        for name, reg, exp in C.BURN_PREFLIGHT:
            val = self.rd(reg)
            if val != exp:
                raise HardwareError(
                    f"[SIM] Pre-write guard failed ({ctx}): {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}"
                )

    def burn_ff_row(self, row: int, word: int, *, iff_lo: int = C.IFF_WINDOW_LO_DEFAULT) -> int:
        if not self.allow_writes:
            raise HardwareError("[SIM] Bank opened read-only")
        if not (C.FF_FIRST_RECORD_ROW <= row < iff_lo):
            raise HardwareError(f"[SIM] Row 0x{row:03X} outside FF window")
        if (word >> 5) & 1:
            raise HardwareError(f"[SIM] Bit 5 set on FF word 0x{word:08X}")
        self._check_preflight(f"row 0x{row:03X}")
        if self.card["rows_512"][row] != 0:
            raise HardwareError(f"[SIM] Row 0x{row:03X} not blank")

        inj = self.card["faults"].get("inject_partial_ff_index")
        if inj is not None and self._ff_burns_this_session == int(inj):
            partial = word & 0x0000FFFF
            self.card["rows_512"][row] = partial
            self.card["faults"]["inject_partial_ff_index"] = None
            self.sim.save()
            raise PartialBurnError(
                f"[SIM] PARTIAL BURN on row 0x{row:03X}: wrote 0x{word:08X}, read back 0x{partial:08X}. "
                "DO NOT COLD-BOOT - PARTIAL_BURN_HOLD engaged!"
            )

        self.card["rows_512"][row] = word
        self._ff_burns_this_session += 1
        self.sim.save()
        return word

    def burn_column_delta(self, row: int, expected_current: int, delta: int) -> int:
        if not self.allow_writes:
            raise HardwareError("[SIM] Bank opened read-only")
        if row in C.DENY_COLUMN_ROWS:
            raise HardwareError(f"[SIM] Hard-denied column row {row}")
        for r, b in C.DENY_COLUMN_ROW_BITS:
            if row == r and ((delta >> b) & 1):
                raise HardwareError(f"[SIM] Hard-denied bit row {r} bit {b}")
        if delta == 0 or (delta & (delta - 1)):
            raise HardwareError(f"[SIM] Column delta 0x{delta:08X} must be single-bit")
        bit = delta.bit_length() - 1
        if (row, bit) not in C.ALLOWED_COLUMN_ROW_BITS:
            raise HardwareError(f"[SIM] Refusing non-allowlisted column write (row {row}, bit {bit})")
        safe, msg = rir_two_layout_safe(delta)
        if not safe:
            raise HardwareError(f"[SIM] RIR two-layout guard failed: {msg}")
        self._check_preflight(f"col row {row}")
        cur = int(self.card["rows_512"][row])
        if cur != expected_current:
            raise HardwareError(f"[SIM] Column row {row} drifted")
        if cur & delta:
            raise HardwareError(f"[SIM] Refusing to re-pulse bits on row {row}")
        self.card["rows_512"][row] = cur | delta
        self.sim.save()
        return self.card["rows_512"][row]

    def burn_rir_row(self, rir_row: int, alias_fuseaddr: int, expected_current: int, delta: int) -> int:
        if not self.allow_writes:
            raise HardwareError("[SIM] Bank opened read-only")
        if alias_fuseaddr != rir_row:
            raise HardwareError(
                f"[SIM] Refusing non-direct RIR FUSEADDR {alias_fuseaddr} for RIR row {rir_row}; "
                "direct FUSEADDR == rir_row required"
            )
        if (self.rd(C.REG_DEBUGCTRL_PLM) & 0x10) == 0 or (self.rd(C.REG_FUSEWDATA_PLM) & 0x10) == 0:
            raise HardwareError("[SIM] DEBUGCTRL_PLM / FUSEWDATA_PLM write-gated before RIR burn")
        if self.rd(C.REG_CRC_STATUS) != 0x55 or self.rd(C.REG_DIS_PROGRAM) != 0 or self.rd(C.REG_EN_PROGRAM) != 1:
            raise HardwareError("[SIM] RIR preflight failed")
        cur = int(self.card["rir_rows_8"][rir_row])
        if cur != expected_current:
            raise HardwareError(f"[SIM] RIR row {rir_row} drifted")
        self.card["rir_rows_8"][rir_row] = cur | delta
        self.sim.save()
        return self.card["rir_rows_8"][rir_row]

    def close(self) -> None:
        self.sim.save()


class SimGpcProbeBank:
    """Read-only /dev/gpcprobe simulator (works while virtual nvidia.ko is loaded)."""

    def __init__(self, bdf: str, device_path: str = "/dev/gpcprobe"):
        sim = active_sim()
        if sim is None:
            raise HardwareError("SimGpcProbeBank instantiated without active simulator")
        if not sim.host["gpcprobe_loaded"]:
            raise HardwareError("[SIM] /dev/gpcprobe not loaded; run `cmpctl host gpcprobe load` first")
        self.sim = sim
        self.bdf = normalize_bdf(bdf)
        self.card = sim.get_card(self.bdf)

    @classmethod
    def list_bdfs(cls, device_path: str = "/dev/gpcprobe") -> list[str]:
        sim = active_sim()
        if sim is None or not sim.host["gpcprobe_loaded"]:
            return []
        return sorted(sim.cards)

    def rd(self, off: int) -> int:
        return int(self.card["latched_regs"].get(f"0x{off:06X}", 0))

    def read_prom(self, offset: int, length: int) -> bytes:
        img = self.sim.build_prom_image(self.bdf)
        return img[offset : offset + length]

    def close(self) -> None:
        pass
