"""GA100 / CMP 170HX hardware register map, fuse chain layouts, and SKU definitions.

Every address, chain bit offset, column fuse row/bit, and crossbar pairing law
in this module is cross-checked against hardware-verified Kahuna/Vulcan receipts,
ALLSPARK.md, 48GB-WORKSTATION-SALVAGE.md, and GA100 dev_fuse.h.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parents[1] / "diag"


def asset_path(*parts: str) -> Path:
    """Resolve a bundled native C/CUDA helper inside tools/diag/."""
    cleaned = list(parts)
    if cleaned and cleaned[0] == "native":
        cleaned = cleaned[1:]
    if cleaned and cleaned[0] == "cuda":
        cleaned = cleaned[1:]
    p = ASSETS_DIR.joinpath(*cleaned)
    if p.exists():
        return p
    p2 = ASSETS_DIR.joinpath(*parts)
    if p2.exists():
        return p2
    return p

# ---- PCI / Architecture Constants -----------------------------------------
NVIDIA_VENDOR_ID = 0x10DE
GA100_BOOT0_MASK = 0xFFF00000
GA100_BOOT0_ARCH = 0x17000000

SKU_INFO: dict[int, dict[str, object]] = {
    0x2082: {
        "name": "CMP 170HX 10GB",
        "kind": "cmp_10gb",
        "stock_vram_gib": 10,
        "unlocked_vram_gib": 40,
        "max_vram_gib": 48,
        "gib_per_fbp": 4,
        "hbm_type": "Samsung HBM2 (8Gb 8Hi, RAMCFG LLLLH)",
        "rir_supported": True,
        "a100_rebrand_devid": 0x20F1,
        "a100_rebrand_subsys": 0x145F,
        "stock_subsys": 0x1557,
    },
    0x20C2: {
        "name": "CMP 170HX 8GB",
        "kind": "cmp_8gb",
        "stock_vram_gib": 8,
        "unlocked_vram_gib": 64,
        "max_vram_gib": 80,
        "gib_per_fbp": 8,
        "hbm_type": "SK Hynix HBM2e (16Gb 8Hi, RAMCFG HHLLH)",
        "rir_supported": False,  # factory-poisoned on 8GB; requires VFI glitch
        "a100_rebrand_devid": 0x20B5,
        "a100_rebrand_subsys": 0x1533,
        "stock_subsys": 0x1585,
    },
    0x20F1: {
        "name": "NVIDIA A100-PCIE-40GB",
        "kind": "a100_40gb",
        "stock_vram_gib": 40,
        "unlocked_vram_gib": 40,
        "max_vram_gib": 48,
        "gib_per_fbp": 4,
        "hbm_type": "HBM2 40GB",
        "rir_supported": False,
        "a100_rebrand_devid": 0x20F1,
        "a100_rebrand_subsys": 0x145F,
        "stock_subsys": 0x145F,
    },
    0x20B5: {
        "name": "NVIDIA A100 80GB PCIe",
        "kind": "a100_80gb",
        "stock_vram_gib": 80,
        "unlocked_vram_gib": 80,
        "max_vram_gib": 80,
        "gib_per_fbp": 8,
        "hbm_type": "HBM2e 80GB",
        "rir_supported": False,
        "a100_rebrand_devid": 0x20B5,
        "a100_rebrand_subsys": 0x1533,
        "stock_subsys": 0x1533,
    },
    0x20F5: {
        "name": "NVIDIA A800 80GB PCIe / A100 VF",
        "kind": "a800_80gb",
        "stock_vram_gib": 80,
        "unlocked_vram_gib": 80,
        "max_vram_gib": 80,
        "gib_per_fbp": 8,
        "hbm_type": "HBM2e 80GB",
        "rir_supported": False,
        "a100_rebrand_devid": 0x20B5,
        "a100_rebrand_subsys": 0x1533,
        "stock_subsys": 0x1799,
    },
}

SUPPORTED_GA100_DEVICES = frozenset(SKU_INFO.keys())

# ROM device IDs that must NEVER be cross-flashed onto a PCIe CMP 170HX
FORBIDDEN_PCIE_ROM_DEVIDS: dict[int, str] = {
    0x20B0: "A100-SXM4-40GB (SXM4 form factor - incompatible power/strap table)",
    0x20B2: "A100-SXM4-80GB (SXM4 form factor - incompatible power/strap table)",
    0x20B3: "A100-SXM-64GB (SXM form factor)",
    0x20BB: "DRIVE A100 PG199 (automotive board - brick hazard)",
    0x20BD: "A800-SXM4-40GB (SXM4 form factor)",
    0x20F3: "A800-SXM4-80GB (SXM4 form factor)",
}

# ---- BAR0 Core & Fuse Controller Registers --------------------------------
BAR0_SPAN = 0x01000000  # 16 MiB window (covers PROM 0x300000, FUSE 0x820000, FBPA 0x9A0000)

REG_PMC_BOOT_0 = 0x000000
REG_GFW_BOOT = 0x118234
REG_MMU_LMR = 0x100CE0
REG_FBHUB_NUM_ACTIVE_LTCS = 0x100800
REG_PROM_BASE = 0x300000

REG_LNKSTA = 0x088088
REG_LNKCAP2 = 0x0880A4
REG_RESIZE_BAR1_CTRL = 0x088610
REG_PL_LINK_RATE = 0x08C1C0

# Fuse controller (GA100 dev_fuse.h)
REG_FUSECTRL = 0x820000
REG_FUSEADDR = 0x820004
REG_FUSERDATA = 0x820008
REG_FUSEWDATA = 0x82000C
REG_EN_SW_OVERRIDE = 0x820040
REG_IFF_RECORD = 0x820050
REG_DEBUGCTRL = 0x820060
REG_CRC_STATUS = 0x820070
REG_EN_PROGRAM = 0x820078
REG_DIS_PROGRAM = 0x82007C
REG_BYPASS_STATUS = 0x820080
REG_DSOV = 0x820084
REG_IFF_SW_FUSING = 0x820088
REG_DEBUGCTRL_PLM = 0x8200E0
REG_FUSEWDATA_PLM = 0x8200F4
REG_FUSECTRL_PLM = 0x8200F8
REG_PRIV_MASK = 0x8200FC
REG_WR_SECURE = 0x82048C
REG_SBFE = 0x821108

# Feature override / readout
REG_FEAT_OVR_ECC_PLM = 0x823800
REG_FEAT_OVR_PLM = 0x823804
REG_FEAT_OVR_QUADRO = 0x823808  # NEVER write 0xFFFFFFFF (Booter 0x29)
REG_FEAT_READOUT_0 = 0x823814
REG_FEAT_READOUT_1 = 0x823818  # 0x00000000 = full compute, 0x016db6ed = throttled
REG_FEAT_OVR_ROW_REMAP = 0x823824  # NEVER write 3 (confirmed hardware kill)

# FBPA / HBM / MCLK registers
REG_STATUS_OPT_FBP = 0x820D38
REG_ACTIVE_LTCS = 0x100800
REG_FBPA_NUM_ACTIVE = 0x9A0164
REG_FBPA_CFG0_BCAST = 0x9A0200
REG_FBPA_CFG1_BCAST = 0x9A0204
REG_FBPA_CSTATUS_RAM = 0x9A020C
REG_FBPA_HBM_CFG0 = 0x9A038C
REG_FBPA_ECC_CTRL = 0x9A0470
REG_MCLK_NDIV = 0x98BC98
REG_MCLK_PLL_GATE = 0x9A3C7C

# I1500 debug bridge (read-only residue)
I1500_REGS: dict[str, int] = {
    "i1500_instr": 0x9A3CB4,
    "i1500_mode": 0x9A3CB8,
    "i1500_data": 0x9A3CBC,
    "i1500_shadow_wir": 0x9A3CC0,
    "i1500_shadow_wdr": 0x9A3CC4,
    "i1500_status": 0x9A3CC8,
}

# Fuse controller commands & states
CMD_IDLE = 0x0
CMD_READ = 0x1
CMD_WRITE = 0x2
CMD_SENSE_CTRL = 0x3
STATE_IDLE = 4
FUSECTRL_IDLE_EXACT = 0xE0040000
DEBUGCTRL_RWL_BIT = 0x2  # bit 1 routes FUSEADDR (mod 8) to 8-row RIR macro

# Fuse array geometry
ROW_COUNT = 512
RIR_ROW_COUNT = 8
RIR_SLOT_COUNT = 16
FF_FIRST_RECORD_ROW = 0x0DE  # row 222
IFF_WINDOW_LO_DEFAULT = 0x1E8  # row 488 (stock IFF_RECORD = 0x01FB01E8)
IFF_RECORD_FACTORY = 0x01FB01E8
IFF_WINDOW_HI_DEFAULT = 0x1FB  # row 507
FF_RESERVE_ROWS = 12
DIE_ID_ROWS = tuple(range(8, 16))

# RIR keystone records for clearing DISABLE_SW_OVERRIDE (GA100 linear encoding: [15:2]=abs_bit, [1]=data, [0]=en)
RIR_DSOV_PRI_ABS_BIT = 5    # row 0 bit 5
RIR_DSOV_RED_ABS_BIT = 37   # row 1 bit 5
RIR_DSOV_PRI_RECORD = (RIR_DSOV_PRI_ABS_BIT << 2) | (0 << 1) | 1  # 0x0015
RIR_DSOV_RED_RECORD = (RIR_DSOV_RED_ABS_BIT << 2) | (0 << 1) | 1  # 0x0095

# ECID registers (7 dwords)
ECID_REGS: dict[str, int] = {
    "vendor": 0x82025C,
    "fab": 0x820260,
    "lot0": 0x820264,
    "lot1": 0x820268,
    "wafer": 0x82026C,
    "x": 0x820270,
    "y": 0x820274,
}

# Scattered per-GPC TPC defective & reconfig register addresses
TPC_DEFECTIVE_REGS: tuple[int, ...] = (
    0x8205C8,  # GPC 0
    0x820508,  # GPC 1
    0x82050C,  # GPC 2
    0x820514,  # GPC 3
    0x820564,  # GPC 4
    0x8205AC,  # GPC 5
    0x820B84,  # GPC 6
    0x820B80,  # GPC 7
)

TPC_DISABLE_REGS: tuple[int, ...] = tuple(0x820760 + 4 * i for i in range(8))
TPC_STATUS_REGS: tuple[int, ...] = tuple(0x820C38 + 4 * i for i in range(8))
TPC_CTRL_REGS: tuple[int, ...] = tuple(0x820838 + 4 * i for i in range(8))
TPC_RECONFIG_OVR_REGS: tuple[int, ...] = tuple(0x820A40 + 4 * i for i in range(8))
TPC_RECONFIG_REGS: tuple[int, ...] = (
    0x820788, 0x82078C, 0x820790, 0x820794, 0x820798, 0x82079C, 0x820B94, 0x820B90
)

# Comprehensive native option / status readout register map
OPT_REGS: dict[str, int] = {
    "pmc_boot_0": REG_PMC_BOOT_0,
    "gfw_boot": REG_GFW_BOOT,
    "gpc_disable": 0x820350,
    "gpc_status": 0x820C1C,
    "gpc_defective": 0x8205C4,
    "pes_disable": 0x820690,
    "pes_defective": 0x820698,
    "fbp_disable": 0x820364,
    "fbp_status": 0x820D38,
    "fbp_defective": 0x8205CC,
    "fbpa_disable": 0x820368,
    "fbpa_status": 0x820C18,
    "fbpa_defective": 0x8205D0,
    "fbio_disable": 0x82036C,
    "fbio_status": 0x820C14,
    "fbio_defective": 0x8205D4,
    "rop_l2_disable": 0x8202C4,
    "rop_l2_defective": 0x8205E8,
    "rop_l2_disable_cp": 0x8202E4,
    "nvlink_disable": 0x820684,
    "nvlink_defective": 0x82068C,
    "nvlink_status": 0x820DB8,
    "sys_pipe_disable": 0x8203A4,
    "sys_pipe_defective": 0x8203AC,
    "sys_pipe_status": 0x820E30,
    "nvdec_disable": 0x820378,
    "nvdec_status": 0x820C24,
    "nvjpg_disable": 0x820370,
    "nvjpg_status": 0x820C0C,
    "ofa_disable": 0x8202D8,
    "ofa_status": 0x820E34,
    "devida": 0x8204D8,
    "devidb": 0x82056C,
    "pcie_lane_disable": 0x820394,
    "pcie_lane_defective": 0x8205E4,
    "disable_gen3_speed": 0x820250,
    "pcie_magic_bits_d": 0x820520,
    "pcie_boot_gen23_dis": 0x82057C,
    "pcie_boot_gen3_dis": 0x820580,
    "sm_speed_dp": 0x820224,
    "sm_speed_ffma": 0x82059C,
    "sm_speed_fmla16": 0x8207D4,
    "sm_speed_fmla32": 0x8207D8,
    "sm_speed_imla0": 0x8207DC,
    "sm_speed_imla1": 0x8207E0,
    "sm_speed_imla2": 0x8207E4,
    "sm_speed_imla3": 0x8207E8,
    "sm_speed_imla4": 0x8207EC,
    "opt_ecc_en": 0x820228,
    "opt_row_remapper_en": 0x82102C,
    "opt_sm_ttu_en": 0x820168,
    "opt_vgx_en": 0x820510,
    "feat_readout_1": REG_FEAT_READOUT_1,
    "lnkcap2": REG_LNKCAP2,
    "lnksta": REG_LNKSTA,
    "fbpa_cfg1": REG_FBPA_CFG1_BCAST,
    "fbpa_ecc_ctrl": REG_FBPA_ECC_CTRL,
    "mmu_lmr": REG_MMU_LMR,
}
for _g in range(8):
    OPT_REGS[f"tpc_gpc{_g}_disable"] = TPC_DISABLE_REGS[_g]
    OPT_REGS[f"tpc_gpc{_g}_status"] = TPC_STATUS_REGS[_g]
    OPT_REGS[f"tpc_gpc{_g}_reconfig"] = TPC_RECONFIG_REGS[_g]
    OPT_REGS[f"tpc_gpc{_g}_defective"] = TPC_DEFECTIVE_REGS[_g]

# ---- GA100 Memory Crossbar & Physical HBM2 Stack Laws ---------------------
# HUBMMU enforces 6 atomic FBP disable pairs (48GB-WORKSTATION-SALVAGE.md).
ATOMIC_FBP_PAIRS: tuple[tuple[int, int], ...] = (
    (0, 3),
    (1, 4),
    (2, 5),
    (6, 11),
    (7, 8),
    (9, 10),
)
FBP_PAIR_MAP: dict[int, int] = {}
for _a, _b in ATOMIC_FBP_PAIRS:
    FBP_PAIR_MAP[_a] = _b
    FBP_PAIR_MAP[_b] = _a

# Physical HBM2 stacks on GA100 interposer (from vram.c / 48GB-WORKSTATION-SALVAGE.md):
# Only {1,4} and {6,11} align 1-to-1 with a single physical stack!
# Disabling {0,3}, {2,5}, {7,8}, or {9,10} takes 2 half-stacks -> forces all 6 physical stacks populated.
PHYSICAL_HBM_STACKS: tuple[tuple[int, int], ...] = (
    (0, 2),
    (3, 5),
    (7, 9),
    (8, 10),
    (1, 4),
    (6, 11),
)
HALF_STACK_FBP_MASKS: frozenset[int] = frozenset(
    (1 << a) | (1 << b) for a, b in ((0, 3), (2, 5), (7, 8), (9, 10))
)


# ---- FF Chain Field Map ---------------------------------------------------
@dataclass(frozen=True)
class FFField:
    name: str
    chain: int
    bit: int
    width: int
    group: str
    opt_reg: int | None
    defective_reg: int | None


FF_FIELDS: dict[str, FFField] = {
    # Memory (Chain 1)
    "fbio_disable": FFField("fbio_disable", 1, 83, 24, "memory", 0x82036C, 0x8205D4),
    "fbpa_disable": FFField("fbpa_disable", 1, 107, 24, "memory", 0x820368, 0x8205D0),
    "fbp_disable": FFField("fbp_disable", 1, 307, 12, "memory", 0x820364, 0x8205CC),
    "rop_l2_disable": FFField("rop_l2_disable", 1, 319, 24, "memory", 0x8202C4, 0x8205E8),
    # Shaders / Compute (Chain 1)
    "gpc_disable": FFField("gpc_disable", 1, 131, 8, "shaders", 0x820350, 0x8205C4),
    "pes_disable": FFField("pes_disable", 1, 251, 24, "shaders", 0x820690, 0x820698),
    # Media & MIG & NVLink (Chain 1)
    "nvdec_disable": FFField("nvdec_disable", 1, 139, 5, "nvdec", 0x820378, None),
    "nvjpg_ofa_bit146": FFField("nvjpg_ofa_bit146", 1, 146, 1, "nvjpg_ofa", 0x820370, None),
    "nvlink_disable": FFField("nvlink_disable", 1, 368, 3, "nvlink", 0x820684, 0x82068C),
    "nvjpg_ofa_bit371": FFField("nvjpg_ofa_bit371", 1, 371, 1, "nvjpg_ofa", 0x8202D8, None),
    "sys_pipe_disable": FFField("sys_pipe_disable", 1, 372, 8, "sys_pipe", 0x8203A4, 0x8203AC),
    # Identity, PCIe, SM-speed (Chain 2)
    "devida": FFField("devida", 2, 593, 16, "devid", 0x8204D8, None),
    "devidb": FFField("devidb", 2, 609, 16, "devid", 0x82056C, None),
    "disable_gen2_speed": FFField("disable_gen2_speed", 2, 625, 1, "pcie", None, None),
    "disable_gen3_speed": FFField("disable_gen3_speed", 2, 633, 1, "pcie", 0x820250, None),
    # All 5 Gen4 MAGIC_D (0x820520) disable bits: clears 0x16680000 -> 0x00200000 (bit-identical to A100/A30)
    # C2/B46 bit13 (MAGIC_D b19; keeps bit15 = MAGIC_D b21), C2/B47 bits 0,3,4,6 (MAGIC_D b22,b25,b26,b28)
    "pcie_magic_gen4_b19": FFField("pcie_magic_gen4_b19", 2, 749, 1, "pcie", None, None),
    "pcie_magic_gen4_b22": FFField("pcie_magic_gen4_b22", 2, 752, 1, "pcie", None, None),
    "pcie_magic_gen4_dis": FFField("pcie_magic_gen4_dis", 2, 755, 1, "pcie", None, None),
    "pcie_magic_gen4_b26": FFField("pcie_magic_gen4_b26", 2, 756, 1, "pcie", None, None),
    "pcie_magic_gen4_b28": FFField("pcie_magic_gen4_b28", 2, 758, 1, "pcie", None, None),
    "pcie_boot_gen23_dis": FFField("pcie_boot_gen23_dis", 2, 790, 1, "pcie", 0x82057C, None),
    "pcie_boot_gen3_dis": FFField("pcie_boot_gen3_dis", 2, 791, 1, "pcie", 0x820580, None),
    "sm_speed": FFField("sm_speed", 2, 1248, 24, "smspeed", None, None),
}
for _i in range(8):
    FF_FIELDS[f"tpc_gpc{_i}_disable"] = FFField(
        f"tpc_gpc{_i}_disable", 1, 187 + 8 * _i, 8, "shaders",
        TPC_DISABLE_REGS[_i], TPC_DEFECTIVE_REGS[_i],
    )
    FF_FIELDS[f"tpc_gpc{_i}_reconfig"] = FFField(
        f"tpc_gpc{_i}_reconfig", 1, 392 + 8 * _i, 8, "shaders",
        TPC_RECONFIG_REGS[_i], None,
    )

# ---- Column Fuse Target Map -----------------------------------------------
@dataclass(frozen=True)
class ColumnTarget:
    name: str
    description: str
    pri_row: int
    red_row: int
    burn_bit: int
    opt_reg: int | None
    opt_expected: int | None
    # Guard bit on same PRI/RED row: (bit_index, required_val, reason)
    guard_bit: tuple[int, int, str] | None = None
    # Cross-row guard: (row_pair, bit_index, required_val, reason)
    cross_guard: tuple[tuple[int, int], int, int, str] | None = None
    # Optional target that must be already set or co-selected
    requires_target: str | None = None
    opt_in_only: bool = False


COLUMN_TARGETS: dict[str, ColumnTarget] = {
    "ecc": ColumnTarget(
        name="ecc",
        description="OPT_ECC_EN (native HBM2/HBM2e DRAM + SRAM ECC capability)",
        pri_row=6,
        red_row=7,
        burn_bit=28,
        opt_reg=0x820228,
        opt_expected=1,
        guard_bit=(
            29,
            0,
            "OPT_ECC_EN_CONTROL (rows 6/7 bit 29) is 1 - die is (1,1) ECC-locked permanently",
        ),
    ),
    "row_remap": ColumnTarget(
        name="row_remap",
        description="OPT_ROW_REMAPPER_EN (native HBM spare-row remapper; 8 spare rows/bank)",
        pri_row=48,
        red_row=49,
        burn_bit=5,
        opt_reg=0x82102C,
        opt_expected=1,
        # CRITICAL: Never burn irreversible OPT_ROW_REMAPPER_EN on a (1,1) ECC-locked die
        # (triggers GSP Booter error 0x57 on runtime ECC recipes).
        cross_guard=(
            (6, 7),
            29,
            0,
            "Die is (1,1) ECC-locked (rows 6/7 bit 29 = 1) - refusing irreversible OPT_ROW_REMAPPER_EN (causes Booter 0x57)",
        ),
        requires_target="ecc",
    ),
    "fp64": ColumnTarget(
        name="fp64",
        description="OPT_SM_SPEED_SELECT_DP_CONTROL undo (clears OPT_SM_SPEED_SELECT_DP -> 0 for full-rate FP64)",
        pri_row=6,
        red_row=7,
        burn_bit=27,
        opt_reg=0x820224,
        opt_expected=0,
        guard_bit=(26, 1, "OPT_SM_SPEED_SELECT_DP (rows 6/7 bit 26) is 0 - undo bit 27 not applicable"),
    ),
}

# Default 10 GB column targets (strictly matches CiMP 8 GB core allow-list: ecc, row_remap, fp64 only).
DEFAULT_COLUMN_TARGETS: tuple[str, ...] = ("ecc", "row_remap", "fp64")

# Strict static allow-list of permitted OTP column (row, bit) targets (matches CiMP 8 GB core exactly).
ALLOWED_COLUMN_ROW_BITS: frozenset[tuple[int, int]] = frozenset({
    (6, 28), (7, 28),    # ecc: OPT_ECC_EN
    (48, 5), (49, 5),    # row_remap: OPT_ROW_REMAPPER_EN
    (6, 27), (7, 27),    # fp64: OPT_SM_SPEED_SELECT_DP_CONTROL
})

# Strict target DEVID / subsystem allow-lists for 10 GB -> A100-40GB conversions.
ALLOWED_10G_TARGET_DEVIDS: frozenset[int] = frozenset((0x20F1,))
A100_40G_SUBSYS_ALLOWLIST: frozenset[int] = frozenset((0x145F,))

# Proven single-row RIR DSOV word (PRI 0x0015 low half + RED 0x0095 high half in RIR row 0).
RIR_DSOV_COMBINED_ROW0: int = (RIR_DSOV_RED_RECORD << 16) | RIR_DSOV_PRI_RECORD  # 0x00950015

# Match ffmacro.py write timeout discipline (10 s for CMD_WRITE).
PROGRAM_TIMEOUT_S: float = 10.0

# Hard-denied column rows / bits that must NEVER be targeted by column burns (matches 8 GB core: 0, 1, 16..47).
DENY_COLUMN_ROWS = frozenset((0, 1, *range(16, 48)))
DENY_COLUMN_ROW_BITS = frozenset(((6, 29), (7, 29)))

# Pre-flight expectations for armed burn-ready main-array FF / column writes (matches ffmacro.py).
BURN_PREFLIGHT: tuple[tuple[str, int, int], ...] = (
    ("DSOV (gate open)", REG_DSOV, 0x00000000),
    ("CRC_STATUS", REG_CRC_STATUS, 0x00000055),
    ("DEBUGCTRL (RWL=0)", REG_DEBUGCTRL, 0x00000000),
    ("DIS_PROGRAM", REG_DIS_PROGRAM, 0x00000000),
    ("EN_PROGRAM", REG_EN_PROGRAM, 0x00000001),
    ("EN_SW_OVERRIDE", REG_EN_SW_OVERRIDE, 0x00000001),
    ("WR_SECURE", REG_WR_SECURE, 0x00000000),
    ("FUSEWDATA_PLM", REG_FUSEWDATA_PLM, 0xFFFFFFFF),
    ("SBFE", REG_SBFE, 0x00000000),
)
