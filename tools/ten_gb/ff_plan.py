"""Stage 3a: Strictly defect-preserving GA100 FF planner & independent simulator verifier.

Builds on our 14-card Kahuna/Vulcan-proven kahuna_ff_tool.py and incorporates
critical silicon safety fixes:
  1. SAFE BURN ORDER: Shader TPCs/PES/reconfig BEFORE C1/block 8 (GPC_DISABLE);
     Memory FBIO/FBPA/ROP_L2 BEFORE C1/block 19 (FBP_DISABLE); PCIe & SM-speed
     next; optional DEVIDA/DEVIDB LAST. Every prefix of the burn is bootable.
  2. OPT_SYS_PIPE_DISABLE (MIG) GPC 0 silicon rule: targets OPT_SYS_PIPE_DEFECTIVE
     & 0xFF directly (NEVER ORing GPC_DISABLE; hard-refuses disabling SYS_PIPE 0
     unless bit 0 is defective).
  3. Opt-in NVDEC / NVJPG+OFA media unlock with explicit keep-off masks.
  4. Opt-in 48 GiB / FBP atomic crossbar pair swap (enforcing {0,3},{1,4},{2,5},
     {6,11},{7,8},{9,10} and 2-bit pair expansion across FBIO/FBPA/ROP_L2).
  5. Opt-in A100 PCIe rebrand (0x20F1 for 10GB -> A100 40GB PCIe; 0x20B5 for
     8GB -> A100 80GB PCIe), requiring SM-speed unlocked and >=12 blank rows.
  6. Independent simulator verification: replays pre-rows + planned records and
     verifies every target, zero foreign-bit mutations, zero bit-5 words, and
     row reserve below IFF_WINDOW_LO.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import constants as C
from .intake import popcount

PCIE_FIELDS_MINIMAL: tuple[str, ...] = (
    "disable_gen3_speed",
    "pcie_magic_gen4_dis",
    "pcie_boot_gen23_dis",
    "pcie_boot_gen3_dis",
)

PCIE_FIELDS_FULL_GEN4: tuple[str, ...] = (
    "disable_gen3_speed",
    "pcie_magic_gen4_b19",
    "pcie_magic_gen4_b22",
    "pcie_magic_gen4_dis",
    "pcie_magic_gen4_b26",
    "pcie_magic_gen4_b28",
    "pcie_boot_gen23_dis",
    "pcie_boot_gen3_dis",
)

PCIE_FIELDS: tuple[str, ...] = PCIE_FIELDS_FULL_GEN4


@dataclass(frozen=True)
class FFPlanOptions:
    exclude_gpcs: tuple[int, ...] = ()
    exclude_tpcs: tuple[tuple[int, int], ...] = ()
    include_shaders: bool = True
    include_pcie: bool = True
    full_gen4_magic_d: bool = False  # False = safe ALLSPARK bit-25 only (MAGIC_D=0x14680000); True = opt-in A100-exact 5-bit 0x00200000
    include_smspeed: bool = True
    include_nvlink: bool = False
    include_mig_sys_pipe: bool = False
    keep_off_sys_pipe: int = 0
    include_nvdec: bool = False
    keep_off_nvdec: int = 0
    include_nvjpg_ofa: bool = False
    keep_off_nvjpg_ofa: int = 0
    # Optional explicit FBP target mask (e.g. 0x000 for 48 GiB, or 0x600 for Kahuna 1a swap)
    fbp_target_mask: int | None = None
    allow_unmask_defective_fbp: bool = False
    # Optional A100 PCIe rebrand: None | "a100-40g" (0x20F1) | "a100-80g" (0x20B5)
    rebrand: str | None = None
    also_burn_devidb: bool = False
    # Allow skipping block-existence check ONLY on reconfig blocks that read 0 in live OPT
    require_existing_blocks: bool = True
    tpc_exclude_only: bool = False
    disable_only: bool = False


def encode_ff(chain: int, offset: int, data: int) -> int:
    word = ((data & 0xFFFF) << 16) | ((offset & 0x3FF) << 6) | (chain & 0x1F)
    if (word >> 5) & 1:
        raise RuntimeError(f"Internal error: bit 5 (IFF) set on FF word 0x{word:08X}")
    return word


def replay_ff(rows: dict[int, int], *, iff_lo: int = C.IFF_WINDOW_LO_DEFAULT) -> dict[int, dict[int, int]]:
    """Last-write-wins replay of FF records from row 222 up to iff_lo."""
    blocks: dict[int, dict[int, int]] = {}
    for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
        w = rows.get(r, 0)
        if w == 0 or w == 0xFFFFFFFF:
            continue
        if (w >> 5) & 1:
            # Bit 5 terminates the FF pool in silicon!
            break
        chain = w & 0x1F
        if chain in (0, 31):
            continue
        blocks.setdefault(chain, {})[(w >> 6) & 0x3FF] = (w >> 16) & 0xFFFF
    return blocks


def owner_rows(rows: dict[int, int], *, iff_lo: int = C.IFF_WINDOW_LO_DEFAULT) -> dict[tuple[int, int], int]:
    """Highest FF row currently owning each (chain, offset)."""
    own: dict[tuple[int, int], int] = {}
    for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
        w = rows.get(r, 0)
        if w == 0 or w == 0xFFFFFFFF:
            continue
        if (w >> 5) & 1:
            break
        chain = w & 0x1F
        if chain in (0, 31):
            continue
        own[(chain, (w >> 6) & 0x3FF)] = r
    return own


def get_field(blocks: dict[int, dict[int, int]], field_name: str) -> int:
    f = C.FF_FIELDS[field_name]
    cb = blocks.get(f.chain, {})
    v = 0
    for i in range(f.width):
        b = f.bit + i
        v |= ((cb.get(b // 16, 0) >> (b % 16)) & 1) << i
    return v


def first_free_row(rows: dict[int, int], *, iff_lo: int = C.IFF_WINDOW_LO_DEFAULT) -> int:
    used = [r for r in range(C.FF_FIRST_RECORD_ROW, iff_lo) if rows.get(r, 0) != 0]
    row = (max(used) + 1) if used else C.FF_FIRST_RECORD_ROW
    if row >= iff_lo:
        raise RuntimeError(f"No free FF rows below IFF window 0x{iff_lo:03X}")
    return row


def expand_fbp_pair_mask(fbp_mask: int) -> int:
    """Expand 12-bit FBP disable mask into 24-bit FBIO/FBPA/ROP_L2 mask (2 bits per FBP)."""
    out = 0
    for f in range(12):
        if (fbp_mask >> f) & 1:
            out |= 0x3 << (2 * f)
    return out


def extract_raw_fuse_fbp_defective(rows: dict[int, int]) -> int:
    """Extract factory-burned 12-bit FBP_DEFECTIVE mask directly from OTP fuse rows 26/27 bits [27:16].

    Prevents volatile OPT_FBP_DEFECTIVE zeroing (e.g. post-SW-IFF with factory EN_SW/IFF_RECORD)
    from hiding factory-defective FBPs during 48 GiB planning or burning.
    """
    r26 = rows.get(26, 0) & 0xFFFFFFFF
    r27 = rows.get(27, 0) & 0xFFFFFFFF
    return ((r26 | r27) >> 16) & 0xFFF


def validate_atomic_fbp_mask(fbp_mask: int) -> None:
    """Enforce GA100 Atomic FBP Crossbar Pairing Law ({0,3},{1,4},{2,5},{6,11},{7,8},{9,10})."""
    if fbp_mask < 0 or fbp_mask > 0xFFF:
        raise ValueError(f"FBP mask 0x{fbp_mask:X} out of 12-bit range")
    for a, b in C.ATOMIC_FBP_PAIRS:
        ba = (fbp_mask >> a) & 1
        bb = (fbp_mask >> b) & 1
        if ba != bb:
            raise ValueError(
                f"FBP mask 0x{fbp_mask:03X} violates GA100 Atomic Crossbar Pairing Law: "
                f"pair {{{a},{b}}} has bit {a}={ba}, bit {b}={bb} (FWSEC traps at PC 0x3163!)"
            )
    if fbp_mask == 0xFFF:
        raise ValueError("Refusing to disable all 12 FBPs")


def compute_ff_targets(
    rows: dict[int, int],
    defmasks: dict[str, int],
    opts: FFPlanOptions,
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
) -> dict[str, int]:
    """Compute strictly defect-preserving FF field targets."""
    blocks = replay_ff(rows, iff_lo=iff_lo)
    targets: dict[str, int] = {}

    if opts.disable_only:
        # Pure disable-direction plan (step 1 of a mixed-direction split):
        # ONLY sets new disable bits on GPC/TPC/PES and/or FBP/FBIO/FBPA/ROP_L2; never clears any disable bit
        # and never bundles enables (rebrand, PCIe, SM-speed, NVLink, media).
        if opts.rebrand is not None:
            raise ValueError("REFUSED: --disable-only cannot be combined with rebrand (run rebrand in step 2 after cold verify)")
        cur_gpc = get_field(blocks, "gpc_disable") & 0xFF
        cur_pes = get_field(blocks, "pes_disable") & 0xFFFFFF
        excl_gpc_mask = 0
        for g in opts.exclude_gpcs:
            if not (0 <= g <= 7):
                raise ValueError(f"Invalid GPC index {g}; must be 0..7")
            excl_gpc_mask |= 1 << g
        tpc_excl_d = [0] * 8
        for g, t in opts.exclude_tpcs:
            if not (0 <= g <= 7 and 0 <= t <= 7):
                raise ValueError(f"Invalid GPC:TPC ({g}, {t}); must be 0..7")
            tpc_excl_d[g] |= 1 << t

        new_gpc = (cur_gpc | excl_gpc_mask | (defmasks.get("gpc_disable", 0) & 0xFF)) & 0xFF
        new_pes = cur_pes
        for i in range(8):
            cur_tpc = get_field(blocks, f"tpc_gpc{i}_disable") & 0xFF
            tpc_def = defmasks.get(f"tpc_gpc{i}_disable", 0) & 0xFF
            pes_slice = 0x7 << (3 * i)
            if (excl_gpc_mask >> i) & 1:
                tgt_tpc = 0xFF
                new_pes |= pes_slice
            else:
                tgt_tpc = (cur_tpc | tpc_def | tpc_excl_d[i]) & 0xFF
                for p_idx, p_tpcs in enumerate(((0, 1, 2), (3, 4, 5), (6, 7))):
                    if all(((tgt_tpc >> t_i) & 1) for t_i in p_tpcs):
                        new_pes |= 1 << (i * 3 + p_idx)
                if tgt_tpc == 0xFF and not ((new_gpc >> i) & 1):
                    new_gpc |= 1 << i
                    new_pes |= pes_slice
            if tgt_tpc != cur_tpc:
                targets[f"tpc_gpc{i}_disable"] = tgt_tpc
        if new_gpc == 0xFF:
            raise RuntimeError("Illegal geometry: all 8 GPCs disabled")
        if new_gpc != cur_gpc:
            targets["gpc_disable"] = new_gpc
        if new_pes != cur_pes:
            targets["pes_disable"] = new_pes

        if opts.fbp_target_mask is not None:
            validate_atomic_fbp_mask(opts.fbp_target_mask)
            cur_fbp = get_field(blocks, "fbp_disable") & 0xFFF
            fbp_def = defmasks.get("fbp_disable", 0) & 0xFFF
            if (opts.fbp_target_mask & fbp_def) != fbp_def:
                raise RuntimeError(
                    f"SAFETY ABORT: fbp_target_mask=0x{opts.fbp_target_mask:03X} would unmask factory-defective FBPs "
                    f"in OPT_FBP_DEFECTIVE=0x{fbp_def:03X}"
                )
            new_fbp = (cur_fbp | opts.fbp_target_mask | fbp_def) & 0xFFF
            validate_atomic_fbp_mask(new_fbp)
            if new_fbp != cur_fbp:
                pair24 = expand_fbp_pair_mask(new_fbp)
                targets["fbp_disable"] = new_fbp
                targets["fbio_disable"] = (get_field(blocks, "fbio_disable") | pair24) & 0xFFFFFF
                targets["fbpa_disable"] = (get_field(blocks, "fbpa_disable") | pair24) & 0xFFFFFF
                targets["rop_l2_disable"] = (get_field(blocks, "rop_l2_disable") | pair24) & 0xFFFFFF
        return targets

    if opts.tpc_exclude_only:
        # True TPC-only remediation: preserve current GPC/TPC/reconfig state and ONLY mask out
        # the explicitly requested exclude_tpcs (emits 1-2 FF rows instead of a full 11-row shader re-plan).
        cur_gpc = get_field(blocks, "gpc_disable") & 0xFF
        cur_pes = get_field(blocks, "pes_disable") & 0xFFFFFF
        excl_by_gpc: dict[int, int] = {}
        for g_idx, t_idx in opts.exclude_tpcs:
            if not (0 <= g_idx <= 7 and 0 <= t_idx <= 7):
                raise ValueError(f"exclude_tpcs out of range: ({g_idx}, {t_idx})")
            excl_by_gpc[g_idx] = excl_by_gpc.get(g_idx, 0) | (1 << t_idx)
        new_gpc = cur_gpc
        new_pes = cur_pes
        for g_idx, add_mask in sorted(excl_by_gpc.items()):
            cur_tpc = get_field(blocks, f"tpc_gpc{g_idx}_disable") & 0xFF
            tpc_def = defmasks.get(f"tpc_gpc{g_idx}_disable", 0) & 0xFF
            new_tpc = (cur_tpc | add_mask | tpc_def) & 0xFF
            if new_tpc != cur_tpc:
                targets[f"tpc_gpc{g_idx}_disable"] = new_tpc
            if new_tpc == 0xFF:
                new_gpc |= 1 << g_idx
            for p_idx, p_tpcs in enumerate(((0, 1, 2), (3, 4, 5), (6, 7))):
                if all(((new_tpc >> t_i) & 1) for t_i in p_tpcs):
                    new_pes |= 1 << (g_idx * 3 + p_idx)
        if new_gpc == 0xFF:
            raise RuntimeError("Illegal geometry: all 8 GPCs disabled")
        if new_gpc != cur_gpc:
            targets["gpc_disable"] = new_gpc
        if new_pes != cur_pes:
            targets["pes_disable"] = new_pes
    elif not opts.include_shaders and (opts.exclude_gpcs or opts.exclude_tpcs):
        raise ValueError(
            "REFUSED: --exclude-gpc / --exclude-tpc cannot be combined with --no-shaders "
            "(use --disable-only for a pure disable pass or remove --no-shaders)."
        )
    elif opts.include_shaders:
        for g in opts.exclude_gpcs:
            if not (0 <= g <= 7):
                raise ValueError(f"Invalid GPC index {g}; must be 0..7")
        tpc_excl = [0] * 8
        for g, t in opts.exclude_tpcs:
            if not (0 <= g <= 7 and 0 <= t <= 7):
                raise ValueError(f"Invalid GPC:TPC ({g}, {t}); must be 0..7")
            tpc_excl[g] |= 1 << t

        excl_mask = 0
        for g in opts.exclude_gpcs:
            excl_mask |= 1 << g

        gpc_def = defmasks.get("gpc_disable", 0) & 0xFF
        target_gpc = gpc_def | excl_mask
        cur_pes = get_field(blocks, "pes_disable")
        def_pes = defmasks.get("pes_disable", 0) & 0xFFFFFF
        target_pes = 0
        targets["gpc_disable"] = target_gpc

        for i in range(8):
            pes_shift = 3 * i
            pes_slice = 0x7 << pes_shift
            tpc_field = f"tpc_gpc{i}_disable"
            rec_field = f"tpc_gpc{i}_reconfig"
            cur_tpc = get_field(blocks, tpc_field)
            def_tpc = defmasks.get(tpc_field, 0) & 0xFF

            if (target_gpc >> i) & 1:
                if (excl_mask >> i) & 1:
                    targets[tpc_field] = 0xFF
                    target_pes |= pes_slice
                else:
                    # Hardware-defective GPC: NEVER clear disabled TPCs or PES inside it
                    targets[tpc_field] = cur_tpc | def_tpc | tpc_excl[i]
                    target_pes |= (cur_pes | def_pes) & pes_slice
            else:
                tgt_tpc = def_tpc | tpc_excl[i]
                if tgt_tpc == 0xFF:
                    raise RuntimeError(
                        f"Illegal geometry: active GPC{i} has all 8 TPCs disabled (0xFF); "
                        f"exclude whole GPC{i} instead"
                    )
                targets[tpc_field] = tgt_tpc
                target_pes |= def_pes & pes_slice
                targets[rec_field] = 0

        targets["pes_disable"] = target_pes
        if target_gpc == 0xFF:
            raise RuntimeError("Illegal geometry: all 8 GPCs disabled")

    if opts.include_pcie:
        pcie_fields = PCIE_FIELDS_FULL_GEN4 if opts.full_gen4_magic_d else PCIE_FIELDS_MINIMAL
        for f in pcie_fields:
            targets[f] = 0

    if opts.include_smspeed:
        targets["sm_speed"] = 0

    if opts.include_nvlink:
        targets["nvlink_disable"] = defmasks.get("nvlink_disable", 0) & 0x7

    if opts.include_mig_sys_pipe:
        # CRITICAL GPC0 SILICON RULE (darkmaniac7 docs/FUSES.md):
        # Target OPT_SYS_PIPE_DEFECTIVE directly; NEVER OR GPC_DISABLE!
        # Primary SYS_PIPE 0 (bit 0) is required for GA100 GFW init.
        sp_def = defmasks.get("sys_pipe_disable", 0) & 0xFF
        sp_keep = opts.keep_off_sys_pipe & 0xFF
        sp_tgt = sp_def | sp_keep
        if (sp_tgt & 1) != 0:
            raise RuntimeError(
                f"OPT_SYS_PIPE target=0x{sp_tgt:02X} (def=0x{sp_def:02X}, keep_off=0x{sp_keep:02X}) "
                "would disable primary SYS_PIPE 0 - aborting MIG plan"
            )
        targets["sys_pipe_disable"] = sp_tgt

    if opts.include_nvdec:
        if not (0 <= opts.keep_off_nvdec <= 0x1F):
            raise ValueError(f"keep_off_nvdec must be 0..31, got {opts.keep_off_nvdec}")
        targets["nvdec_disable"] = opts.keep_off_nvdec & 0x1F

    if opts.include_nvjpg_ofa:
        if opts.keep_off_nvjpg_ofa not in (0, 1):
            raise ValueError(f"keep_off_nvjpg_ofa must be 0 or 1, got {opts.keep_off_nvjpg_ofa}")
        targets["nvjpg_ofa_bit146"] = opts.keep_off_nvjpg_ofa
        targets["nvjpg_ofa_bit371"] = opts.keep_off_nvjpg_ofa

    if opts.allow_unmask_defective_fbp:
        raise RuntimeError(
            "REFUSED: unmasking factory-defective FBPs (allow_unmask_defective_fbp) is disabled in this build; "
            "48 GiB is only permitted on clean dies with OPT_FBP_DEFECTIVE == 0x000"
        )

    if opts.fbp_target_mask is not None:
        validate_atomic_fbp_mask(opts.fbp_target_mask)
        fbp_def = defmasks.get("fbp_disable", 0) & 0xFFF
        if (opts.fbp_target_mask & fbp_def) != fbp_def:
            raise RuntimeError(
                f"SAFETY ABORT: fbp_target_mask=0x{opts.fbp_target_mask:03X} would unmask factory-defective FBPs "
                f"in OPT_FBP_DEFECTIVE=0x{fbp_def:03X} (unmasking defective FBPs is disabled)"
            )
        pair24 = expand_fbp_pair_mask(opts.fbp_target_mask)
        targets["fbp_disable"] = opts.fbp_target_mask
        targets["fbio_disable"] = pair24
        targets["fbpa_disable"] = pair24
        targets["rop_l2_disable"] = pair24

    if opts.rebrand is not None:
        if opts.rebrand != "a100-40g":
            raise ValueError(
                f"REFUSED rebrand target {opts.rebrand!r} on 10 GB CMP 170HX: "
                "only 'a100-40g' (0x20F1) is allow-listed (0x20B5 / a100-80g is forbidden on 10 GB cards)"
            )
        dev_a, dev_b = 0x20F1, 0x20F1
        cur_sm_speed = get_field(blocks, "sm_speed")
        if not opts.include_smspeed and cur_sm_speed != 0:
            raise RuntimeError(
                "SAFETY ABORT: A100 VBIOS requires SM-speed unlocked (C2/O78+O79 == 0) before DEVID rebrand"
            )
        targets["devida"] = dev_a
        # A100-PCIE-40GB ROM (92.00.90.00.08) writes NV_PGC6_SCI_STRAP_OVERRIDE (0x118FB8)=0x00040000
        # (DEVID_SEL=1), switching XVE_ID to OPT_PCIE_DEVIDB at every boot! Burning DEVIDB=0x20F1 is
        # therefore MANDATORY on a100-40g (otherwise FWSEC rejects factory DEVIDB=0x20C2 with error 0x4C).
        targets["devidb"] = dev_b

    # Strict defect-preservation invariant checks (ZERO exemptions: every defective mask stays disabled).
    for field_name, tgt in targets.items():
        ff = C.FF_FIELDS[field_name]
        if ff.defective_reg is None:
            continue
        dfc = defmasks.get(field_name, 0) & ((1 << ff.width) - 1)
        if (tgt & dfc) != dfc:
            raise RuntimeError(
                f"SAFETY ABORT: {field_name} target 0x{tgt:X} would enable defective bit(s) in 0x{dfc:X}"
            )
    if "gpc_disable" in targets:
        for i in range(8):
            eff_tpc = targets.get(f"tpc_gpc{i}_disable", get_field(blocks, f"tpc_gpc{i}_disable") & 0xFF)
            if not ((targets["gpc_disable"] >> i) & 1) and eff_tpc == 0xFF:
                raise RuntimeError(f"SAFETY ABORT: active GPC{i} has 0 enabled TPCs")
    if "sys_pipe_disable" in targets and (targets["sys_pipe_disable"] & 1) != 0:
        raise RuntimeError("SAFETY ABORT: SYS_PIPE 0 cannot be disabled")

    return targets


BURN_PHASE_ORDER: dict[str, int] = {
    "pre_column": 0,
    "post_column_red": 1,
    "identity_last": 2,
}


def _record_mutates_field(old: int, new: int, chain: int, offset: int, field_name: str) -> bool:
    """Return True if (old ^ new) changes any bit owned by field_name in (chain, offset)."""
    ff = C.FF_FIELDS.get(field_name)
    if ff is None or ff.chain != chain:
        return False
    fmask = 0
    for i in range(ff.width):
        b = ff.bit + i
        if b // 16 == offset:
            fmask |= 1 << (b % 16)
    return bool((old ^ new) & fmask)


def classify_ff_burn_phase(chain: int, offset: int, *, old: int = 0, new: int = 0, fields: list[str] | None = None) -> str:
    """Classify an FF block into CiMP's strict multi-phase burn sequence.

    Execution order in burn.py:
      1. pre_column       - Green/Yellow FF (shaders, memory, PCIe, media/nvlink/mig)
      2. [column fuses]   - OPT_ECC_EN before OPT_ROW_REMAPPER_EN, plus poison/fp64
      3. post_column_red  - Red FF (SM-speed C2/O78, C2/O79)
      4. identity_last    - DEVIDA / DEVIDB (C2/O37, C2/O38, and C2/O39 if devidb bit changed) DEAD LAST!
    """
    if chain == 2:
        if offset in (37, 38):
            return "identity_last"
        if offset == 39:
            if _record_mutates_field(old, new, chain, offset, "devidb"):
                return "identity_last"
            return "pre_column"
        if offset in (78, 79):
            return "post_column_red"
        return "pre_column"
    return "pre_column"


def _block_burn_priority(
    chain: int,
    offset: int,
    burn_phase: str = "pre_column",
    *,
    disabling_gpc: bool = False,
    disabling_fbp: bool = False,
    fields: list[str] | tuple[str, ...] = (),
) -> tuple[int, int, int, int]:
    """Safe burn order so every interrupted prefix remains a bootable GPU!

    Handles shared block C1/8 carefully: bits 0..2 belong to fbpa_disable while bits 3..10
    belong to gpc_disable. When C1/8 mutates ONLY fbpa_disable (e.g. 48->40 GiB rollback),
    it is ranked as a memory child block (AFTER FBP_DISABLE C1/19 on disable, BEFORE on enable).
    """
    phase_rank = BURN_PHASE_ORDER.get(burn_phase, 0)
    if burn_phase == "identity_last":
        return (phase_rank, 90, chain, offset)
    if burn_phase == "post_column_red":
        return (phase_rank, 75, chain, offset)
    if chain == 1:
        is_c1_8_mem_only = (
            offset == 8 and bool(fields) and ("fbpa_disable" in fields) and ("gpc_disable" not in fields)
        )
        if offset == 8 and not is_c1_8_mem_only:
            # Handle all 4 (disabling_gpc, disabling_fbp) combos cleanly when C1/8 mutates gpc_disable
            if not disabling_gpc and not disabling_fbp:
                r = 20
            elif disabling_gpc and not disabling_fbp:
                r = 10
            elif not disabling_gpc and disabling_fbp:
                r = 20
            else:
                r = 20
            return (phase_rank, r, chain, offset)
        if offset in range(11, 18) or offset in range(24, 29):
            if not disabling_gpc:
                r = 10
            elif not disabling_fbp:
                r = 20
            else:
                r = 30
            return (phase_rank, r, chain, offset)
        if offset == 19:
            if not disabling_fbp:
                r = 40
            elif not disabling_gpc:
                r = 15
            else:
                r = 10
            return (phase_rank, r, chain, offset)
        if offset in (5, 6, 7, 20, 21) or is_c1_8_mem_only:
            if not disabling_fbp:
                r = 30
            else:
                r = 40
            return (phase_rank, r, chain, offset)
        return (phase_rank, 50, chain, offset)
    if chain == 2:
        return (phase_rank, 60, chain, offset)
    return (phase_rank, 70, chain, offset)


def build_ff_plan(
    rows: dict[int, int],
    targets: dict[str, int],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
    require_existing_blocks: bool = True,
    excl_hint: str = "",
) -> list[dict[str, Any]]:
    """Compute minimal safe-ordered FF records overlaying targets onto replayed blocks."""
    blocks = replay_ff(rows, iff_lo=iff_lo)
    own = owner_rows(rows, iff_lo=iff_lo)
    pending = {c: dict(b) for c, b in blocks.items()}
    touched_by: dict[tuple[int, int], set[str]] = {}

    for field_name, tgt in targets.items():
        ff = C.FF_FIELDS[field_name]
        for i in range(ff.width):
            b = ff.bit + i
            off = b // 16
            cur = pending.setdefault(ff.chain, {}).get(off, 0)
            bitval = (tgt >> i) & 1
            pending[ff.chain][off] = (cur & ~(1 << (b % 16))) | (bitval << (b % 16))
            touched_by.setdefault((ff.chain, off), set()).add(field_name)

    raw_records: list[dict[str, Any]] = []
    for chain, cmap in pending.items():
        for off, new in cmap.items():
            had_factory = off in blocks.get(chain, {})
            old = blocks.get(chain, {}).get(off, 0)
            if new == old:
                continue
            fields_chk = sorted(touched_by.get((chain, off), set()))
            if require_existing_blocks and not had_factory and not all(f.endswith("_reconfig") for f in fields_chk):
                raise RuntimeError(
                    f"Block C{chain}/0x{off:03X} (mutated by {fields_chk}) has no factory FF record - "
                    "refusing to assume 0 for unknown foreign bits"
                )
            fields = sorted(touched_by.get((chain, off), set()))
            target_mask = 0
            for fname in fields:
                ff = C.FF_FIELDS[fname]
                for i in range(ff.width):
                    b = ff.bit + i
                    if b // 16 == off:
                        target_mask |= 1 << (b % 16)
            foreign_mask = (~target_mask) & 0xFFFF
            if (old ^ new) & foreign_mask:
                raise RuntimeError(
                    f"INTERNAL ERROR: {fields} C{chain}/0x{off:03X} mutates non-target bits "
                    f"(old=0x{old:04X} new=0x{new:04X} foreign_mask=0x{foreign_mask:04X})"
                )
            rec_word = encode_ff(chain, off, new)
            changed_fields = [f for f in fields if _record_mutates_field(old, new, chain, off, f)]
            bphase = classify_ff_burn_phase(chain, off, old=old, new=new, fields=changed_fields)
            raw_records.append({
                "chain": chain,
                "offset": off,
                "old": old,
                "new": new,
                "record": rec_word,
                "supersedes": own.get((chain, off)),
                "fields": changed_fields or fields,
                "all_touched_fields": fields,
                "burn_phase": bphase,
                "preserved": old & foreign_mask,
                "foreign_mask": foreign_mask,
            })

    # Sort into CiMP strict multi-phase silicon burn order!
    cur_gpc_val = get_field(blocks, "gpc_disable")
    tgt_gpc_val = targets.get("gpc_disable", cur_gpc_val)
    enabling_gpc = bool((cur_gpc_val & ~tgt_gpc_val) != 0)
    disabling_gpc = bool((tgt_gpc_val & ~cur_gpc_val) != 0)
    if enabling_gpc and disabling_gpc:
        hint_s = f" {excl_hint}" if excl_hint else " --exclude-gpc ..."
        raise ValueError(
            f"REFUSED mixed-direction GPC plan (gpc_disable 0x{cur_gpc_val:02X} -> 0x{tgt_gpc_val:02X} both enables "
            "and disables GPCs in one pass, which creates an unbootable 0-TPC active-GPC prefix). "
            f"Split into two steps: (1) `cimp 10g plan --disable-only{hint_s}` + burn + cold verify, "
            f"then (2) run `cimp 10g plan --pass 1{hint_s}` (exclusions are also saved by --disable-only) on the next boot."
        )
    cur_fbp_val = get_field(blocks, "fbp_disable")
    tgt_fbp_val = targets.get("fbp_disable", cur_fbp_val)
    enabling_fbp = bool((cur_fbp_val & ~tgt_fbp_val) != 0)
    disabling_fbp = bool((tgt_fbp_val & ~cur_fbp_val) != 0)
    if enabling_fbp and disabling_fbp:
        raise ValueError(
            f"REFUSED mixed-direction FBP plan (fbp_disable 0x{cur_fbp_val:03X} -> 0x{tgt_fbp_val:03X} both enables "
            "and disables FBPs in one pass, which creates an unsafe orphan-FBP prefix). "
            "Split into two steps: (1) `cimp 10g plan --disable-only --fbp-mask ...` + burn + cold verify, "
            "then (2) run the enable plan on the next boot."
        )
    raw_records.sort(
        key=lambda r: _block_burn_priority(
            r["chain"],
            r["offset"],
            r["burn_phase"],
            disabling_gpc=disabling_gpc,
            disabling_fbp=disabling_fbp,
            fields=r["fields"],
        )
    )

    row = first_free_row(rows, iff_lo=iff_lo)
    if row + len(raw_records) + C.FF_RESERVE_ROWS > iff_lo:
        raise RuntimeError(
            f"Plan ({len(raw_records)} rows starting at 0x{row:03X}) violates {C.FF_RESERVE_ROWS}-row "
            f"safety reserve below IFF window 0x{iff_lo:03X}"
        )
    for rec in raw_records:
        if rows.get(row, 0) != 0:
            raise RuntimeError(f"Planned row 0x{row:03X} is not blank (0x{rows[row]:08X})")
        rec["row"] = row
        row += 1
    return raw_records


def verify_ff_plan_simulation(
    rows: dict[int, int],
    records: list[dict[str, Any]],
    targets: dict[str, int],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
) -> list[str]:
    """Independent replay cross-check: simulates burning records and checks every invariant."""
    issues: list[str] = []
    # Check bit-5 termination doesn't already exist before planned rows
    for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
        w = rows.get(r, 0)
        if w not in (0, 0xFFFFFFFF) and ((w >> 5) & 1):
            issues.append(f"Existing FF pool has IFF bit-5 terminator at row 0x{r:03X} (0x{w:08X})")

    before_blocks = replay_ff(rows, iff_lo=iff_lo)
    cur_gpc_s = get_field(before_blocks, "gpc_disable")
    tgt_gpc_s = targets.get("gpc_disable", cur_gpc_s)
    enabling_gpc_s = bool((cur_gpc_s & ~tgt_gpc_s) != 0)
    disabling_gpc_s = bool((tgt_gpc_s & ~cur_gpc_s) != 0)
    if enabling_gpc_s and disabling_gpc_s:
        issues.append(f"Mixed-direction GPC plan (0x{cur_gpc_s:02X} -> 0x{tgt_gpc_s:02X}) refused: split disable and enable passes")
    cur_fbp_s = get_field(before_blocks, "fbp_disable")
    tgt_fbp_s = targets.get("fbp_disable", cur_fbp_s)
    enabling_fbp_s = bool((cur_fbp_s & ~tgt_fbp_s) != 0)
    disabling_fbp_s = bool((tgt_fbp_s & ~cur_fbp_s) != 0)
    if enabling_fbp_s and disabling_fbp_s:
        issues.append(f"Mixed-direction FBP plan (0x{cur_fbp_s:03X} -> 0x{tgt_fbp_s:03X}) refused: split disable and enable passes")

    def _prefix_hazards(blks: dict[tuple[int, int], int]) -> tuple[set[int], set[int]]:
        gpc_m = get_field(blks, "gpc_disable")
        bad_gpcs = {
            g for g in range(8)
            if not ((gpc_m >> g) & 1) and get_field(blks, f"tpc_gpc{g}_disable") == 0xFF
        }
        fbp_m = get_field(blks, "fbp_disable")
        fbio_m = get_field(blks, "fbio_disable")
        fbpa_m = get_field(blks, "fbpa_disable")
        l2_m = get_field(blks, "rop_l2_disable")
        bad_fbps = {
            f for f in range(12)
            if not ((fbp_m >> f) & 1) and (
                ((fbio_m >> (2 * f)) & 3) or ((fbpa_m >> (2 * f)) & 3) or ((l2_m >> (2 * f)) & 3)
            )
        }
        return bad_gpcs, bad_fbps

    pre_bad_gpcs, pre_bad_fbps = _prefix_hazards(before_blocks)

    sim = dict(rows)
    prev_row = -1
    prev_phase_rank = -1
    seen_c1_gpc = False
    seen_c1_tpc = False
    seen_c1_fbp = False
    seen_c1_mem_child = False
    seen_identity = False
    for rec in records:
        r = rec["row"]
        w = rec["record"]
        if r <= prev_row:
            issues.append(f"Row 0x{r:03X} not strictly ascending after 0x{prev_row:03X}")
        prev_row = r
        if not (C.FF_FIRST_RECORD_ROW <= r < iff_lo):
            issues.append(f"Row 0x{r:03X} outside safe FF window")
        if sim.get(r, 0) != 0:
            issues.append(f"Row 0x{r:03X} not blank (0x{sim[r]:08X})")
        if (w >> 5) & 1:
            issues.append(f"Row 0x{r:03X} record 0x{w:08X} has bit 5 set")
        if w != encode_ff(rec["chain"], rec["offset"], rec["new"]):
            issues.append(f"Row 0x{r:03X} word 0x{w:08X} encoding mismatch")
        # Direction-aware order safety assertions (handling shared C1/8 gpc_disable + fbpa_disable)
        ch_r = rec["chain"]
        off_r = rec["offset"]
        old_r = rec.get("old", 0)
        new_r = rec.get("new", 0)
        if ch_r == 1 and off_r == 8:
            mut_gpc = _record_mutates_field(old_r, new_r, 1, 8, "gpc_disable")
            mut_fbpa = _record_mutates_field(old_r, new_r, 1, 8, "fbpa_disable")
            if mut_gpc:
                seen_c1_gpc = True
                if disabling_gpc_s and seen_c1_tpc:
                    issues.append("Unsafe order: disabling GPC_DISABLE C1/0x008 placed AFTER TPC/PES block")
            if mut_fbpa:
                seen_c1_mem_child = True
                if not disabling_fbp_s and seen_c1_fbp:
                    issues.append("Unsafe order: enabling FBPA block C1/0x008 placed AFTER FBP_DISABLE C1/0x013")
        if ch_r == 1 and off_r in range(11, 18):
            seen_c1_tpc = True
            if not disabling_gpc_s and seen_c1_gpc:
                issues.append(f"Unsafe order: enabling TPC/PES block C1/0x{off_r:03X} placed AFTER GPC_DISABLE C1/0x008")
        if ch_r == 1 and off_r == 19:
            seen_c1_fbp = True
            if disabling_fbp_s and seen_c1_mem_child:
                issues.append("Unsafe order: disabling FBP_DISABLE C1/0x013 placed AFTER FBIO/FBPA/ROP_L2 block")
        if ch_r == 1 and off_r in (5, 6, 7, 20, 21):
            seen_c1_mem_child = True
            if not disabling_fbp_s and seen_c1_fbp:
                issues.append(f"Unsafe order: enabling FBIO/FBPA/ROP_L2 block C1/0x{off_r:03X} placed AFTER FBP_DISABLE C1/0x013")
        bphase = rec.get("burn_phase") or classify_ff_burn_phase(
            rec["chain"], rec["offset"], old=rec.get("old", 0), new=rec.get("new", 0), fields=rec.get("fields")
        )
        phase_rank = BURN_PHASE_ORDER.get(bphase, 0)
        if phase_rank < prev_phase_rank:
            issues.append(f"Unsafe phase order: row 0x{r:03X} ({bphase}) placed after a later burn phase")
        prev_phase_rank = phase_rank
        mutates_devid = (
            _record_mutates_field(rec.get("old", 0), rec.get("new", 0), rec["chain"], rec["offset"], "devida")
            or _record_mutates_field(rec.get("old", 0), rec.get("new", 0), rec["chain"], rec["offset"], "devidb")
        )
        if mutates_devid:
            if bphase != "identity_last":
                issues.append(f"Unsafe order: DEVID block C{rec['chain']}/0x{rec['offset']:03X} not in identity_last phase")
            seen_identity = True
        elif seen_identity:
            issues.append(f"Unsafe order: non-identity block C{rec['chain']}/0x{rec['offset']:03X} placed AFTER DEVIDA/DEVIDB")
        sim[r] = w
        mid_blks = replay_ff(sim, iff_lo=iff_lo)
        mid_bad_gpcs, mid_bad_fbps = _prefix_hazards(mid_blks)
        new_bad_g = sorted(mid_bad_gpcs - pre_bad_gpcs)
        new_bad_f = sorted(mid_bad_fbps - pre_bad_fbps)
        if new_bad_g:
            issues.append(f"Unsafe prefix after row 0x{r:03X}: active GPC(s) {new_bad_g} have 0 enabled TPCs")
        if new_bad_f:
            issues.append(f"Unsafe prefix after row 0x{r:03X}: enabled FBP(s) {new_bad_f} have disabled FBIO/FBPA/L2 children")

    after_blocks = replay_ff(sim, iff_lo=iff_lo)
    if (get_field(after_blocks, "gpc_disable") & 0xFF) == 0xFF:
        issues.append("Illegal geometry: all 8 GPCs disabled (gpc_disable=0xFF)")
    for field_name, exp in targets.items():
        got = get_field(after_blocks, field_name)
        if got != exp:
            issues.append(f"Simulation mismatch for {field_name}: got 0x{got:X}, expected 0x{exp:X}")
    return issues


def sm_count_from_masks(gpc_mask: int, tpc_masks: list[int]) -> tuple[int, int]:
    tpc = sum(8 - popcount(tpc_masks[i] & 0xFF) for i in range(8) if not ((gpc_mask >> i) & 1))
    return tpc, tpc * 2


def plan_from_intake(
    intake: dict[str, Any],
    opts: FFPlanOptions,
) -> dict[str, Any]:
    """Generate a full, independently verified FF plan directly from a saved 10 GB intake snapshot."""
    sku_id = int(intake.get("sku_id", 0), 0) if isinstance(intake.get("sku_id"), str) else int(intake.get("sku_id", 0))
    opt_devida_raw = (intake.get("opt_regs") or {}).get("devida")
    opt_devida = (int(opt_devida_raw, 0) if isinstance(opt_devida_raw, str) else int(opt_devida_raw)) if opt_devida_raw is not None else sku_id
    pci_dev_raw = intake.get("pci_device")
    pci_dev = (int(pci_dev_raw, 0) if isinstance(pci_dev_raw, str) else int(pci_dev_raw)) if pci_dev_raw is not None else sku_id
    for lbl, did in (("sku_id", sku_id), ("pci_device", pci_dev), ("opt_regs.devida", opt_devida)):
        if (did & 0xFFFF) not in (0x2082, 0x20F1):
            raise RuntimeError(
                f"REFUSED 10 GB FF plan for unsupported {lbl}=0x{did & 0xFFFF:04X} "
                "(only 10 GB CMP 170HX 0x2082 and A100-PCIE-40GB 0x20F1 are allowed)"
            )
    rows = {i: int(v, 16) for i, v in enumerate(intake["rows_512"])}
    iff_lo = int(intake.get("iff_lo", C.IFF_WINDOW_LO_DEFAULT))
    opt_regs = {k: int(v, 16) for k, v in intake["opt_regs"].items()}

    defmasks: dict[str, int] = {}
    for fname, ff in C.FF_FIELDS.items():
        if ff.defective_reg is not None:
            # Map register address back to intake opt_regs key
            def_key = next(k for k, a in C.OPT_REGS.items() if a == ff.defective_reg)
            defmasks[fname] = opt_regs[def_key] & ((1 << ff.width) - 1)
    # Cross-check raw OTP fuse rows 26/27 FBP_DEFECTIVE so zeroed volatile OPT regs can never unmask a dead FBP!
    raw_fbp_def = extract_raw_fuse_fbp_defective(rows)
    if raw_fbp_def:
        defmasks["fbp_disable"] = (defmasks.get("fbp_disable", 0) | raw_fbp_def) & 0xFFF
        raw_pair24 = expand_fbp_pair_mask(raw_fbp_def)
        for mf in ("fbio_disable", "fbpa_disable", "rop_l2_disable"):
            defmasks[mf] = (defmasks.get(mf, 0) | raw_pair24) & 0xFFFFFF

    targets = compute_ff_targets(rows, defmasks, opts, iff_lo=iff_lo)
    excl_parts: list[str] = []
    if opts.exclude_gpcs:
        excl_parts.append("--exclude-gpc " + ",".join(str(g) for g in sorted(set(opts.exclude_gpcs))))
    if opts.exclude_tpcs:
        excl_parts.append("--exclude-tpc " + ",".join(f"{g}:{t}" for g, t in sorted(set(opts.exclude_tpcs))))
    records = build_ff_plan(
        rows,
        targets,
        iff_lo=iff_lo,
        require_existing_blocks=opts.require_existing_blocks,
        excl_hint=" ".join(excl_parts),
    )
    sim_issues = verify_ff_plan_simulation(rows, records, targets, iff_lo=iff_lo) + verify_ff_plan_independent(rows, records, targets, iff_lo=iff_lo, defmasks=defmasks, sku_id=sku_id)
    if sim_issues:
        raise RuntimeError("FF plan failed independent simulator verification: " + "; ".join(sim_issues))

    blocks_before = replay_ff(rows, iff_lo=iff_lo)
    cur_gpc = get_field(blocks_before, "gpc_disable")
    cur_tpcs = [get_field(blocks_before, f"tpc_gpc{i}_disable") for i in range(8)]
    tgt_gpc = targets.get("gpc_disable", cur_gpc)
    tgt_tpcs = [targets.get(f"tpc_gpc{i}_disable", cur_tpcs[i]) for i in range(8)]
    tpc_now, sm_now = sm_count_from_masks(cur_gpc, cur_tpcs)
    tpc_tgt, sm_tgt = sm_count_from_masks(tgt_gpc, tgt_tpcs)

    return {
        "schema": "cmpctl-ff-plan-v2",
        "ecid": intake["ecid"],
        "ecid_hex24": intake["ecid_hex24"],
        "bdf": intake["bdf"],
        "sku_id": intake["sku_id"],
        "iff_lo": iff_lo,
        "options": {
            "exclude_gpcs": list(opts.exclude_gpcs),
            "exclude_tpcs": [list(p) for p in opts.exclude_tpcs],
            "include_shaders": opts.include_shaders,
            "include_pcie": opts.include_pcie,
            "full_gen4_magic_d": opts.full_gen4_magic_d,
            "include_smspeed": opts.include_smspeed,
            "include_nvlink": opts.include_nvlink,
            "include_mig_sys_pipe": opts.include_mig_sys_pipe,
            "keep_off_sys_pipe": opts.keep_off_sys_pipe,
            "allow_unmask_defective_fbp": opts.allow_unmask_defective_fbp,
            "include_nvdec": opts.include_nvdec,
            "keep_off_nvdec": opts.keep_off_nvdec,
            "include_nvjpg_ofa": opts.include_nvjpg_ofa,
            "keep_off_nvjpg_ofa": opts.keep_off_nvjpg_ofa,
            "fbp_target_mask": opts.fbp_target_mask,
            "rebrand": opts.rebrand,
            "also_burn_devidb": opts.also_burn_devidb,
            "tpc_exclude_only": opts.tpc_exclude_only,
            "disable_only": opts.disable_only,
        },
        "summary": {
            "sm_before": sm_now,
            "sm_after": sm_tgt,
            "tpc_before": tpc_now,
            "tpc_after": tpc_tgt,
            "fbp_before": f"0x{get_field(blocks_before, 'fbp_disable'):03X}",
            "fbp_after": f"0x{targets.get('fbp_disable', get_field(blocks_before, 'fbp_disable')):03X}",
            "devida_before": f"0x{get_field(blocks_before, 'devida'):04X}",
            "devida_after": f"0x{targets.get('devida', get_field(blocks_before, 'devida')):04X}",
            "record_count": len(records),
        },
        "targets": {k: f"0x{v:X}" for k, v in targets.items()},
        "records": records,
    }


def verify_ff_plan_independent(
    rows: dict[int, int],
    records: list[dict[str, Any]],
    targets: dict[str, int],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
    defmasks: dict[str, int] | None = None,
    sku_id: int | None = None,
) -> list[str]:
    """Standalone bit-level FF replay verifier (reuses NO encoder/replayer/field-table from ff_plan).

    Independently verifies:
      - SKU allow-list (0x2082 / 0x20F1) and target DEVIDA/DEVIDB allow-list (0x20F1 only);
      - strict defect preservation (including raw OTP rows 26/27 FBP_DEFECTIVE cross-check);
      - ascending blank rows inside [first_free, iff_lo - FF_RESERVE_ROWS), bit-5 clear;
      - phase monotonicity (pre_column -> post_column_red -> identity_last) and DEVID dead last;
      - NO mixed-direction GPC or FBP plans, plus row-by-row prefix replay proving zero 0-TPC active
        GPCs and zero enabled FBPs with disabled FBIO/FBPA/ROP_L2 children at every intermediate step;
      - C2/39 bit 1 (disable_gen2_speed) never mutated and zero foreign bit changes.
    """
    # Standalone GA100 FF coordinate map (chain, start_bit, width, has_defect_mask)
    _IND_COORDS: dict[str, tuple[int, int, int, bool]] = {
        "fbio_disable": (1, 83, 24, True),
        "fbpa_disable": (1, 107, 24, True),
        "gpc_disable": (1, 131, 8, True),
        "nvdec_disable": (1, 139, 5, False),
        "nvjpg_ofa_bit146": (1, 146, 1, False),
        "tpc_gpc0_disable": (1, 187, 8, True),
        "tpc_gpc1_disable": (1, 195, 8, True),
        "tpc_gpc2_disable": (1, 203, 8, True),
        "tpc_gpc3_disable": (1, 211, 8, True),
        "tpc_gpc4_disable": (1, 219, 8, True),
        "tpc_gpc5_disable": (1, 227, 8, True),
        "tpc_gpc6_disable": (1, 235, 8, True),
        "tpc_gpc7_disable": (1, 243, 8, True),
        "pes_disable": (1, 251, 24, True),
        "fbp_disable": (1, 307, 12, True),
        "rop_l2_disable": (1, 319, 24, True),
        "nvlink_disable": (1, 368, 3, True),
        "nvjpg_ofa_bit371": (1, 371, 1, False),
        "sys_pipe_disable": (1, 372, 8, True),
        "tpc_gpc0_reconfig": (1, 392, 8, False),
        "tpc_gpc1_reconfig": (1, 400, 8, False),
        "tpc_gpc2_reconfig": (1, 408, 8, False),
        "tpc_gpc3_reconfig": (1, 416, 8, False),
        "tpc_gpc4_reconfig": (1, 424, 8, False),
        "tpc_gpc5_reconfig": (1, 432, 8, False),
        "tpc_gpc6_reconfig": (1, 440, 8, False),
        "tpc_gpc7_reconfig": (1, 448, 8, False),
        "devida": (2, 593, 16, False),
        "devidb": (2, 609, 16, False),
        "disable_gen2_speed": (2, 625, 1, False),
        "disable_gen3_speed": (2, 633, 1, False),
        "pcie_magic_gen4_b19": (2, 749, 1, False),
        "pcie_magic_gen4_b22": (2, 752, 1, False),
        "pcie_magic_gen4_dis": (2, 755, 1, False),
        "pcie_magic_gen4_b26": (2, 756, 1, False),
        "pcie_magic_gen4_b28": (2, 758, 1, False),
        "pcie_boot_gen23_dis": (2, 790, 1, False),
        "pcie_boot_gen3_dis": (2, 791, 1, False),
        "sm_speed": (2, 1248, 24, False),
    }

    issues: list[str] = []

    if sku_id is not None and (int(sku_id) & 0xFFFF) not in (0x2082, 0x20F1):
        issues.append(f"independent: unsupported SKU 0x{int(sku_id) & 0xFFFF:04X} (only 0x2082/0x20F1 allowed)")

    def _raw_replay(row_map: dict[int, int]) -> dict[tuple[int, int], int]:
        out: dict[tuple[int, int], int] = {}
        for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
            w = row_map.get(r, 0) & 0xFFFFFFFF
            if w == 0 or w == 0xFFFFFFFF:
                continue
            if (w & 0x20) != 0:
                break
            ch = w & 0x1F
            if ch == 0 or ch == 31:
                continue
            off = (w >> 6) & 0x3FF
            out[(ch, off)] = (w >> 16) & 0xFFFF
        return out

    def _extract_bits(blk_map: dict[tuple[int, int], int], ch: int, start_bit: int, width: int) -> int:
        v = 0
        for i in range(width):
            b = start_bit + i
            word16 = blk_map.get((ch, b // 16), 0)
            if (word16 >> (b % 16)) & 1:
                v |= 1 << i
        return v

    def _ind_prefix_hazards(blk_map: dict[tuple[int, int], int]) -> tuple[set[int], set[int]]:
        gpc_m = _extract_bits(blk_map, 1, 131, 8)
        bad_g = {
            g for g in range(8)
            if not ((gpc_m >> g) & 1) and _extract_bits(blk_map, 1, 187 + 8 * g, 8) == 0xFF
        }
        fbp_m = _extract_bits(blk_map, 1, 307, 12)
        fbio_m = _extract_bits(blk_map, 1, 83, 24)
        fbpa_m = _extract_bits(blk_map, 1, 107, 24)
        l2_m = _extract_bits(blk_map, 1, 319, 24)
        bad_f = {
            f for f in range(12)
            if not ((fbp_m >> f) & 1) and (
                ((fbio_m >> (2 * f)) & 3) or ((fbpa_m >> (2 * f)) & 3) or ((l2_m >> (2 * f)) & 3)
            )
        }
        return bad_g, bad_f

    used_rows = [r for r in range(C.FF_FIRST_RECORD_ROW, iff_lo) if (rows.get(r, 0) & 0xFFFFFFFF) != 0]
    min_free = (max(used_rows) + 1) if used_rows else C.FF_FIRST_RECORD_ROW

    for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
        w = rows.get(r, 0) & 0xFFFFFFFF
        if w not in (0, 0xFFFFFFFF) and (w & 0x20) != 0:
            issues.append(f"independent: existing FF bit-5 terminator at row 0x{r:03X}")

    before_map = _raw_replay(rows)
    pre_bad_g, pre_bad_f = _ind_prefix_hazards(before_map)
    sim_rows = dict(rows)
    prev_r = -1
    prev_rank = -1
    seen_devid = False

    # Independent bit coordinates: GPC_DISABLE = C1 bit 131 (w=8), FBP_DISABLE = C1 bit 307 (w=12)
    cur_gpc = _extract_bits(before_map, 1, 131, 8)
    tgt_gpc = targets.get("gpc_disable", cur_gpc)
    enabling_gpc = bool((cur_gpc & ~tgt_gpc) != 0)
    disabling_gpc = bool((tgt_gpc & ~cur_gpc) != 0)
    if enabling_gpc and disabling_gpc:
        issues.append(f"independent: mixed-direction GPC plan (0x{cur_gpc:02X} -> 0x{tgt_gpc:02X}) refused")

    cur_fbp = _extract_bits(before_map, 1, 307, 12)
    tgt_fbp = targets.get("fbp_disable", cur_fbp)
    enabling_fbp = bool((cur_fbp & ~tgt_fbp) != 0)
    disabling_fbp = bool((tgt_fbp & ~cur_fbp) != 0)
    if enabling_fbp and disabling_fbp:
        issues.append(f"independent: mixed-direction FBP plan (0x{cur_fbp:03X} -> 0x{tgt_fbp:03X}) refused")

    seen_gpc_blk = False
    seen_tpc_blk = False
    seen_fbp_blk = False
    seen_mem_child_blk = False

    for rec in records:
        r = int(rec["row"])
        w = int(rec["record"]) & 0xFFFFFFFF
        ch = w & 0x1F
        off = (w >> 6) & 0x3FF
        data16 = (w >> 16) & 0xFFFF
        if r < min_free or r >= (iff_lo - C.FF_RESERVE_ROWS):
            issues.append(f"independent: row 0x{r:03X} outside valid free range [0x{min_free:03X}, 0x{iff_lo - C.FF_RESERVE_ROWS:03X})")
        if r <= prev_r:
            issues.append(f"independent: row 0x{r:03X} not strictly ascending")
        prev_r = r
        if (sim_rows.get(r, 0) & 0xFFFFFFFF) != 0:
            issues.append(f"independent: row 0x{r:03X} is not blank")
        if (w & 0x20) != 0:
            issues.append(f"independent: row 0x{r:03X} has bit 5 (IFF terminator) set")
        if ch != int(rec["chain"]) or off != int(rec["offset"]) or data16 != (int(rec["new"]) & 0xFFFF):
            issues.append(f"independent: row 0x{r:03X} raw word 0x{w:08X} disagrees with chain/offset/new metadata")

        old16 = before_map.get((ch, off), 0)
        mut_devid = False
        if ch == 2 and off in (37, 38):
            mut_devid = True
        elif ch == 2 and off == 39 and ((old16 ^ data16) & 0x0001) != 0:
            mut_devid = True
        if mut_devid:
            rank = 2
            seen_devid = True
        elif ch == 2 and off in (78, 79):
            rank = 1
        else:
            rank = 0
        if rank < prev_rank:
            issues.append(f"independent: phase inversion at row 0x{r:03X} (C{ch}/0x{off:03X})")
        if seen_devid and not mut_devid:
            issues.append(f"independent: non-DEVID record C{ch}/0x{off:03X} placed after DEVIDA/DEVIDB")
        prev_rank = rank

        if ch == 1 and off == 8:
            diff8 = old16 ^ data16
            mut_fbpa8 = bool(diff8 & 0x0007)
            mut_gpc8 = bool(diff8 & 0x07F8)
            if mut_gpc8:
                seen_gpc_blk = True
                if disabling_gpc and seen_tpc_blk:
                    issues.append("independent: disabling GPC_DISABLE placed after TPC/PES block")
            if mut_fbpa8:
                seen_mem_child_blk = True
                if not disabling_fbp and seen_fbp_blk:
                    issues.append("independent: enabling FBPA C1/0x008 placed after FBP_DISABLE")
        elif ch == 1 and off in range(11, 18):
            seen_tpc_blk = True
            if not disabling_gpc and seen_gpc_blk:
                issues.append(f"independent: enabling TPC/PES C1/0x{off:03X} placed after GPC_DISABLE")
        if ch == 1 and off == 19:
            seen_fbp_blk = True
            if disabling_fbp and seen_mem_child_blk:
                issues.append("independent: disabling FBP_DISABLE placed after FBIO/FBPA/ROP_L2 block")
        elif ch == 1 and off in (5, 6, 7, 20, 21):
            seen_mem_child_blk = True
            if not disabling_fbp and seen_fbp_blk:
                issues.append(f"independent: enabling memory C1/0x{off:03X} placed after FBP_DISABLE")

        if ch == 2 and off == 39 and ((old16 ^ data16) & 0x0002) != 0:
            issues.append("independent: C2/39 bit 1 (disable_gen2_speed) mutated (must stay unchanged)")

        sim_rows[r] = w
        mid_map = _raw_replay(sim_rows)
        mid_g, mid_f = _ind_prefix_hazards(mid_map)
        new_g = sorted(mid_g - pre_bad_g)
        new_f = sorted(mid_f - pre_bad_f)
        if new_g:
            issues.append(f"independent: unsafe prefix after row 0x{r:03X}: active GPC(s) {new_g} have 0 TPCs")
        if new_f:
            issues.append(f"independent: unsafe prefix after row 0x{r:03X}: enabled FBP(s) {new_f} have disabled children")

    after_map = _raw_replay(sim_rows)
    if (_extract_bits(after_map, 1, 131, 8) & 0xFF) == 0xFF:
        issues.append("independent: illegal geometry: all 8 GPCs disabled (gpc_disable=0xFF)")

    for dev_lbl, ch_d, bit_d in (("devida", 2, 593), ("devidb", 2, 609)):
        before_dev = _extract_bits(before_map, ch_d, bit_d, 16)
        after_dev = _extract_bits(after_map, ch_d, bit_d, 16)
        if after_dev != before_dev and after_dev not in C.ALLOWED_10G_TARGET_DEVIDS:
            issues.append(
                f"independent: {dev_lbl} target 0x{after_dev:04X} not in 10 GB allow-list "
                f"{[hex(x) for x in sorted(C.ALLOWED_10G_TARGET_DEVIDS)]}"
            )

    allowed_mask: dict[tuple[int, int], int] = {}
    for fname, exp in targets.items():
        if fname not in _IND_COORDS:
            issues.append(f"independent: unknown target field {fname!r}")
            continue
        ch_t, bit_t, w_t, _has_def = _IND_COORDS[fname]
        got = _extract_bits(after_map, ch_t, bit_t, w_t)
        if got != (exp & ((1 << w_t) - 1)):
            issues.append(f"independent: field {fname} got 0x{got:X}, expected 0x{exp:X}")
        for i in range(w_t):
            b = bit_t + i
            allowed_mask[(ch_t, b // 16)] = allowed_mask.get((ch_t, b // 16), 0) | (1 << (b % 16))

    # Strict defect preservation (merging raw OTP rows 26/27 FBP_DEFECTIVE with caller defmasks)
    eff_def: dict[str, int] = dict(defmasks) if defmasks is not None else {}
    raw_fbp_d = extract_raw_fuse_fbp_defective(rows)
    if raw_fbp_d:
        eff_def["fbp_disable"] = (eff_def.get("fbp_disable", 0) | raw_fbp_d) & 0xFFF
        pair24 = 0
        for fi in range(12):
            if (raw_fbp_d >> fi) & 1:
                pair24 |= 3 << (2 * fi)
        for mf in ("fbio_disable", "fbpa_disable", "rop_l2_disable"):
            eff_def[mf] = (eff_def.get(mf, 0) | pair24) & 0xFFFFFF

    if eff_def:
        for fname, (ch_t, bit_t, w_t, has_def) in _IND_COORDS.items():
            if not has_def or fname not in eff_def:
                continue
            dfc = int(eff_def[fname]) & ((1 << w_t) - 1)
            got_before = _extract_bits(before_map, ch_t, bit_t, w_t)
            got_after = _extract_bits(after_map, ch_t, bit_t, w_t)
            newly_unmasked = (got_before & ~got_after) & dfc
            if newly_unmasked:
                issues.append(
                    f"independent: field {fname} after-replay 0x{got_after:X} unmasks factory-defective bits "
                    f"0x{newly_unmasked:X} (defective=0x{dfc:X})"
                )
            elif (got_after & dfc) != dfc and (fname in targets or got_after != got_before):
                if got_after == got_before or ((got_after | got_before) != got_after):
                    issues.append(
                        f"independent: field {fname} after-replay 0x{got_after:X} unmasks factory-defective bits in 0x{dfc:X}"
                    )

    for blk_key in set(before_map.keys()) | set(after_map.keys()):
        diff = before_map.get(blk_key, 0) ^ after_map.get(blk_key, 0)
        foreign = diff & ~allowed_mask.get(blk_key, 0)
        if foreign:
            issues.append(f"independent: foreign bit change in C{blk_key[0]}/0x{blk_key[1]:03X}: mask=0x{foreign:04X}")
    return issues
