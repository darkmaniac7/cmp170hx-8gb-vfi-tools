"""Stage 1: Fleet intake, 2-pass fuse/RIR dump, HBM stack & 48 GiB classification.

Supports two read-only entry modes:
  - Driverless intake (`FuseBank`): full 2-pass 512 main + 8 RIR read, ECID,
    all OPT/defective/status registers, (1,1) ECC lock check, HBM stack decode,
    and 48 GiB candidate detection.
  - Live driver-loaded peek (`GpcProbeBank` via /dev/gpcprobe): reads ECID,
    OPT/status/defective registers, I1500/FBPA config, and HBM stack layout
    without unloading nvidia.ko.
"""
from __future__ import annotations

from typing import Any

from . import constants as C
from .bar0 import (
    FuseBank,
    GpcProbeBank,
    HardwareError,
    detect_live_sw_iff,
    discover_pci_ga100,
    hardware_lock,
    normalize_bdf,
    read_ecid,
)
from .state import (
    FleetWorkspace,
    active_volatile_probe_taint,
    atomic_write_json,
    clear_pending_cold_verify,
    get_burn_in_progress,
    get_pending_cold_verify,
    host_binding,
    utc_now,
)


def popcount(v: int) -> int:
    return bin(v).count("1")


def decode_rir_slot(rec16: int) -> dict[str, Any]:
    """Decode one 16-bit GA100 linear RIR record: [15:2]=abs_bit, [1]=data, [0]=en."""
    en = rec16 & 1
    data = (rec16 >> 1) & 1
    abs_bit = (rec16 >> 2) & 0x3FFF
    state = "empty" if rec16 == 0 else ("erased_ffff" if rec16 == 0xFFFF else ("active" if en else "disabled"))
    return {
        "raw": f"0x{rec16:04X}",
        "raw_int": rec16,
        "en": en,
        "data": data,
        "abs_bit": abs_bit,
        "row": abs_bit // 32,
        "bit": abs_bit % 32,
        "state": state,
    }


def decode_rir_rows(rir_rows: list[int]) -> dict[str, Any]:
    slots: list[dict[str, Any]] = []
    free_slots = 0
    active_slots = 0
    erased_slots = 0
    dsov_pri_present = False
    dsov_red_present = False
    for r, word in enumerate(rir_rows):
        for half in (0, 1):
            rec = (word >> (16 * half)) & 0xFFFF
            info = decode_rir_slot(rec)
            info["rir_row"] = r
            info["half"] = half
            info["slot"] = r * 2 + half
            slots.append(info)
            if info["state"] == "empty":
                free_slots += 1
            elif info["state"] == "erased_ffff":
                erased_slots += 1
            elif info["state"] == "active":
                active_slots += 1
                if info["abs_bit"] == C.RIR_DSOV_PRI_ABS_BIT and info["data"] == 0:
                    dsov_pri_present = True
                if info["abs_bit"] == C.RIR_DSOV_RED_ABS_BIT and info["data"] == 0:
                    dsov_red_present = True
    return {
        "readable": len(rir_rows) > 0,
        "raw_rows": [f"0x{w:08X}" for w in rir_rows],
        "slots": slots,
        "free_slots": free_slots,
        "active_slots": active_slots,
        "erased_slots": erased_slots,
        "dsov_pri_present": dsov_pri_present,
        "dsov_red_present": dsov_red_present,
        "spent": (len(rir_rows) > 0 and free_slots == 0),
    }


def classify_ecc_lock(rows: dict[int, int]) -> dict[str, Any]:
    """Inspect column rows 6 & 7 bits 28 (OPT_ECC_EN) and 29 (OPT_ECC_EN_CONTROL)."""
    r6 = rows[6]
    r7 = rows[7]
    b28 = ((r6 >> 28) & 1, (r7 >> 28) & 1)
    b29 = ((r6 >> 29) & 1, (r7 >> 29) & 1)
    locked_11 = (b29[0] == 1) or (b29[1] == 1)
    ecc_fused_on = (b28 == (1, 1)) and not locked_11
    return {
        "row6": f"0x{r6:08X}",
        "row7": f"0x{r7:08X}",
        "ecc_en_bits_28": list(b28),
        "ecc_undo_bits_29": list(b29),
        "ecc_locked_11": locked_11,
        "ecc_fused_on": ecc_fused_on,
        "row_remap_safe": not locked_11,
        "note": (
            "ECC permanently fused off (1,1) - MUST skip BOTH col_ecc and col_row_remap!"
            if locked_11
            else ("Native OPT_ECC_EN already fused ON" if ecc_fused_on else "Clean (0,0) - eligible for col_ecc + col_row_remap")
        ),
    }


def _fmt_bits(mask: int, width: int) -> str:
    bits = [str(i) for i in range(width) if (mask >> i) & 1]
    return "{" + ",".join(bits) + "}" if bits else "{none}"


def decode_hbm_topology(
    fbp_dis: int,
    fbp_def: int,
    fbpa_dis: int,
    fbpa_def: int,
    sku_id: int,
    *,
    fbio_def: int = 0,
    rop_l2_def: int = 0,
    rop_l2_cp: int = 0,
) -> dict[str, Any]:
    """Decode GA100 physical 6-stack HBM layout, L2 cache status & 48 GiB eligibility.

    Uses GA100's proven physical stack pairing from 48GB-WORKSTATION-SALVAGE.md:
      Physical stacks: {0,2}, {3,5}, {7,9}, {8,10}, {1,4}, {6,11}
      Atomic crossbar disable pairs: {0,3}, {1,4}, {2,5}, {6,11}, {7,8}, {9,10}
    """
    fbp_dis &= 0xFFF
    fbp_def &= 0xFFF
    fbpa_dis &= 0xFFFFFF
    fbpa_def &= 0xFFFFFF
    fbio_def &= 0xFFFFFF
    rop_l2_def &= 0xFFFFFF
    rop_l2_cp &= 0xFFFFFF
    sku = C.SKU_INFO.get(sku_id, {})
    gib_per_fbp = int(sku.get("gib_per_fbp", 4))
    active_fbps = [f for f in range(12) if not ((fbp_dis >> f) & 1)]
    disabled_fbps = [f for f in range(12) if (fbp_dis >> f) & 1]
    defective_fbps = [f for f in range(12) if (fbp_def >> f) & 1]
    recoverable_fbps = [f for f in disabled_fbps if f not in defective_fbps]
    l2_def_fbps = [f for f in range(12) if ((rop_l2_def >> (2 * f)) & 0x3) != 0]
    l2_cp_fbps = [f for f in range(12) if ((rop_l2_cp >> (2 * f)) & 0x3) != 0]

    stacks: list[dict[str, Any]] = []
    populated_physical = 0
    for idx, (f0, f1) in enumerate(C.PHYSICAL_HBM_STACKS):
        s0_en = not ((fbp_dis >> f0) & 1)
        s1_en = not ((fbp_dis >> f1) & 1)
        s0_def = bool((fbp_def >> f0) & 1)
        s1_def = bool((fbp_def >> f1) & 1)
        if s0_en and s1_en:
            state = "full"
            populated_physical += 1
        elif s0_en or s1_en:
            state = "half"
            populated_physical += 1
        else:
            state = "off_defective" if (s0_def or s1_def) else "off_sku_disabled"
        stacks.append({
            "stack": idx,
            "fbps": [f0, f1],
            "fbpas": [2 * f0, 2 * f0 + 1, 2 * f1, 2 * f1 + 1],
            "state": state,
            "defective_fbps": [f for f, d in ((f0, s0_def), (f1, s1_def)) if d],
        })

    # 48 GiB candidate check (10GB 0x2082 cards):
    # Way 1: FBP_DEFECTIVE == 0 (all 6 stacks passed final test, 2 FBPs SKU-disabled)
    # Way 2: FBP_DISABLE is a half-stack crossbar pair {0,3}, {2,5}, {7,8}, or {9,10}
    #        -> forces all 6 physical HBM2 stacks populated!
    candidate_48g_reason: str | None = None
    if sku_id in (0x2082, 0x20F1):
        if fbp_dis == 0:
            candidate_48g_reason = "already_12_fbp_48gb"
        elif fbp_def == 0 and len(disabled_fbps) == 2:
            candidate_48g_reason = "fbp_defective_zero_all_6_stacks_clean"
        elif fbp_dis in C.HALF_STACK_FBP_MASKS:
            candidate_48g_reason = "two_half_stacks_6_physical_stacks_populated"

    # Human-readable stack & L2 diagnosis for Stage 1 Intake / X-Ray
    pair_str = _fmt_bits(fbp_dis, 12)
    l2_cp_note = f" + L2_CP on FBP {l2_cp_fbps}" if l2_cp_fbps else ""
    active_l2_issues = [f for f in l2_def_fbps if f in active_fbps]
    if fbp_dis == 0:
        fbp_pair_kind = "none_all_12"
        stack_diag = f"All 12 FBPs active ({len(active_fbps) * gib_per_fbp} GiB){l2_cp_note}"
    elif fbp_def == 0 and rop_l2_def == 0 and rop_l2_cp == 0 and len(disabled_fbps) == 2:
        fbp_pair_kind = (
            "full_stack_6_11" if fbp_dis == 0x840 else (
                "full_stack_1_4" if fbp_dis == 0x012 else (
                    "half_stack" if fbp_dis in C.HALF_STACK_FBP_MASKS else "custom"
                )
            )
        )
        stack_diag = f"All 6 HBM stacks CLEAN - SKU-disabled {pair_str} (48G FULL ECC candidate!)"
    elif fbp_dis in C.HALF_STACK_FBP_MASKS:
        fbp_pair_kind = "half_stack"
        if l2_cp_fbps:
            stack_diag = f"2 half-stacks {pair_str} -> 6 physical stacks populated{l2_cp_note} (L2 cache defect; 48G split-ECC / PRAMIN probe)"
        else:
            stack_diag = f"2 half-stacks {pair_str} -> 6 physical stacks populated (48G PRAMIN probe candidate)"
    elif fbp_dis == 0x840:
        fbp_pair_kind = "full_stack_6_11"
        stack_diag = f"Full-stack {pair_str} defective{l2_cp_note} - likely dummy/dead 6th HBM stack ({10 * gib_per_fbp}G max)"
    elif fbp_dis == 0x012:
        fbp_pair_kind = "full_stack_1_4"
        stack_diag = f"Full-stack {pair_str} defective{l2_cp_note} - likely dummy/dead 6th HBM stack ({10 * gib_per_fbp}G max)"
    else:
        fbp_pair_kind = "custom"
        stack_diag = f"Unusual FBP mask DIS={pair_str} DEF={_fmt_bits(fbp_def, 12)}{l2_cp_note}"

    if active_l2_issues:
        stack_diag += f" [WARN: L2_DEF on active FBP {active_l2_issues}!]"
    elif fbp_def == 0 and (rop_l2_def != 0 or rop_l2_cp != 0):
        stack_diag += f" [L2 defect only: L2_DEF FBP {l2_def_fbps}, L2_CP FBP {l2_cp_fbps}]"

    return {
        "active_fbp_count": len(active_fbps),
        "active_fbps": active_fbps,
        "disabled_fbps": disabled_fbps,
        "defective_fbps": defective_fbps,
        "recoverable_fbps": recoverable_fbps,
        "fbp_disable_hex": f"0x{fbp_dis:03X}",
        "fbp_defective_hex": f"0x{fbp_def:03X}",
        "fbpa_defective_hex": f"0x{fbpa_def:06X}",
        "fbio_defective_hex": f"0x{fbio_def:06X}",
        "rop_l2_defective_hex": f"0x{rop_l2_def:06X}",
        "rop_l2_disable_cp_hex": f"0x{rop_l2_cp:06X}",
        "l2_defective_fbps": l2_def_fbps,
        "l2_cp_fbps": l2_cp_fbps,
        "fbp_pair_kind": fbp_pair_kind,
        "stack_diagnosis": stack_diag,
        "exposed_unlocked_gib": len(active_fbps) * gib_per_fbp,
        "populated_physical_stacks_min": populated_physical,
        "stacks": stacks,
        "candidate_48g": candidate_48g_reason is not None,
        "candidate_48g_reason": candidate_48g_reason,
    }


def format_intake_card_details(snapshot: dict[str, Any]) -> list[str]:
    """Render a compact, high-signal multi-line silicon breakdown for one intaked GPU."""
    opt = {k: int(v, 16) for k, v in snapshot.get("opt_regs", {}).items()}
    fbp_dis = opt.get("fbp_disable", 0) & 0xFFF
    fbp_def = opt.get("fbp_defective", 0) & 0xFFF
    fbpa_def = opt.get("fbpa_defective", 0) & 0xFFFFFF
    fbio_def = opt.get("fbio_defective", 0) & 0xFFFFFF
    l2_def = opt.get("rop_l2_defective", 0) & 0xFFFFFF
    l2_cp = opt.get("rop_l2_disable_cp", 0) & 0xFFFFFF
    gpc_dis = opt.get("gpc_disable", 0) & 0xFF
    gpc_def = opt.get("gpc_defective", 0) & 0xFF
    pes_def = opt.get("pes_defective", 0) & 0xFFFFFF

    hbm = snapshot.get("hbm") or decode_hbm_topology(
        fbp_dis, fbp_def, opt.get("fbpa_disable", 0), fbpa_def, int(snapshot.get("sku_id", 0)),
        fbio_def=fbio_def, rop_l2_def=l2_def, rop_l2_cp=l2_cp,
    )
    stack_diag = hbm.get("stack_diagnosis")
    if not stack_diag:
        stack_diag = decode_hbm_topology(
            fbp_dis, fbp_def, opt.get("fbpa_disable", 0), fbpa_def, int(snapshot.get("sku_id", 0)),
            fbio_def=fbio_def, rop_l2_def=l2_def, rop_l2_cp=l2_cp,
        )["stack_diagnosis"]

    # Check if FBPA/FBIO defective differs from simple 2-bits-per-FBP expansion of FBP_DEF
    expected_24 = 0
    for f in range(12):
        if (fbp_def >> f) & 1:
            expected_24 |= 0x3 << (2 * f)
    extra_mem = []
    if fbpa_def != expected_24:
        extra_mem.append(f"FBPA_DEF=0x{fbpa_def:06X}")
    if fbio_def != expected_24:
        extra_mem.append(f"FBIO_DEF=0x{fbio_def:06X}")
    extra_mem_s = ("  " + "  ".join(extra_mem)) if extra_mem else ""

    l2_cp_fbps = [f for f in range(12) if ((l2_cp >> (2 * f)) & 0x3) != 0]
    l2_cp_s = f"0x{l2_cp:06X}" + (f"(FBP {','.join(str(x) for x in l2_cp_fbps)})" if l2_cp_fbps else "")

    # Per-GPC defective TPCs (skipping fully defective GPCs since GPC_DEF already reports them)
    tpc_parts: list[str] = []
    for g in range(8):
        if (gpc_def >> g) & 1:
            continue
        td = opt.get(f"tpc_gpc{g}_defective", 0) & 0xFF
        if td:
            bits = ",".join(str(t) for t in range(8) if (td >> t) & 1)
            tpc_parts.append(f"G{g}:T[{bits}]")
    tpc_def_s = " ".join(tpc_parts) if tpc_parts else "none"
    gpc0_warn = " [MIG GPC0!]" if (gpc_def & 1) else ""

    ecc_tag = "(1,1) LOCKED!" if snapshot.get("ecc_lock", {}).get("ecc_locked_11") else "(0,0)"
    c48 = " 48G*" if hbm.get("candidate_48g") else ""
    ff_free = snapshot.get("free_ff_rows")
    ff_s = f"  FF_free={ff_free}" if ff_free is not None else ""
    sm = snapshot.get("sm", {})
    sms_now = sm.get("sms_now", "?")
    sms_ceil = sm.get("sms_ceiling", "?")

    return [
        f"  {snapshot['bdf']}  {snapshot['ecid']}  DSOV={snapshot.get('dsov', '?')}  "
        f"SMs={sms_now}->{sms_ceil}  VRAM={hbm.get('exposed_unlocked_gib', '?')}G{c48}  "
        f"ECC={ecc_tag}{ff_s}",
        f"    HBM/FBP: DIS=0x{fbp_dis:03X}{_fmt_bits(fbp_dis, 12)}  "
        f"DEF=0x{fbp_def:03X}{_fmt_bits(fbp_def, 12)}  "
        f"L2_DEF=0x{l2_def:06X}  L2_CP={l2_cp_s}{extra_mem_s}",
        f"    Stack:   {stack_diag}",
        f"    Compute: GPC_DIS=0x{gpc_dis:02X}{_fmt_bits(gpc_dis, 8)}  "
        f"GPC_DEF=0x{gpc_def:02X}{_fmt_bits(gpc_def, 8)}{gpc0_warn}  "
        f"TPC_DEF={tpc_def_s}  PES_DEF=0x{pes_def:06X}",
    ]


def compute_sm_summary(opt_regs: dict[str, int]) -> dict[str, Any]:
    gpc_dis = opt_regs["gpc_disable"] & 0xFF
    gpc_def = opt_regs["gpc_defective"] & 0xFF
    gpc_stat = opt_regs["gpc_status"] & 0xFF

    cur_tpcs = 0
    ceil_tpcs = 0
    per_gpc: list[dict[str, Any]] = []
    for g in range(8):
        t_dis = opt_regs[f"tpc_gpc{g}_disable"] & 0xFF
        t_def = opt_regs[f"tpc_gpc{g}_defective"] & 0xFF
        t_stat = opt_regs[f"tpc_gpc{g}_status"] & 0xFF
        t_rec = opt_regs[f"tpc_gpc{g}_reconfig"] & 0xFF
        g_off_now = bool((gpc_stat >> g) & 1)
        g_off_def = bool((gpc_def >> g) & 1)
        active_now = 0 if g_off_now else (8 - popcount(t_stat))
        active_ceil = 0 if g_off_def else (8 - popcount(t_def))
        cur_tpcs += active_now
        ceil_tpcs += active_ceil
        per_gpc.append({
            "gpc": g,
            "gpc_disabled": bool((gpc_dis >> g) & 1),
            "gpc_defective": g_off_def,
            "tpc_disable": f"0x{t_dis:02X}",
            "tpc_defective": f"0x{t_def:02X}",
            "tpc_status": f"0x{t_stat:02X}",
            "tpc_reconfig": f"0x{t_rec:02X}",
            "sms_now": active_now * 2,
            "sms_ceiling": active_ceil * 2,
        })
    return {
        "gpcs_now": 8 - popcount(gpc_stat),
        "gpcs_ceiling": 8 - popcount(gpc_def),
        "tpcs_now": cur_tpcs,
        "sms_now": cur_tpcs * 2,
        "tpcs_ceiling": ceil_tpcs,
        "sms_ceiling": ceil_tpcs * 2,
        "per_gpc": per_gpc,
    }


def _read_opt_regs(bank) -> dict[str, int]:
    return {name: bank.rd(addr) for name, addr in C.OPT_REGS.items()}


def intake_card_driverless(
    bdf: str,
    ws: FleetWorkspace,
    *,
    bank_cls=FuseBank,
    save_dump: bool = True,
    _locked: bool = False,
) -> dict[str, Any]:
    """Perform a full 2-pass read-only driverless intake on one GPU under hardware_lock."""
    from contextlib import nullcontext

    taint = active_volatile_probe_taint(ws)
    if taint is not None:
        raise HardwareError(
            f"REFUSED intake on tainted boot {taint.get('boot_id')}: volatile SW-IFF probe ran on "
            f"{taint.get('bdf')} ({taint.get('ecid')}). Perform a full cold power cycle before taking intake!"
        )
    bdf = normalize_bdf(bdf)
    pci_list = {c["bdf"]: c for c in discover_pci_ga100()}
    pci_meta = pci_list.get(bdf, {"bdf": bdf, "device": 0})

    from .sim import SimFuseBank, active_sim

    if bank_cls is FuseBank and active_sim() is not None:
        bank_cls = SimFuseBank
    lock_cm = nullcontext() if _locked else hardware_lock()
    with lock_cm:
        return _intake_card_driverless_locked(bdf, ws, pci_meta, bank_cls=bank_cls, save_dump=save_dump)


def _intake_card_driverless_locked(
    bdf: str,
    ws: FleetWorkspace,
    pci_meta: dict[str, Any],
    *,
    bank_cls=FuseBank,
    save_dump: bool = True,
) -> dict[str, Any]:
    bank = bank_cls(bdf, allow_writes=False)
    try:
        live_sw_reasons = detect_live_sw_iff(bank)
        if live_sw_reasons:
            raise HardwareError(
                f"REFUSED intake on {bdf}: live volatile SW-IFF override detected on silicon "
                f"({'; '.join(live_sw_reasons)}). Perform a full cold power cycle before taking intake!"
            )
        ecid_human, ecid_hex24, ecid_raw = read_ecid(bank)
        bip = get_burn_in_progress(ecid_human)
        if bip is not None:
            raise HardwareError(
                f"REFUSED intake on {bdf} ({ecid_human}): interrupted burn-in-progress marker is active. "
                "Inspect the hardware journal and run `cimp 10g clear-hold --ecid ...` before taking a fresh intake."
            )
        active_hold = ws.get_partial_hold(ecid_human)
        rows, rir_rows = bank.read_all_rows_two_pass()
        opt_regs = _read_opt_regs(bank)
        dsov = bank.rd(C.REG_DSOV) & 1
        en_sw = bank.rd(C.REG_EN_SW_OVERRIDE) & 1
        crc = bank.rd(C.REG_CRC_STATUS) & 0xFF
        iff_reg = bank.rd(C.REG_IFF_RECORD)
        iff_lo = iff_reg & 0x1FF
        if iff_lo == 0 or iff_lo > C.IFF_WINDOW_LO_DEFAULT:
            iff_lo = C.IFF_WINDOW_LO_DEFAULT

        devida = opt_regs["devida"] & 0xFFFF
        sku_id = pci_meta.get("device") or devida
        sku_info = C.SKU_INFO.get(sku_id, {"name": f"GA100 (0x{sku_id:04X})"})
        rir_info = decode_rir_rows(rir_rows)
        ecc_info = classify_ecc_lock(rows)
        hbm_info = decode_hbm_topology(
            opt_regs["fbp_disable"],
            opt_regs["fbp_defective"],
            opt_regs["fbpa_disable"],
            opt_regs["fbpa_defective"],
            sku_id,
            fbio_def=opt_regs["fbio_defective"],
            rop_l2_def=opt_regs["rop_l2_defective"],
            rop_l2_cp=opt_regs.get("rop_l2_disable_cp", 0),
        )
        sm_info = compute_sm_summary(opt_regs)
        lnksta = opt_regs["lnksta"]
        lnkcap2 = opt_regs["lnkcap2"]
        sm_speeds = [
            opt_regs[k]
            for k in (
                "sm_speed_ffma",
                "sm_speed_fmla16",
                "sm_speed_fmla32",
                "sm_speed_imla0",
                "sm_speed_imla1",
                "sm_speed_imla2",
                "sm_speed_imla3",
                "sm_speed_imla4",
            )
        ]

        # Count free FF rows
        used_ff = [r for r in range(C.FF_FIRST_RECORD_ROW, iff_lo) if rows[r] != 0]
        first_free = (max(used_ff) + 1) if used_ff else C.FF_FIRST_RECORD_ROW
        free_ff_rows = max(0, iff_lo - first_free)

        snapshot: dict[str, Any] = {
            "schema": "cmpctl-intake-v2",
            "mode": "driverless",
            "utc": utc_now(),
            "host": host_binding(),
            "bdf": bdf,
            "pci": pci_meta,
            "ecid": ecid_human,
            "ecid_hex24": ecid_hex24,
            "ecid_words": {k: f"0x{v:08X}" for k, v in ecid_raw.items()},
            "sku_id": sku_id,
            "sku_name": sku_info["name"],
            "devida": f"0x{devida:04X}",
            "devidb": f"0x{opt_regs['devidb'] & 0xFFFF:04X}",
            "dsov": dsov,
            "en_sw_override": en_sw,
            "crc_status": f"0x{crc:02X}",
            "gfw_boot": f"0x{opt_regs['gfw_boot']:08X}",
            "iff_record": f"0x{iff_reg:08X}",
            "iff_lo": iff_lo,
            "first_free_ff_row": first_free,
            "free_ff_rows": free_ff_rows,
            "pcie": {
                "lnkcap2": f"0x{lnkcap2:08X}",
                "lnksta": f"0x{lnksta:08X}",
                "live_gen": (lnksta >> 16) & 0xF,
                "live_width": (lnksta >> 20) & 0x3F,
                "lane_defective": f"0x{opt_regs['pcie_lane_defective']:04X}",
                "gen3_dis": opt_regs["disable_gen3_speed"] & 1,
                "boot_gen23_dis": opt_regs["pcie_boot_gen23_dis"] & 1,
                "boot_gen3_dis": opt_regs["pcie_boot_gen3_dis"] & 1,
                "gen4_dis": (opt_regs["pcie_magic_bits_d"] >> 25) & 1,
            },
            "sm_speed_full": all(v == 0 for v in sm_speeds),
            "sm_speed_dp_full": (opt_regs["sm_speed_dp"] & 1) == 0,
            "column_live": {
                "opt_ecc_en": opt_regs["opt_ecc_en"] & 1,
                "opt_row_remapper_en": opt_regs["opt_row_remapper_en"] & 1,
                "opt_sm_ttu_en": opt_regs["opt_sm_ttu_en"] & 1,
                "opt_sm_speed_select_dp": opt_regs["sm_speed_dp"] & 1,
            },
            "ecc_lock": ecc_info,
            "rir": rir_info,
            "hbm": hbm_info,
            "sm": sm_info,
            "partial_burn_hold": active_hold,
            "opt_regs": {k: f"0x{v:08X}" for k, v in opt_regs.items()},
            "rows_512": [f"0x{rows[r]:08X}" for r in range(C.ROW_COUNT)],
            "rir_rows_8": [f"0x{w:08X}" for w in rir_rows],
        }

        if save_dump:
            cdir = ws.card_dir(ecid_human)
            stamp = snapshot["utc"].replace(":", "").replace("-", "")
            dump_path = cdir / f"intake_{stamp}_{bdf.replace(':', '_')}.json"
            dump_sha = atomic_write_json(dump_path, snapshot)
            snapshot["dump_path"] = str(dump_path)
            snapshot["dump_sha256"] = dump_sha

            ws.claim_bdf(ecid_human, bdf)
            rec = ws.load_card(ecid_human)
            rec["ecid"] = ecid_human
            rec["ecid_hex24"] = ecid_hex24
            rec["last_bdf"] = bdf
            rec["sku_id"] = sku_id
            rec["sku_name"] = sku_info["name"]
            rec["dsov"] = dsov
            rec["ecc_locked_11"] = ecc_info["ecc_locked_11"]
            rec["candidate_48g"] = hbm_info["candidate_48g"]
            rec["candidate_48g_reason"] = hbm_info["candidate_48g_reason"]
            rec["sms_now"] = sm_info["sms_now"]
            rec["sms_ceiling"] = sm_info["sms_ceiling"]
            rec["exposed_unlocked_gib"] = hbm_info["exposed_unlocked_gib"]
            rec["latest_intake"] = str(dump_path)
            rec["latest_intake_sha256"] = dump_sha
            if "baseline_intake" not in rec:
                rec["baseline_intake"] = str(dump_path)
                rec["baseline_intake_sha256"] = dump_sha
            # Automatically clear a Stage-2 RIR cold-boot gate once DSOV=0 is observed on a new boot!
            pend = get_pending_cold_verify(ecid_human) or rec.get("pending_cold_verify")
            if pend and pend.get("kind") == "rir" and dsov == 0 and pend.get("boot_id") != snapshot["host"]["boot_id"]:
                clear_pending_cold_verify(ecid_human)
                rec["pending_cold_verify"] = None
                rec.setdefault("history", []).append({
                    "utc": snapshot["utc"],
                    "action": "rir_cold_verify_pass",
                    "boot_id": snapshot["host"]["boot_id"],
                    "dsov": 0,
                })
            rec["stage"] = _infer_stage(snapshot, rec)
            ws.save_card(ecid_human, rec)
        return snapshot
    finally:
        bank.close()


def intake_card_live_gpcprobe(
    bdf: str,
    ws: FleetWorkspace | None = None,
    *,
    bank_cls=GpcProbeBank,
) -> dict[str, Any]:
    """Read-only BAR0 inspection via /dev/gpcprobe while nvidia.ko is loaded."""
    bdf = normalize_bdf(bdf)
    pci_list = {c["bdf"]: c for c in discover_pci_ga100()}
    pci_meta = pci_list.get(bdf, {"bdf": bdf, "device": 0})

    from .sim import SimGpcProbeBank, active_sim

    if bank_cls is GpcProbeBank and active_sim() is not None:
        bank_cls = SimGpcProbeBank
    bank = bank_cls(bdf)
    try:
        ecid_human, ecid_hex24, ecid_raw = read_ecid(bank)
        opt_regs = _read_opt_regs(bank)
        i1500 = {k: f"0x{bank.rd(addr):08X}" for k, addr in C.I1500_REGS.items()}
        dsov = bank.rd(C.REG_DSOV) & 1
        devida = opt_regs["devida"] & 0xFFFF
        sku_id = pci_meta.get("device") or devida
        sku_info = C.SKU_INFO.get(sku_id, {"name": f"GA100 (0x{sku_id:04X})"})
        hbm_info = decode_hbm_topology(
            opt_regs["fbp_disable"],
            opt_regs["fbp_defective"],
            opt_regs["fbpa_disable"],
            opt_regs["fbpa_defective"],
            sku_id,
            fbio_def=opt_regs["fbio_defective"],
            rop_l2_def=opt_regs["rop_l2_defective"],
            rop_l2_cp=opt_regs.get("rop_l2_disable_cp", 0),
        )
        sm_info = compute_sm_summary(opt_regs)
        result = {
            "schema": "cmpctl-live-probe-v2",
            "mode": "gpcprobe_live",
            "utc": utc_now(),
            "host": host_binding(),
            "bdf": bdf,
            "ecid": ecid_human,
            "ecid_hex24": ecid_hex24,
            "sku_id": sku_id,
            "sku_name": sku_info["name"],
            "dsov": dsov,
            "devida": f"0x{devida:04X}",
            "devidb": f"0x{opt_regs['devidb'] & 0xFFFF:04X}",
            "hbm": hbm_info,
            "sm": sm_info,
            "i1500": i1500,
            "fbpa_cfg1": f"0x{opt_regs['fbpa_cfg1']:08X}",
            "fbpa_ecc_ctrl": f"0x{opt_regs['fbpa_ecc_ctrl']:08X}",
            "mmu_lmr": f"0x{opt_regs['mmu_lmr']:08X}",
            "feat_readout_1": f"0x{opt_regs['feat_readout_1']:08X}",
            "opt_regs": {k: f"0x{v:08X}" for k, v in opt_regs.items()},
        }
        if ws is not None:
            ws.claim_bdf(ecid_human, bdf)
            rec = ws.load_card(ecid_human)
            rec["ecid"] = ecid_human
            rec["ecid_hex24"] = ecid_hex24
            rec["last_bdf"] = bdf
            rec["sku_id"] = sku_id
            rec["sku_name"] = sku_info["name"]
            rec["dsov"] = dsov
            rec["sms_now"] = sm_info["sms_now"]
            rec["sms_ceiling"] = sm_info["sms_ceiling"]
            rec["candidate_48g"] = hbm_info["candidate_48g"]
            rec["candidate_48g_reason"] = hbm_info["candidate_48g_reason"]
            ws.save_card(ecid_human, rec)
        return result
    finally:
        bank.close()


def _infer_stage(snap: dict[str, Any], rec: dict[str, Any]) -> str:
    if rec.get("partial_burn_hold") or snap.get("partial_burn_hold"):
        return "HOLD_PARTIAL_BURN"
    if rec.get("pending_cold_verify"):
        return "PENDING_COLD_VERIFY"
    if snap["dsov"] == 1:
        sku_info = C.SKU_INFO.get(int(snap.get("sku_id", 0)), {})
        if not sku_info.get("rir_supported", False) or snap["rir"]["spent"]:
            return "LOCKED_NEEDS_VFI"
        return "LOCKED_NEEDS_RIR"
    # DSOV == 0
    pcie = snap["pcie"]
    col = snap["column_live"]
    ff_done = (
        snap["sm_speed_full"]
        and pcie["gen3_dis"] == 0
        and pcie["boot_gen3_dis"] == 0
        and pcie["boot_gen23_dis"] == 0
        and pcie["gen4_dis"] == 0
    )
    col_done = (
        col["opt_sm_ttu_en"] == 0
        and col["opt_sm_speed_select_dp"] == 0
        and (
            snap["ecc_lock"]["ecc_locked_11"]
            or (col["opt_ecc_en"] == 1 and col["opt_row_remapper_en"] == 1)
        )
    )
    sku_id = int(snap.get("sku_id") or 0)
    pci_sub_raw = (snap.get("pci") or {}).get("subsys_device")
    if isinstance(pci_sub_raw, str):
        try:
            pci_sub = int(pci_sub_raw, 0)
        except ValueError:
            pci_sub = 0
    else:
        pci_sub = int(pci_sub_raw or 0)
    if sku_id == 0x20F1 and ff_done and pci_sub not in C.A100_40G_SUBSYS_ALLOWLIST:
        return "PASS1_VERIFIED_NEEDS_FLASH"
    if ff_done and col_done:
        if rec.get("qualified_pass"):
            return "QUALIFIED_READY"
        return "BURNED_NEEDS_QUALIFY"
    return "GATE_OPEN_READY_TO_PLAN"


def intake_fleet(
    ws: FleetWorkspace,
    *,
    bdfs: list[str] | None = None,
    use_gpcprobe: bool = False,
    bank_cls=None,
    on_progress=None,
) -> list[dict[str, Any]]:
    """Run intake across all detected GA100 cards (or an explicit BDF subset)."""
    def _prog(msg: str, cur: int | None = None, tot: int | None = None) -> None:
        if on_progress is not None:
            on_progress(msg, cur, tot)

    if use_gpcprobe:
        from .sim import SimGpcProbeBank, active_sim

        sim_on = active_sim() is not None
        gp_cls = bank_cls or (SimGpcProbeBank if sim_on else GpcProbeBank)
        targets = [normalize_bdf(b) for b in bdfs] if bdfs else gp_cls.list_bdfs()
        if not targets:
            raise HardwareError("No GA100 devices visible via /dev/gpcprobe")
        out_live: list[dict[str, Any]] = []
        for idx, b in enumerate(targets, 1):
            _prog(f"[{idx}/{len(targets)}] {b}: reading live BAR0 via /dev/gpcprobe...", idx - 1, len(targets))
            out_live.append(intake_card_live_gpcprobe(b, ws, bank_cls=gp_cls))
            _prog(f"[{idx}/{len(targets)}] {b}: ECID={out_live[-1]['ecid']} SMs={out_live[-1]['sm']['sms_now']}/{out_live[-1]['sm']['sms_ceiling']}", idx, len(targets))
        return out_live

    targets = (
        [normalize_bdf(b) for b in bdfs]
        if bdfs
        else [str(c["bdf"]) for c in discover_pci_ga100()]
    )
    if not targets:
        raise HardwareError("No supported GA100 PCI devices found in sysfs")
    cls = bank_cls or FuseBank
    results: list[dict[str, Any]] = []
    with hardware_lock():
        for idx, bdf in enumerate(targets, 1):
            _prog(f"[{idx}/{len(targets)}] {bdf}: 2-pass reading 512 OTP + 8 RIR rows + OPT regs...", idx - 1, len(targets))
            snap = intake_card_driverless(bdf, ws, bank_cls=cls, _locked=True)
            results.append(snap)
            _prog(
                f"[{idx}/{len(targets)}] {bdf}: {snap['ecid']} DSOV={snap['dsov']} "
                f"SMs={snap['sm']['sms_now']}->{snap['sm']['sms_ceiling']} FBP_DEF={snap['hbm']['fbp_defective_hex']}",
                idx,
                len(targets),
            )
    return results
