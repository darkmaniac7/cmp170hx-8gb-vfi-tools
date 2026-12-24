"""Stage 4: Unified strict-order FF + Column burner and cold verifier for 10 GB CMP 170HX.

Hardened CiMP safety invariants:
  1. Proven arming order matching tools/burn/ffmacro.py:
       EN_SW_OVERRIDE=1 -> CMD_SENSE_CTRL (0.2 s settle) -> verify DSOV=0 & EFP=1 -> SBFE=0 -> WR_SECURE=0.
     Arming always runs before burning and post-write checks verify all armed status registers
     including EN_SW_OVERRIDE, WR_SECURE, and PMC_BOOT_0.
  2. Proven two-pass A100-40GB (0x20F1) conversion order:
       - Pass 1 (stock 0x2082): FF records + DEVIDA/DEVIDB=0x20F1 with ZERO column writes.
         Cold cycle -> cold verify (writes host-global Pass-1 cold-verify receipt) ->
         flash HPE 92.00.90.00.08 -> update InfoROM IMG (EEN OFF) -> cold cycle.
       - Pass 2 (booted A100 0x20F1, subsys 0x145F, GFW=0x3FF, cold-verified Pass-1 receipt from earlier boot):
         single-bit guarded column fuses (OPT_ECC_EN before OPT_ROW_REMAPPER_EN, plus fp64) ->
         cold cycle -> cold verify -> InfoROM EEN ON (only if OPT_ECC_EN==1).
  3. Zero trust in plan JSON at burn time:
       - Plan file supplies only the operator request; every plan-time policy gate (SKU, target DEVID,
         strict column allow-list, no defective-FBP unmasking, no Pass-1 columns, Pass-2 live silicon
         + Pass-1 receipt guard, pending cold-verify gate, live SW-IFF check) is re-run from live silicon.
       - Rebuilds FF records and column ops from live 512 rows + live OPT_* defect masks, requires
         bit-for-bit match against the plan JSON, runs verify_ff_plan_independent() with live defmasks,
         and recomputes burn phases from raw coordinates.
  4. Persisted host-global ECID partial-burn hold (/var/lib/cimp/holds + crash-resilient journal)
     on ANY post-write error, timeout, mismatch, interrupt, or mid-write SIGKILL/power loss.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import time
from typing import Any

from . import constants as C
from .bar0 import (
    FuseBank,
    HardwareError,
    PartialBurnError,
    detect_live_sw_iff,
    hardware_lock,
    normalize_bdf,
    read_ecid,
    sysfs_pci_device_dir,
)
from .column_plan import plan_column_fuses, verify_column_fuses_cold
from .ff_plan import (
    FFPlanOptions,
    classify_ff_burn_phase,
    expand_fbp_pair_mask,
    extract_raw_fuse_fbp_defective,
    first_free_row,
    owner_rows,
    plan_from_intake,
    sm_count_from_masks,
    verify_ff_plan_independent,
    verify_ff_plan_simulation,
)
from .intake import _read_opt_regs, popcount
from .state import (
    FleetWorkspace,
    active_volatile_probe_taint,
    atomic_write_json,
    clear_burn_in_progress,
    clear_global_pre_burn_recovery,
    clear_global_recovery_ack,
    effective_manual_exclusions,
    get_cleared_recovery_origin_shas,
    get_global_authorized_ignore_plan,
    get_global_manual_exclusions,
    record_global_authorized_ignore_plan,
    global_manual_exclusions_path,
    get_global_pre_burn_recovery,
    get_global_recovery_ack,
    set_global_pre_burn_recovery,
    set_global_recovery_ack,
    get_pass1_cold_verify_receipt,
    _gate_identity_key,
    extract_workspace_pending_gate,
    get_pending_cold_verify,
    is_gate_in_cleared_ledger,
    is_plan_sha_in_cleared_ledger,
    parse_strict_manual_exclusions as _parse_strict_manual_exclusions,
    parse_strict_manual_exclusions,
    host_binding,
    record_pass1_cold_verify_receipt,
    save_global_manual_exclusions,
    set_burn_in_progress,
    sha256_bytes,
    utc_now,
    verify_global_state_subdirs,
)


def arm_dsov_open_card(bank, *, sleep_fn=time.sleep) -> dict[str, int]:
    """Proven volatile arming sequence matching tools/burn/ffmacro.py exactly.

    Sequence:
      1. Verify entry window (idle, DSOV=0, CRC=0x55, DEBUGCTRL=0, PMC_BOOT_0=GA100).
      2. Enable EN_SW_OVERRIDE=1 and verify readback == 1.
      3. Issue CMD_SENSE_CTRL, sleep 0.2 s, wait_idle, verify DSOV=0 / EFP=1 / DIS_PROGRAM=0.
      4. Clear SBFE=0 first, then WR_SECURE=0.
      5. Verify full armed BURN_PREFLIGHT + PMC_BOOT_0.
    """
    if not bank.idle():
        raise HardwareError(f"FUSECTRL not idle: 0x{bank.rd(C.REG_FUSECTRL):08X}")
    b0 = bank.rd(C.REG_PMC_BOOT_0)
    if (b0 & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
        raise HardwareError(f"PMC_BOOT_0=0x{b0:08X} is not a GA100 GPU")
    if (bank.rd(C.REG_DSOV) & 1) != 0:
        raise HardwareError("DSOV != 0 - open RIR gate first")
    if (bank.rd(C.REG_CRC_STATUS) & 0xFF) != 0x55:
        raise HardwareError(f"CRC_STATUS=0x{bank.rd(C.REG_CRC_STATUS):X} != 0x55")
    if bank.rd(C.REG_DEBUGCTRL) != 0:
        raise HardwareError(f"DEBUGCTRL=0x{bank.rd(C.REG_DEBUGCTRL):08X} != 0")

    # 1. Arm software override FIRST (matches ffmacro.enable_sw_override)
    en_before = bank.rd(C.REG_EN_SW_OVERRIDE)
    bank.wr(C.REG_EN_SW_OVERRIDE, 1)
    if bank.rd(C.REG_EN_SW_OVERRIDE) != 1:
        raise HardwareError("Failed to set EN_SW_OVERRIDE=1 despite DSOV=0")

    # 2. Re-sense OTP into shadows with 0.2 s settle (matches ffmacro.sense)
    bank.wait_idle()
    bank.wr(C.REG_FUSECTRL, C.CMD_SENSE_CTRL)
    sleep_fn(0.2)
    bank.wait_idle()
    if (bank.rd(C.REG_DSOV) & 1) != 0:
        raise HardwareError("DSOV re-latched to 1 after CMD_SENSE_CTRL - gate lost, aborting")
    if bank.rd(C.REG_EN_PROGRAM) != 1:
        raise HardwareError(f"EN_PROGRAM={bank.rd(C.REG_EN_PROGRAM)} != 1 after CMD_SENSE_CTRL")
    if bank.rd(C.REG_DIS_PROGRAM) != 0:
        raise HardwareError(f"DIS_PROGRAM={bank.rd(C.REG_DIS_PROGRAM)} != 0 after CMD_SENSE_CTRL")

    # 3. Clear SBFE shadow FIRST, then WR_SECURE (matches ffmacro.arm)
    wrs_before = bank.rd(C.REG_WR_SECURE)
    bank.wr(C.REG_SBFE, 0)
    bank.wr(C.REG_WR_SECURE, 0)
    if bank.rd(C.REG_FUSEWDATA_PLM) != 0xFFFFFFFF:
        raise HardwareError(f"FUSEWDATA_PLM still locked: 0x{bank.rd(C.REG_FUSEWDATA_PLM):08X}")

    b0_post = bank.rd(C.REG_PMC_BOOT_0)
    if (b0_post & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
        raise HardwareError(f"Arming verification failed: PMC_BOOT_0=0x{b0_post:08X} is not GA100")
    for name, reg, exp in C.BURN_PREFLIGHT:
        val = bank.rd(reg)
        if val != exp:
            raise HardwareError(f"Arming verification failed: {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}")

    return {
        "en_sw_override_before": en_before,
        "wr_secure_before": wrs_before,
        "fusewdata_plm": bank.rd(C.REG_FUSEWDATA_PLM),
        "en_program": bank.rd(C.REG_EN_PROGRAM),
        "dis_program": bank.rd(C.REG_DIS_PROGRAM),
        "sbfe": bank.rd(C.REG_SBFE),
        "wr_secure": bank.rd(C.REG_WR_SECURE),
        "en_sw_override": bank.rd(C.REG_EN_SW_OVERRIDE),
    }


def check_burn_preflight(bank) -> list[str]:
    issues: list[str] = []
    if not bank.idle():
        issues.append(f"FUSECTRL not idle (0x{bank.rd(C.REG_FUSECTRL):08X})")
    b0 = bank.rd(C.REG_PMC_BOOT_0)
    if (b0 & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
        issues.append(f"PMC_BOOT_0 (0x{C.REG_PMC_BOOT_0:06X})=0x{b0:08X} is not GA100")
    for name, reg, exp in C.BURN_PREFLIGHT:
        v = bank.rd(reg)
        if v != exp:
            issues.append(f"{name} (0x{reg:06X})=0x{v:08X} != 0x{exp:08X}")
    return issues


def _opts_from_plan_dict(raw: dict[str, Any]) -> FFPlanOptions:
    return FFPlanOptions(
        exclude_gpcs=tuple(int(g) for g in raw.get("exclude_gpcs", ())),
        exclude_tpcs=tuple((int(g), int(t)) for g, t in raw.get("exclude_tpcs", ())),
        include_shaders=bool(raw.get("include_shaders", True)),
        include_pcie=bool(raw.get("include_pcie", True)),
        full_gen4_magic_d=bool(raw.get("full_gen4_magic_d", False)),
        include_smspeed=bool(raw.get("include_smspeed", True)),
        include_nvlink=bool(raw.get("include_nvlink", False)),
        include_mig_sys_pipe=bool(raw.get("include_mig_sys_pipe", False)),
        keep_off_sys_pipe=int(raw.get("keep_off_sys_pipe", 0)),
        include_nvdec=bool(raw.get("include_nvdec", False)),
        keep_off_nvdec=int(raw.get("keep_off_nvdec", 0)),
        include_nvjpg_ofa=bool(raw.get("include_nvjpg_ofa", False)),
        keep_off_nvjpg_ofa=int(raw.get("keep_off_nvjpg_ofa", 0)),
        fbp_target_mask=raw.get("fbp_target_mask"),
        allow_unmask_defective_fbp=bool(raw.get("allow_unmask_defective_fbp", False)),
        rebrand=raw.get("rebrand"),
        also_burn_devidb=bool(raw.get("also_burn_devidb", False)),
        tpc_exclude_only=bool(raw.get("tpc_exclude_only", False)),
        disable_only=bool(raw.get("disable_only", False)),
    )


_SM_SPEED_OPT_KEYS = (
    "sm_speed_ffma",
    "sm_speed_fmla16",
    "sm_speed_fmla32",
    "sm_speed_imla0",
    "sm_speed_imla1",
    "sm_speed_imla2",
    "sm_speed_imla3",
    "sm_speed_imla4",
)


def _verify_pass1_journal_attestation(jp: Path, expected_sha: str, ecid: str, expected_plan_sha: str) -> None:
    """Verify Pass-1 journal file is a non-symlink regular file matching SHA, ECID, plan SHA, and burn_complete."""
    if jp.is_symlink() or not jp.is_file():
        raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: Pass-1 burn journal missing or symlinked ({jp})")
    raw = jp.read_bytes()
    if sha256_bytes(raw) != expected_sha:
        raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: Pass-1 burn journal SHA-256 mismatch ({jp})")
    lines = [ln.strip() for ln in raw.decode("utf-8", errors="strict").splitlines() if ln.strip()]
    if not lines:
        raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: Pass-1 burn journal is empty ({jp})")
    saw_burn_complete = False
    saw_matching_ecid = False
    for idx, ln in enumerate(lines, 1):
        try:
            ev = json.loads(ln)
        except json.JSONDecodeError as exc:
            raise HardwareError(
                f"REFUSED Pass-2 columns for {ecid}: corrupt JSON on line {idx} of Pass-1 journal ({exc})"
            ) from exc
        if not isinstance(ev, dict):
            raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: non-object entry on line {idx} of Pass-1 journal")
        ev_ecid = ev.get("ecid")
        if ev_ecid is not None:
            if str(ev_ecid) != ecid:
                raise HardwareError(
                    f"REFUSED Pass-2 columns for {ecid}: Pass-1 journal belongs to different card {ev_ecid!r}"
                )
            saw_matching_ecid = True
        if ev.get("event") == "burn_complete":
            if ev.get("ecid") is not None and str(ev.get("ecid")) != ecid:
                raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: burn_complete ECID mismatch")
            if expected_plan_sha and ev.get("plan_sha256") and str(ev.get("plan_sha256")) != expected_plan_sha:
                raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: burn_complete plan_sha256 mismatch")
            if ev.get("ff_burned") is not None and int(ev.get("ff_burned", 0)) < 1:
                raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: burn_complete recorded 0 FF rows burned")
            saw_burn_complete = True
    if not saw_matching_ecid:
        raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: Pass-1 journal lacks card ECID binding ({jp})")
    if not saw_burn_complete:
        raise HardwareError(f"REFUSED Pass-2 columns for {ecid}: Pass-1 journal lacks burn_complete record ({jp})")


def _validate_pass1_receipt_for_pass2(
    ecid: str,
    p1: dict[str, Any] | None,
    hb_now: dict[str, Any],
    *,
    live_opt: dict[str, int] | None = None,
    live_rows: dict[int, int] | None = None,
) -> None:
    """Validate a host-global Pass-1 cold-verify receipt under the full Pass-2 policy."""
    cur_boot = hb_now.get("boot_id", "unknown")
    cur_mach = hb_now.get("machine_id", "unknown")
    if not isinstance(p1, dict) or "corrupt_receipt_file" in p1 or p1.get("verified_cold_boot") is not True:
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: no cold-verified Pass-1 receipt found "
            "in host-global store (/var/lib/cimp/pass1_receipts). Complete Pass 1 + cold boot + "
            "`cimp 10g verify-cold` on a new boot first "
            "(note: workspace-only or legacy pre-global cold-verify without a host-global pending gate "
            "cannot mint a host-global Pass-1 receipt)."
        )
    if p1.get("ecid") != ecid:
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt ECID mismatch ({p1.get('ecid')!r})"
        )
    if p1.get("machine_id") != cur_mach:
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt machine_id mismatch "
            f"({p1.get('machine_id')!r} != {cur_mach!r})"
        )
    p1_burn_boot = str(p1.get("pass1_burn_boot_id") or "")
    p1_verify_boot = str(p1.get("cold_verify_boot_id") or "")
    if not p1_burn_boot or p1_burn_boot in ("prior_boot", "unknown", cur_boot):
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: invalid or same-boot Pass-1 burn boot_id "
            f"({p1_burn_boot!r}, current={cur_boot!r}); cold power cycle required."
        )
    if not p1_verify_boot or p1_verify_boot == p1_burn_boot:
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: Pass-1 cold_verify_boot_id ({p1_verify_boot!r}) "
            "missing or matches burn boot_id"
        )
    if int(p1.get("ff_burned", 0)) < 1 or str(p1.get("devida", "")).upper() != "0X20F1" or str(p1.get("devidb", "")).upper() != "0X20F1":
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt does not attest a real Pass-1 0x20F1 burn "
            f"(ff_burned={p1.get('ff_burned')}, devida={p1.get('devida')}, devidb={p1.get('devidb')})"
        )
    jp_str = str(p1.get("journal_path") or "")
    j_sha = str(p1.get("journal_sha256") or "")
    if not jp_str or not j_sha:
        raise HardwareError(
            f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt is missing bound burn journal attestation"
        )
    _verify_pass1_journal_attestation(Path(jp_str), j_sha, ecid, str(p1.get("plan_sha256") or ""))

    # Live silicon card-binding readback (defeats copied/ECID-edited receipts on a DEVID-only card):
    if live_opt is not None:
        live_devidb = int(live_opt.get("devidb", 0)) & 0xFFFF
        if live_devidb != 0x20F1:
            raise HardwareError(
                f"REFUSED Pass-2 columns for {ecid}: live DEVIDB is 0x{live_devidb:04X}, expected 0x20F1"
            )
        if not all(int(live_opt.get(k, 1)) == 0 for k in _SM_SPEED_OPT_KEYS):
            raise HardwareError(
                f"REFUSED Pass-2 columns for {ecid}: live SM-speed OPT registers are not unlocked (0)"
            )
    if live_rows is not None:
        exp_ff = p1.get("expected_ff_records")
        if not isinstance(exp_ff, list) or len(exp_ff) < 1:
            raise HardwareError(
                f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt missing expected_ff_records card attestation"
            )
        for rec_item in exp_ff:
            if not isinstance(rec_item, dict) or "row" not in rec_item or "record" not in rec_item:
                raise HardwareError(
                    f"REFUSED Pass-2 columns for {ecid}: malformed expected_ff_records entry in Pass-1 receipt"
                )
            r_idx = int(rec_item["row"])
            exp_w = (int(rec_item["record"], 0) if isinstance(rec_item["record"], str) else int(rec_item["record"])) & 0xFFFFFFFF
            if not (C.FF_FIRST_RECORD_ROW <= r_idx < C.IFF_WINDOW_LO_DEFAULT):
                raise HardwareError(
                    f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt expected_ff_records row {r_idx} out of FF range"
                )
            if exp_w == 0 or exp_w == 0xFFFFFFFF or (exp_w & 0x20) != 0:
                raise HardwareError(
                    f"REFUSED Pass-2 columns for {ecid}: Pass-1 receipt expected_ff_records has invalid FF word 0x{exp_w:08X}"
                )
            got_w = int(live_rows.get(r_idx, 0)) & 0xFFFFFFFF
            if got_w != (exp_w & 0xFFFFFFFF):
                raise HardwareError(
                    f"REFUSED Pass-2 columns for {ecid}: live silicon row 0x{r_idx:03X} reads 0x{got_w:08X}, "
                    f"disagreeing with Pass-1 receipt record 0x{exp_w:08X} (receipt does not match this card!)"
                )


def _validate_burn_policy(
    *,
    ecid: str,
    sku_id: int,
    ff_opts: FFPlanOptions,
    col_targets: tuple[str, ...],
    pass_kind: str | None = None,
    live_gfw: int | None = None,
    live_subsys: int | None = None,
    live_pci_device: int | None = None,
    require_pass1_receipt: bool = False,
    live_rows: dict[int, int] | None = None,
    live_opt: dict[str, int] | None = None,
    is_live_hardware: bool = False,
    bdf_hint: str = "",
) -> None:
    """Enforce all 10 GB plan/burn policy gates (re-run identically at plan time AND burn time)."""
    if sku_id not in (0x2082, 0x20F1):
        raise HardwareError(
            f"REFUSED 10 GB operation for unsupported SKU 0x{sku_id:04X} (only 0x2082 and 0x20F1 allowed)"
        )
    if ff_opts.allow_unmask_defective_fbp:
        raise HardwareError(
            "REFUSED: unmasking factory-defective FBPs is disabled in this build "
            "(48 GiB is permitted only on clean dies with OPT_FBP_DEFECTIVE == 0x000)"
        )
    if ff_opts.rebrand is not None and ff_opts.rebrand != "a100-40g":
        raise HardwareError(
            f"REFUSED rebrand target {ff_opts.rebrand!r} on 10 GB card: only 'a100-40g' (0x20F1) is allow-listed"
        )
    for cname in col_targets:
        if cname not in C.COLUMN_TARGETS:
            raise HardwareError(
                f"REFUSED non-allowlisted column target {cname!r} "
                f"(allowed: {', '.join(C.COLUMN_TARGETS)})"
            )
    is_pass1 = (ff_opts.rebrand == "a100-40g") or (pass_kind == "pass1_a100_40g_ff")
    if is_pass1 and col_targets:
        raise HardwareError(
            "REFUSED column writes in Pass 1 (A100-40GB FF + DEVIDA/B=0x20F1): "
            "Pass 1 MUST burn ZERO columns. Follow the two-pass flow: Pass 1 -> cold boot -> "
            "cold verify -> flash A100 VBIOS + InfoROM IMG (EEN OFF) -> cold boot -> Pass 2 columns."
        )

    # Owner policy: ALL 10 GB column fuses (ecc, row_remap, AND fp64) are Pass-2 ONLY!
    if col_targets:
        if sku_id != 0x20F1:
            if is_live_hardware:
                raise HardwareError(
                    f"REFUSED column burn {list(col_targets)} on live DEVIDA=0x{sku_id:04X}: "
                    "all 10 GB column fuses (ecc, row_remap, fp64) are ONLY permitted in Pass 2 after A100-40GB "
                    "Pass 1 cold boot (live DEVIDA == 0x20F1, subsys == 0x145F, GFW == 0x000003FF, Pass-1 receipt)."
                )
            bdf_s = bdf_hint or "<BDF>"
            raise HardwareError(
                f"REFUSED Pass-2 columns: saved intake still shows DEVIDA=0x{sku_id:04X} (expected 0x20F1; "
                "either Pass 1 / A100 VBIOS flash has not cold-booted yet, or the saved intake is stale from before "
                f"Pass 1 / VBIOS flash). If you already flashed A100 VBIOS and cold-cycled, run `cimp 10g intake --bdf {bdf_s}` first."
            )
        if is_live_hardware and live_pci_device is None:
            raise HardwareError(
                "REFUSED Pass-2 column burn: live PCI device ID is unreadable from sysfs (expected 0x20F1)"
            )
        if live_pci_device is not None and live_pci_device != 0x20F1:
            raise HardwareError(
                f"REFUSED Pass-2 column burn: live PCI device is 0x{live_pci_device:04X}, expected 0x20F1"
            )
        if live_gfw is not None and live_gfw != 0x000003FF:
            if is_live_hardware:
                raise HardwareError(
                    f"REFUSED Pass-2 columns before A100 VBIOS has booted "
                    f"(GFW_BOOT=0x{live_gfw:08X} != 0x000003FF); flash A100-PCIE-40GB VBIOS and cold-cycle first"
                )
            bdf_s = bdf_hint or "<BDF>"
            raise HardwareError(
                f"REFUSED Pass-2 columns: saved intake has GFW_BOOT=0x{live_gfw:08X} != 0x000003FF "
                "(either the saved intake is stale from before the A100 VBIOS flash, or the card has not "
                "cold-booted onto A100 VBIOS yet). If you already flashed A100 VBIOS and cold-cycled, run "
                f"`cimp 10g intake --bdf {bdf_s}` first."
            )
        if live_subsys is not None and live_subsys not in C.A100_40G_SUBSYS_ALLOWLIST:
            if is_live_hardware:
                raise HardwareError(
                    f"REFUSED Pass-2 columns: live PCI subsys 0x{live_subsys:04X} not in "
                    f"allow-list {[hex(x) for x in sorted(C.A100_40G_SUBSYS_ALLOWLIST)]}; "
                    "flash A100-PCIE-40GB VBIOS (subsys 0x145F) and cold-cycle first"
                )
            bdf_s = bdf_hint or "<BDF>"
            raise HardwareError(
                f"REFUSED Pass-2 columns: saved intake has PCI subsys 0x{live_subsys:04X} not in "
                f"allow-list {[hex(x) for x in sorted(C.A100_40G_SUBSYS_ALLOWLIST)]} "
                "(either the saved intake is stale from before the A100 VBIOS flash, or the card has not "
                "cold-booted onto A100-PCIE-40GB VBIOS yet). If you already flashed A100 VBIOS and cold-cycled, run "
                f"`cimp 10g intake --bdf {bdf_s}` first."
            )
        if require_pass1_receipt:
            p1 = get_pass1_cold_verify_receipt(ecid)
            _validate_pass1_receipt_for_pass2(
                ecid, p1, host_binding(), live_opt=live_opt, live_rows=live_rows
            )


def _match_clean_recovery_attempt(
    live_rows: dict[int, int],
    attempt: dict[str, Any],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
) -> tuple[bool, bool, list[dict[str, Any]]]:
    """Check whether live_rows equals an exact ordered prefix of an interrupted burn attempt.

    Returns (is_clean_prefix, allow_fp64_resume, mismatches).
    - Column rows [0, FF_FIRST_RECORD_ROW): changed bits must match the exact cumulative OR of
      planned_col_ops[:k] for some 0 <= k <= len(planned_col_ops).
      allow_fp64_resume is True ONLY when k stops strictly between PRI row 6 bit 27 and RED row 7 bit 27.
    - FF rows [FF_FIRST_RECORD_ROW, iff_lo): changed rows must match an exact prefix of planned_ff_records
      (no partial/garbled words and no skipped earlier rows).
    """
    pre_hex = attempt.get("pre_burn_rows_512") or []
    if not isinstance(pre_hex, list) or len(pre_hex) != C.ROW_COUNT:
        return False, False, [{"kind": "meta", "error": "corrupt pre_burn_rows_512 in recovery record"}]
    pre_rows = {i: int(pre_hex[i], 16) & 0xFFFFFFFF for i in range(C.ROW_COUNT)}
    p_ff = attempt.get("planned_ff_records") or []
    p_cols = attempt.get("planned_col_ops") or []

    mismatches: list[dict[str, Any]] = []

    # 1. Exact ordered-prefix check for column rows [0, FF_FIRST_RECORD_ROW)
    live_col_state = {r: live_rows.get(r, 0) & 0xFFFFFFFF for r in range(0, C.FF_FIRST_RECORD_ROW)}
    sim_col = {r: pre_rows[r] for r in range(0, C.FF_FIRST_RECORD_ROW)}
    matched_k_col: int | None = None
    if live_col_state == sim_col:
        matched_k_col = 0
    for idx, op in enumerate(p_cols, 1):
        try:
            r_c = int(op["row"])
            d_c = int(op["delta"]) & 0xFFFFFFFF
        except (KeyError, TypeError, ValueError):
            continue
        if 0 <= r_c < C.FF_FIRST_RECORD_ROW:
            sim_col[r_c] = (sim_col[r_c] | d_c) & 0xFFFFFFFF
        if live_col_state == sim_col:
            matched_k_col = idx
            break

    allow_fp64_resume = False
    if matched_k_col is None:
        for r in range(0, C.FF_FIRST_RECORD_ROW):
            if live_col_state[r] != pre_rows[r]:
                mismatches.append({
                    "kind": "column",
                    "row": r,
                    "pre": f"0x{pre_rows[r]:08X}",
                    "live": f"0x{live_col_state[r]:08X}",
                })
    elif 0 < matched_k_col < len(p_cols):
        last_op = p_cols[matched_k_col - 1]
        next_op = p_cols[matched_k_col]
        if (
            int(last_op.get("row", -1)) == 6
            and (int(last_op.get("delta", 0)) & 0xFFFFFFFF) == (1 << 27)
            and int(next_op.get("row", -1)) == 7
            and (int(next_op.get("delta", 0)) & 0xFFFFFFFF) == (1 << 27)
        ):
            allow_fp64_resume = True

    # 2. Exact ordered-prefix check for FF rows [FF_FIRST_RECORD_ROW, iff_lo)
    live_ff_state = {r: live_rows.get(r, 0) & 0xFFFFFFFF for r in range(C.FF_FIRST_RECORD_ROW, iff_lo)}
    sim_ff = {r: pre_rows[r] for r in range(C.FF_FIRST_RECORD_ROW, iff_lo)}
    matched_k_ff: int | None = None
    if live_ff_state == sim_ff:
        matched_k_ff = 0
    for idx, pr in enumerate(p_ff, 1):
        try:
            r_f = int(pr["row"])
            w_f = int(pr["record"]) & 0xFFFFFFFF
        except (KeyError, TypeError, ValueError):
            continue
        if C.FF_FIRST_RECORD_ROW <= r_f < iff_lo:
            sim_ff[r_f] = w_f
        if live_ff_state == sim_ff:
            matched_k_ff = idx
            break

    if matched_k_ff is None:
        planned_by_row = {}
        for pr in p_ff:
            try:
                planned_by_row[int(pr["row"])] = int(pr["record"]) & 0xFFFFFFFF
            except (KeyError, TypeError, ValueError):
                pass
        for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
            if live_ff_state[r] != pre_rows[r] and live_ff_state[r] != planned_by_row.get(r):
                mismatches.append({
                    "kind": "ff",
                    "row": r,
                    "pre": f"0x{pre_rows[r]:08X}",
                    "live": f"0x{live_ff_state[r]:08X}",
                })
        if not mismatches:
            # Rows matched individual planned words out of sequence (skipped an earlier row)
            for r in range(C.FF_FIRST_RECORD_ROW, iff_lo):
                if live_ff_state[r] != pre_rows[r]:
                    mismatches.append({
                        "kind": "ff_out_of_order",
                        "row": r,
                        "pre": f"0x{pre_rows[r]:08X}",
                        "live": f"0x{live_ff_state[r]:08X}",
                    })

    # 3. Also check IFF window rows [iff_lo, 512) for any stray writes outside planned FF records
    for r in range(iff_lo, C.ROW_COUNT):
        lv = live_rows.get(r, 0) & 0xFFFFFFFF
        if lv != pre_rows[r]:
            mismatches.append({
                "kind": "iff_window",
                "row": r,
                "pre": f"0x{pre_rows[r]:08X}",
                "live": f"0x{lv:08X}",
            })

    return (len(mismatches) == 0), allow_fp64_resume, mismatches


def _rows_from_hex_list(hex_list: list[str]) -> dict[int, int]:
    return {r: int(hex_list[r], 16) & 0xFFFFFFFF for r in range(C.ROW_COUNT)}


def _match_inductive_recovery_chain(
    live_rows: dict[int, int],
    attempts: list[dict[str, Any]],
    *,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
) -> tuple[bool, bool, list[dict[str, Any]]]:
    """Verify live_rows inductively from attempts[0] (the earliest clean pre-burn baseline).

    Every subsequent attempt i > 0 is accepted ONLY if its own pre_burn_rows_512 is a valid clean
    ordered prefix of attempt i - 1. This makes it impossible to launder a garbled row via a later
    failed retry (ackcrash6) while preserving allow_fp64_resume across 0-write retries (FP64K0)
    and supporting legitimate multi-plan clean retries.
    """
    if not attempts:
        return True, False, []
    first_mm: list[dict[str, Any]] = []
    chain_fp64_open = False
    for idx, att in enumerate(attempts):
        if idx > 0:
            att_pre_hex = att.get("pre_burn_rows_512")
            if not isinstance(att_pre_hex, list) or len(att_pre_hex) != C.ROW_COUNT:
                break
            att_pre_rows = _rows_from_hex_list(att_pre_hex)
            prev_ok, prev_fp64, _ = _match_clean_recovery_attempt(att_pre_rows, attempts[idx - 1], iff_lo=iff_lo)
            if not prev_ok:
                # Chain broke at idx (attempt started from garbled/unexpected rows): NEVER launder it!
                break
            if prev_fp64:
                chain_fp64_open = True
        ok_att, fp64_res, mm = _match_clean_recovery_attempt(live_rows, att, iff_lo=iff_lo)
        if idx == 0:
            first_mm = mm
        if ok_att:
            live_fp64_asym = (
                ((live_rows.get(6, 0) >> 27) & 1) == 1
                and ((live_rows.get(7, 0) >> 27) & 1) == 0
            )
            eff_fp64 = bool(fp64_res or (chain_fp64_open and live_fp64_asym))
            return True, eff_fp64, []
    return False, False, first_mm


def _mismatches_digest(mismatches: list[dict[str, Any]]) -> str:
    canon = sorted(
        (str(m.get("kind", "")), int(m.get("row", -1)), str(m.get("pre", "")), str(m.get("live", "")))
        for m in mismatches
    )
    return sha256_bytes(json.dumps(canon, separators=(",", ":")).encode("utf-8"))


def _check_partial_recovery_state(
    ecid: str,
    live_rows: dict[int, int],
    *,
    ws: FleetWorkspace,
    acknowledge_partial_recovery: bool = False,
    recovery_reason: str = "",
    recovery_ack: dict[str, Any] | None = None,
    plan_sha256: str = "",
    require_bound_global_ack: bool = False,
    iff_lo: int = C.IFF_WINDOW_LO_DEFAULT,
    error_cls: type[Exception] = RuntimeError,
) -> dict[str, Any]:
    """Verify live silicon rows against any active host-global or workspace partial-burn recovery record.

    - Validates attempts inductively from the earliest clean baseline (prevents laundering garbled rows
      via later 0-write retries while preserving clean k=1..5 Pass-2 resume across retries).
    - Prunes stale workspace-only recovery entries when another workspace already completed and cleared
      that exact origin plan host-globally.
    - At burn time (require_bound_global_ack=True), refuses hand-crafted plan JSON recovery_ack unless
      a matching host-global recovery-ack token bound to ECID + plan_sha256 + live mismatched rows exists.
    """
    g_recov = get_global_pre_burn_recovery(ecid)
    if isinstance(g_recov, dict) and "corrupt_recovery_file" in g_recov:
        raise error_cls(f"REFUSED for {ecid}: corrupt host-global pre-burn recovery record ({g_recov})")

    rec_ws = ws.load_card(ecid)
    sources: list[tuple[str, str, str, list[dict[str, Any]]]] = []
    if isinstance(g_recov, dict) and isinstance(g_recov.get("pre_burn_rows_512"), list):
        attempts = list(g_recov.get("attempts") or [])
        if not attempts:
            attempts = [{
                "plan_sha256": g_recov.get("plan_sha256", ""),
                "pre_burn_rows_512": g_recov["pre_burn_rows_512"],
                "planned_ff_records": g_recov.get("planned_ff_records") or [],
                "planned_col_ops": g_recov.get("planned_col_ops") or [],
            }]
        sources.append((
            "host-global recovery",
            str(g_recov.get("plan_sha256") or ""),
            str(g_recov.get("latest_plan_sha256") or g_recov.get("plan_sha256") or ""),
            attempts,
        ))

    ws_pre_hex = rec_ws.get("pre_burn_clean_rows_512")
    if isinstance(ws_pre_hex, list) and len(ws_pre_hex) == C.ROW_COUNT:
        ws_orig_sha = str(rec_ws.get("interrupted_burn_plan_sha256") or "")
        cleared_shas = get_cleared_recovery_origin_shas(ecid) if g_recov is None else set()
        if g_recov is None and ws_orig_sha and ws_orig_sha in cleared_shas:
            # Another workspace already finished and cold-verified this recovery; prune stale local record.
            for rk in (
                "pre_burn_clean_rows_512",
                "interrupted_burn_plan_records",
                "interrupted_burn_col_ops",
                "interrupted_burn_plan_sha256",
                "interrupted_burn_attempts",
            ):
                rec_ws.pop(rk, None)
            try:
                ws.save_card(ecid, rec_ws)
            except OSError:
                pass
        else:
            ws_attempts = list(rec_ws.get("interrupted_burn_attempts") or [])
            if not ws_attempts:
                ws_attempts = [{
                    "plan_sha256": ws_orig_sha,
                    "pre_burn_rows_512": ws_pre_hex,
                    "planned_ff_records": rec_ws.get("interrupted_burn_plan_records") or [],
                    "planned_col_ops": rec_ws.get("interrupted_burn_col_ops") or [],
                }]
            sources.append((
                "workspace recovery",
                ws_orig_sha,
                str(ws_attempts[-1].get("plan_sha256") or ws_orig_sha),
                ws_attempts,
            ))

    if not sources:
        return {
            "active": False,
            "clean_prefix": True,
            "allow_fp64_resume": False,
            "origin_plan_sha256": "",
            "latest_plan_sha256": "",
            "acknowledged": False,
            "mismatches": [],
            "mismatches_sha256": "",
            "ack": None,
        }

    origin_sha = sources[0][1]
    latest_sha = sources[0][2]
    any_fp64_resume = False
    all_mismatches: list[dict[str, Any]] = []

    for src_lbl, _o_sha, _l_sha, attempts in sources:
        ok_chain, fp64_res, mm = _match_inductive_recovery_chain(live_rows, attempts, iff_lo=iff_lo)
        if ok_chain:
            if fp64_res:
                any_fp64_resume = True
        else:
            for item in mm:
                all_mismatches.append({"source": src_lbl, **item})

    if not all_mismatches:
        return {
            "active": True,
            "clean_prefix": True,
            "allow_fp64_resume": any_fp64_resume,
            "origin_plan_sha256": origin_sha,
            "latest_plan_sha256": latest_sha,
            "acknowledged": False,
            "mismatches": [],
            "mismatches_sha256": "",
            "ack": None,
        }

    mm_sha = _mismatches_digest(all_mismatches)
    eff_ack: dict[str, Any] | None = None

    if require_bound_global_ack:
        # Burn time: NEVER trust recovery_ack from the plan file alone; require host-global bound token!
        g_ack = get_global_recovery_ack(ecid)
        if isinstance(g_ack, dict) and "corrupt_recovery_ack_file" in g_ack:
            raise error_cls(f"REFUSED burn for {ecid}: corrupt host-global recovery ack token ({g_ack})")
        if isinstance(recovery_ack, dict) and isinstance(g_ack, dict):
            p_ecid = str(recovery_ack.get("ecid") or "")
            p_reason = str(recovery_ack.get("reason") or "").strip()
            p_mm_sha = str(recovery_ack.get("mismatches_sha256") or "")
            g_ecid = str(g_ack.get("ecid") or "")
            g_reason = str(g_ack.get("reason") or "").strip()
            g_plan_sha = str(g_ack.get("plan_sha256") or "")
            g_mm_sha = str(g_ack.get("mismatches_sha256") or "")
            if (
                p_ecid == ecid
                and g_ecid == ecid
                and len(p_reason) >= 4
                and p_reason == g_reason
                and bool(plan_sha256)
                and g_plan_sha == plan_sha256
                and p_mm_sha == mm_sha
                and g_mm_sha == mm_sha
            ):
                eff_ack = {
                    "ecid": ecid,
                    "reason": p_reason,
                    "utc": str(g_ack.get("utc") or recovery_ack.get("utc") or utc_now()),
                    "origin_plan_sha256": origin_sha,
                    "plan_sha256": plan_sha256,
                    "mismatches_sha256": mm_sha,
                    "mismatched_rows": all_mismatches,
                }
    elif acknowledge_partial_recovery:
        ack_reason = str(recovery_reason or "").strip()
        if len(ack_reason) < 4:
            raise error_cls(
                f"REFUSED partial recovery override for {ecid}: --acknowledge-partial-recovery requires "
                "--recovery-reason with at least 4 characters explaining why the garbled rows are safe."
            )
        eff_ack = {
            "ecid": ecid,
            "reason": ack_reason,
            "utc": utc_now(),
            "origin_plan_sha256": origin_sha,
            "mismatches_sha256": mm_sha,
            "mismatched_rows": all_mismatches,
        }

    if eff_ack is not None:
        def _mm_touches_fp64_b27(m: dict[str, Any]) -> bool:
            if m.get("kind") != "column" or int(m.get("row", -1)) not in (6, 7):
                return False
            try:
                return ((int(str(m.get("pre", "0")), 0) ^ int(str(m.get("live", "0")), 0)) & (1 << 27)) != 0
            except (TypeError, ValueError):
                return False

        fp64_in_recov = any(_mm_touches_fp64_b27(m) for m in all_mismatches) or any(
            int(op.get("row", -1)) in (6, 7) and ((int(op.get("delta", 0)) & (1 << 27)) != 0)
            for _src_lbl, _os, _ls, _atts in sources
            for _att in _atts
            for op in (_att.get("planned_col_ops") or [])
        )
        ack_fp64_resume = (
            fp64_in_recov
            and ((live_rows.get(6, 0) >> 27) & 1) == 1
            and ((live_rows.get(7, 0) >> 27) & 1) == 0
        )
        return {
            "active": True,
            "clean_prefix": False,
            "allow_fp64_resume": ack_fp64_resume,
            "origin_plan_sha256": origin_sha,
            "latest_plan_sha256": latest_sha,
            "acknowledged": True,
            "mismatches": all_mismatches,
            "mismatches_sha256": mm_sha,
            "ack": eff_ack,
        }

    first = all_mismatches[0]
    hint_tail = (
        "Re-plan with `cimp 10g plan --acknowledge-partial-recovery --recovery-reason '...'` "
        "so a plan-bound recovery acknowledgment is recorded."
        if require_bound_global_ack
        else "Inspect pre-burn dump and journal; pass --acknowledge-partial-recovery --recovery-reason '...' only if confirmed safe."
    )
    raise error_cls(
        f"REFUSED for {ecid} ({first['source']}): unexpected or garbled {first['kind']} row {first['row']} "
        f"reads {first['live']} (pre-burn {first['pre']}). {hint_tail}"
    )


def _recover_sku_from_baseline(
    ecid: str,
    ws: FleetWorkspace | None,
    *,
    live_rows: dict[int, int] | None = None,
) -> int | None:
    """Derive original pre-burn DEVIDA SKU (0x2082 or 0x20F1) from earliest clean recovery baseline."""
    rows_hex: list[str] | None = None
    from_ws = False
    g_rec = get_global_pre_burn_recovery(ecid)
    if isinstance(g_rec, dict) and "corrupt_recovery_file" not in g_rec:
        atts = list(g_rec.get("attempts") or [])
        if atts and isinstance(atts[0], dict) and len(atts[0].get("pre_burn_rows_512") or []) == C.ROW_COUNT:
            rows_hex = list(atts[0]["pre_burn_rows_512"])
        elif len(g_rec.get("pre_burn_rows_512") or []) == C.ROW_COUNT:
            rows_hex = list(g_rec["pre_burn_rows_512"])
    if rows_hex is None and ws is not None:
        crec = ws.load_card(ecid)
        if (
            str(crec.get("ecid") or "") == ecid
            and len(crec.get("pre_burn_clean_rows_512") or []) == C.ROW_COUNT
        ):
            rows_hex = list(crec["pre_burn_clean_rows_512"])
            from_ws = True
    if not rows_hex:
        return None
    try:
        from .ff_plan import get_field, replay_ff
        base_rows = {r: int(rows_hex[r], 16) & 0xFFFFFFFF for r in range(C.ROW_COUNT)}
        if from_ws and live_rows is not None:
            for r in range(8, 16):
                if base_rows[r] != (int(live_rows.get(r, 0)) & 0xFFFFFFFF):
                    return None
        blk = replay_ff(base_rows)
        dev = get_field(blk, "devida") & 0xFFFF
        if dev in (0x2082, 0x20F1):
            return dev
    except Exception:
        return None
    return None



def _exclusions_disabled_in_opt(
    opt_regs: dict[str, int],
    gpcs: set[int],
    tpcs: set[tuple[int, int]],
) -> list[str]:
    """Return list of claimed exclusions that are NOT actually disabled in live cold opt_regs."""
    missing: list[str] = []
    gpc_mask = int(opt_regs.get("gpc_disable", 0))
    for g in sorted(gpcs):
        if not ((gpc_mask >> g) & 1):
            missing.append(f"GPC {g}")
    for g, t in sorted(tpcs):
        tpc_mask = int(opt_regs.get(f"tpc_gpc{g}_disable", 0))
        if not ((gpc_mask >> g) & 1) and not ((tpc_mask >> t) & 1):
            missing.append(f"TPC {g}:{t}")
    return missing


def _format_burn_verify_cmd(
    bdf: str,
    plan_path: str | Path | None,
    state_dir: str | Path | None,
) -> str:
    if state_dir == "STATE_DIR":
        sd_s = "--state-dir STATE_DIR "
    elif state_dir:
        sd_s = f"--state-dir {shlex.quote(str(Path(state_dir).resolve()))} "
    else:
        sd_s = ""
    pl_s = shlex.quote(str(Path(plan_path).resolve())) if plan_path else "PLAN_JSON"
    bdf_s = str(bdf or "BDF").strip() or "BDF"
    return f"cimp 10g {sd_s}verify-cold --bdf {bdf_s} --plan {pl_s}"


def _active_exclusions_in_opt(
    opt_regs: dict[str, int],
    gpcs: set[int],
    tpcs: set[tuple[int, int]],
) -> tuple[set[int], set[tuple[int, int]]]:
    """Return (active_gpcs, active_tpcs) from saved exclusions that are confirmed live-enabled on cold silicon."""
    active_g: set[int] = set()
    active_t: set[tuple[int, int]] = set()
    gpc_mask = int(opt_regs.get("gpc_disable", 0))
    for g in sorted(gpcs):
        if not ((gpc_mask >> g) & 1):
            active_g.add(g)
    for g, t in sorted(tpcs):
        tpc_mask = int(opt_regs.get(f"tpc_gpc{g}_disable", 0))
        if not ((gpc_mask >> g) & 1) and not ((tpc_mask >> t) & 1):
            active_t.add((g, t))
    return active_g, active_t


def _prune_and_merge_ledgered_ws_gate(
    ecid: str,
    rec: dict[str, Any],
    ws: FleetWorkspace,
    global_gate: dict[str, Any] | None,
    *,
    action_label: str = "burn",
) -> tuple[dict[str, Any] | None, bool]:
    """Prune a stale workspace gate whose identity is in the host-global cleared ledger, merging disable_only exclusions first."""
    ws_gate, ws_corrupt = extract_workspace_pending_gate(rec)
    if ws_corrupt:
        raise HardwareError(
            f"REFUSED {action_label} on {ecid}: corrupt workspace pending_cold_verify gate ({ws_gate}). "
            "Inspect card state before retrying."
        )
    if (
        ws_gate is not None
        and is_gate_in_cleared_ledger(ecid, ws_gate)
        and (global_gate is None or _gate_identity_key(ws_gate) != _gate_identity_key(global_gate))
    ):
        wdet = ws_gate.get("details") if isinstance(ws_gate.get("details"), dict) else {}
        has_explicit_dis_flag = isinstance(wdet.get("disable_only"), bool)
        was_dis = (wdet.get("disable_only") is True) or str(wdet.get("pass_kind") or "") == "disable_only"
        w_gpcs: set[int] = set()
        w_tpcs: set[tuple[int, int]] = set()
        eg_d, et_d, bg_d, bt_d = parse_strict_manual_exclusions(
            wdet.get("exclude_gpcs"), wdet.get("exclude_tpcs")
        )
        if bg_d or bt_d:
            raise HardwareError(
                f"REFUSED {action_label} on {ecid}: ledgered gate has malformed exclusions; inspect card state."
            )
        w_gpcs |= eg_d
        w_tpcs |= et_d

        # Legacy gates (missing explicit disable_only bool on the gate, or disable_only without gate exclusions)
        # MUST authenticate their original plan file by SHA-256 before pruning so exclusions can never be silently dropped.
        is_rir_gate = str(ws_gate.get("kind") or "") == "rir"
        need_plan_lookup = (not is_rir_gate) and ((not has_explicit_dis_flag and not was_dis) or (was_dis and not (w_gpcs or w_tpcs)))
        wp_obj: dict[str, Any] | None = None
        wp_path = str(wdet.get("plan_path") or "").strip()
        wp_sha = str(wdet.get("plan_sha256") or "").strip().lower()
        if need_plan_lookup:
            if not wp_sha:
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: legacy ledgered workspace gate lacks plan_sha256, "
                    "so disable-only exclusions cannot be authenticated safely. Inspect live fuses with "
                    "`cimp 10g intake`, confirm manual exclusions via `cimp 10g tpc-matrix`, and clear the stale workspace gate."
                )
            if not wp_path:
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: legacy ledgered workspace gate lacks plan_path, "
                    "so disable-only exclusions cannot be authenticated safely. Restore the plan file or inspect live fuses "
                    "with `cimp 10g intake` and save exclusions via `cimp 10g tpc-matrix`."
                )
            wp_p = Path(wp_path)
            if not wp_p.is_absolute():
                base_sd = Path(str(wdet.get("state_dir") or ws.root))
                wp_p = base_sd / wp_p
            if wp_p.is_symlink() or not wp_p.is_file():
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: legacy ledgered workspace gate references missing or symlinked "
                    f"plan file {wp_p}, so disable-only exclusions cannot be verified. Restore the original plan file "
                    f"(SHA-256 {wp_sha[:16]}...) or inspect live fuses with `cimp 10g intake` and save exclusions via `cimp 10g tpc-matrix`."
                )
            try:
                wp_bytes = wp_p.read_bytes()
            except OSError as exc:
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: unreadable legacy ledgered plan file {wp_p} ({exc}). "
                    "Restore permissions or re-verify exclusions via `cimp 10g intake` + `cimp 10g tpc-matrix`."
                ) from exc
            got_wp_sha = sha256_bytes(wp_bytes)
            if got_wp_sha != wp_sha:
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: legacy ledgered plan file {wp_p} SHA-256 mismatch "
                    f"(expected {wp_sha[:16]}..., got {got_wp_sha[:16]}...); refusing to prune gate without authentic exclusions. "
                    "Restore the unmodified plan file or inspect live fuses via `cimp 10g intake` + `cimp 10g tpc-matrix`."
                )
            try:
                cand = json.loads(wp_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: corrupt legacy ledgered plan file {wp_p} ({exc})."
                ) from exc
            if not isinstance(cand, dict):
                raise HardwareError(
                    f"REFUSED {action_label} on {ecid}: legacy ledgered plan file {wp_p} is not a JSON object."
                )
            wp_obj = cand

        if not was_dis and isinstance(wp_obj, dict):
            wp_opts_chk = (wp_obj.get("ff") or {}).get("options") or {}
            if bool(wp_opts_chk.get("disable_only")) or str(wp_obj.get("pass_kind") or "") == "disable_only":
                was_dis = True
        if was_dis:
            if not (w_gpcs or w_tpcs) and isinstance(wp_obj, dict):
                wp_opts = (wp_obj.get("ff") or {}).get("options") or {}
                eg2, et2, bg2, bt2 = parse_strict_manual_exclusions(
                    wp_opts.get("exclude_gpcs"), wp_opts.get("exclude_tpcs")
                )
                if bg2 or bt2:
                    raise HardwareError(
                        f"REFUSED {action_label} on {ecid}: ledgered disable_only plan has malformed exclusions."
                    )
                w_gpcs |= eg2
                w_tpcs |= et2
            if w_gpcs or w_tpcs:
                # Merge ONLY the gate/plan exclusions into host-global (never stale workspace card.json copies
                # that could resurrect tombstoned exclusions cleared in another workspace).
                cur_g, cur_t, cbg, cbt = parse_strict_manual_exclusions(
                    rec.get("manual_exclude_gpcs"), rec.get("manual_exclude_tpcs")
                )
                if cbg or cbt:
                    raise HardwareError(
                        f"REFUSED {action_label} on {ecid}: malformed manual exclusions in card.json while pruning disable_only gate."
                    )
                try:
                    save_global_manual_exclusions(
                        ecid,
                        sorted(w_gpcs),
                        [[g, t] for g, t in sorted(w_tpcs)],
                        plan_sha256=wp_sha,
                        state_dir=str(ws.root.resolve()),
                        replace_gpcs=False,
                        replace_tpcs=False,
                    )
                    g_now = get_global_manual_exclusions(ecid) or {}
                    tomb_g, tomb_t, _, _ = parse_strict_manual_exclusions(
                        g_now.get("explicitly_cleared_gpcs"), g_now.get("explicitly_cleared_tpcs")
                    )
                except Exception as exc:
                    raise HardwareError(
                        f"REFUSED {action_label} on {ecid}: failed to merge ledgered disable_only exclusions into host-global store ({exc})"
                    ) from exc
                rec["manual_exclude_gpcs"] = sorted((cur_g - tomb_g) | w_gpcs)
                rec["manual_exclude_tpcs"] = [[g, t] for g, t in sorted((cur_t - tomb_t) | w_tpcs)]
        rec["pending_cold_verify"] = None
        ws.save_card(ecid, rec)
        return None, True
    return ws_gate, False


def create_combined_plan(
    intake: dict[str, Any],
    ws: FleetWorkspace,
    *,
    ff_opts: FFPlanOptions = FFPlanOptions(),
    column_targets: tuple[str, ...] | None = None,
    auto_safe_column: bool = True,
    merge_saved_exclusions: bool = True,
    allow_single_pass_a100_columns: bool = False,
    acknowledge_partial_recovery: bool = False,
    recovery_reason: str = "",
) -> dict[str, Any]:
    """Generate and persist one unified ECID-bound FF + Column burn plan.

    Enforces the lab-proven two-pass A100-40GB conversion order:
      - Pass 1 (ff_opts.rebrand == "a100-40g"): FF + DEVIDA/B=0x20F1 with ZERO columns.
      - Standard CMP-only unlock (0x2082, no rebrand): FF + fp64 only (no ecc/row_remap on 0x2082).
      - Pass 2 (booted A100 0x20F1): ecc/row_remap/fp64 columns after Pass 1 cold verification
        and A100 VBIOS boot (subsys 0x145F, GFW=0x3FF).
    """
    taint = active_volatile_probe_taint(ws)
    if taint is not None:
        raise HardwareError(
            f"REFUSED planning on tainted boot {taint.get('boot_id')}: volatile SW-IFF probe ran on "
            f"{taint.get('bdf')}. Perform a cold reboot and fresh intake before creating a burn plan."
        )

    ecid = intake["ecid"]
    active_hold = ws.get_partial_hold(ecid)
    if active_hold:
        raise HardwareError(
            f"REFUSED planning for {ecid}: active partial-burn hold ({active_hold}). "
            "Inspect hardware journal and explicitly clear hold before re-planning."
        )

    rec_plan_gate = ws.load_card(ecid)
    g_pend_plan = get_pending_cold_verify(ecid)
    if isinstance(g_pend_plan, dict) and "corrupt_state_file" in g_pend_plan:
        raise HardwareError(
            f"REFUSED planning for {ecid}: corrupt pending_cold_verify gate ({g_pend_plan}). "
            "Inspect host-global state before re-planning."
        )
    ws_pend_plan, _ = _prune_and_merge_ledgered_ws_gate(
        ecid, rec_plan_gate, ws, g_pend_plan, action_label="plan"
    )
    pend_cv_plan = g_pend_plan if g_pend_plan is not None else ws_pend_plan
    if pend_cv_plan is not None:
        pdet = pend_cv_plan.get("details") if isinstance(pend_cv_plan.get("details"), dict) else {}
        bdf_hint = str(pdet.get("bdf") or intake.get("bdf") or "BDF").strip() or "BDF"
        next_cmd = (
            f"cimp 10g intake --bdf {bdf_hint}"
            if pend_cv_plan.get("kind") == "rir"
            else _format_burn_verify_cmd(
                bdf_hint,
                pdet.get("plan_path"),
                pdet.get("state_dir") or ws.root,
            )
        )
        raise HardwareError(
            f"REFUSED planning for {ecid}: pending cold-boot verification from prior {pend_cv_plan.get('kind')} burn "
            f"(boot_id={pend_cv_plan.get('boot_id')}). Perform a full cold power cycle and run `{next_cmd}` before creating a new plan."
        )

    if allow_single_pass_a100_columns:
        raise RuntimeError(
            "REFUSED: single-pass A100-40GB + ECC/row_remap column burn is disabled; use the proven two-pass flow"
        )

    # Check partial-burn recovery BEFORE SKU gating so a card with garbled DEVIDA gets the recovery
    # diagnosis instead of an unrecoverable unsupported-SKU dead end.
    live_rows_intake = {r: int(intake["rows_512"][r], 16) & 0xFFFFFFFF for r in range(C.ROW_COUNT)}
    iff_lo_in = int(intake.get("iff_lo", C.IFF_WINDOW_LO_DEFAULT))
    recov_state = _check_partial_recovery_state(
        ecid,
        live_rows_intake,
        ws=ws,
        acknowledge_partial_recovery=acknowledge_partial_recovery,
        recovery_reason=recovery_reason,
        iff_lo=iff_lo_in,
        error_cls=RuntimeError,
    )

    orig_sku_id = int(intake.get("sku_id", 0), 0) if isinstance(intake.get("sku_id"), str) else int(intake.get("sku_id", 0))
    sku_id = orig_sku_id
    if sku_id not in (0x2082, 0x20F1) and recov_state.get("acknowledged"):
        base_sku = _recover_sku_from_baseline(ecid, ws, live_rows=live_rows_intake)
        if base_sku in (0x2082, 0x20F1):
            sku_id = base_sku
    if sku_id not in (0x2082, 0x20F1):
        raise RuntimeError(
            f"REFUSED 10 GB plan for unsupported SKU 0x{sku_id:04X} (only 0x2082 and 0x20F1 allowed)"
        )

    # Proven two-pass A100-40GB rule:
    # - Pass 1 / stock 0x2082: ZERO columns allowed (fp64, ecc, row_remap are all Pass-2 ONLY).
    # - Booted 0x20F1 (Pass 2): default to DEFAULT_COLUMN_TARGETS ('ecc', 'row_remap', 'fp64').
    if column_targets is None:
        if ff_opts.rebrand == "a100-40g" or sku_id == 0x2082:
            eff_columns: tuple[str, ...] = ()
        else:
            eff_columns = C.DEFAULT_COLUMN_TARGETS
    else:
        eff_columns = tuple(column_targets)

    # Extract intake GFW and subsys if present for early plan-time enforcement
    in_gfw_raw = intake.get("gfw_boot") or (intake.get("opt_regs") or {}).get("gfw_boot")
    in_gfw = int(in_gfw_raw, 0) if isinstance(in_gfw_raw, str) else (int(in_gfw_raw) if in_gfw_raw is not None else None)
    in_pci = intake.get("pci") if isinstance(intake.get("pci"), dict) else {}
    in_sub = in_pci.get("subsys_device")
    if isinstance(in_sub, str):
        in_sub = int(in_sub, 0)
    in_sub_val = int(in_sub) if in_sub is not None and int(in_sub) != 0 else None

    _validate_burn_policy(
        ecid=ecid,
        sku_id=sku_id,
        ff_opts=ff_opts,
        col_targets=eff_columns,
        live_gfw=in_gfw,
        live_subsys=in_sub_val,
        require_pass1_receipt=False,
        bdf_hint=str(intake.get("bdf") or "").strip(),
    )

    rec = ws.load_card(ecid)
    try:
        eff_saved_gpcs, eff_saved_tpcs, _ = effective_manual_exclusions(ws, ecid, card_rec=rec)
    except Exception as exc:
        raise HardwareError(f"REFUSED plan for {ecid}: {exc}") from exc
    if merge_saved_exclusions and (ff_opts.include_shaders or ff_opts.disable_only):
        merged_gpcs = tuple(sorted(set(ff_opts.exclude_gpcs) | eff_saved_gpcs))
        merged_tpcs = tuple(sorted(set(ff_opts.exclude_tpcs) | eff_saved_tpcs))
    else:
        merged_gpcs = tuple(sorted(set(ff_opts.exclude_gpcs)))
        merged_tpcs = tuple(sorted(set(ff_opts.exclude_tpcs)))

    eff_opts = FFPlanOptions(
        exclude_gpcs=merged_gpcs,
        exclude_tpcs=merged_tpcs,
        include_shaders=ff_opts.include_shaders,
        include_pcie=ff_opts.include_pcie,
        full_gen4_magic_d=ff_opts.full_gen4_magic_d,
        include_smspeed=ff_opts.include_smspeed,
        include_nvlink=ff_opts.include_nvlink,
        include_mig_sys_pipe=ff_opts.include_mig_sys_pipe,
        keep_off_sys_pipe=ff_opts.keep_off_sys_pipe,
        include_nvdec=ff_opts.include_nvdec,
        keep_off_nvdec=ff_opts.keep_off_nvdec,
        include_nvjpg_ofa=ff_opts.include_nvjpg_ofa,
        keep_off_nvjpg_ofa=ff_opts.keep_off_nvjpg_ofa,
        fbp_target_mask=ff_opts.fbp_target_mask,
        allow_unmask_defective_fbp=False,
        rebrand=ff_opts.rebrand,
        also_burn_devidb=ff_opts.also_burn_devidb,
        require_existing_blocks=ff_opts.require_existing_blocks,
        tpc_exclude_only=ff_opts.tpc_exclude_only,
        disable_only=ff_opts.disable_only,
    )

    eff_intake = intake
    if recov_state.get("acknowledged") and orig_sku_id not in (0x2082, 0x20F1):
        eff_intake = dict(intake)
        eff_intake["sku_id"] = sku_id
        _in_pci_raw = eff_intake.get("pci_device")
        _in_pci_v = (int(_in_pci_raw, 0) if isinstance(_in_pci_raw, str) else int(_in_pci_raw)) if _in_pci_raw is not None else None
        if _in_pci_v is not None and (_in_pci_v & 0xFFFF) == (orig_sku_id & 0xFFFF):
            eff_intake["pci_device"] = sku_id
        _or = dict(eff_intake.get("opt_regs") or {})
        _od_raw = _or.get("devida")
        _od = (int(_od_raw, 0) if isinstance(_od_raw, str) else int(_od_raw)) if _od_raw is not None else 0
        if (_od & 0xFFFF) == (orig_sku_id & 0xFFFF):
            _or["devida"] = f"0x{sku_id:08X}"
        eff_intake["opt_regs"] = _or
    ff_plan = plan_from_intake(eff_intake, eff_opts)
    _is_ign_plan = bool((not merge_saved_exclusions) and (not ff_opts.tpc_exclude_only))
    ff_plan.setdefault("options", {})["ignore_saved_exclusions"] = _is_ign_plan
    if _is_ign_plan:
        ff_plan["options"]["ignored_saved_gpcs"] = sorted(eff_saved_gpcs)
        ff_plan["options"]["ignored_saved_tpcs"] = [[g, t] for g, t in sorted(eff_saved_tpcs)]
    rows = {i: int(v, 16) for i, v in enumerate(intake["rows_512"])}
    col_plan = plan_column_fuses(
        rows,
        eff_columns,
        auto_safe=auto_safe_column,
        allow_fp64_resume=bool(recov_state.get("allow_fp64_resume")),
    )

    combined: dict[str, Any] = {
        "schema": "cimp-10g-combined-plan-v3",
        "utc": utc_now(),
        "ecid": ecid,
        "ecid_hex24": intake["ecid_hex24"],
        "bdf": intake["bdf"],
        "sku_id": sku_id,
        "pass_kind": "disable_only" if ff_opts.disable_only else ("pass1_a100_40g_ff" if ff_opts.rebrand == "a100-40g" else ("pass2_columns" if (not ff_plan["records"] and col_plan["pending_count"] > 0) else "standard")),
        "intake_sha256": intake.get("dump_sha256", ""),
        "ff": ff_plan,
        "column": col_plan,
    }
    stamp = combined["utc"].replace(":", "").replace("-", "")
    base_name = f"plan_{intake['bdf'].replace(':', '_')}_{ecid}_{stamp}"
    plan_path = ws.root / "plans" / f"{base_name}.json"
    seq = 1
    while plan_path.exists():
        plan_path = ws.root / "plans" / f"{base_name}_{seq}.json"
        seq += 1
    if recov_state.get("active"):
        combined["recovery_origin_plan_sha256"] = recov_state.get("origin_plan_sha256", "")
        combined["recovery_latest_plan_sha256"] = recov_state.get("latest_plan_sha256", "")
    if recov_state.get("ack") is not None:
        combined["recovery_ack"] = recov_state["ack"]
    plan_sha = atomic_write_json(plan_path, combined)
    combined["plan_path"] = str(plan_path)
    combined["plan_sha256"] = plan_sha

    if recov_state.get("ack") is not None:
        ack_rec = dict(recov_state["ack"])
        ack_rec["plan_sha256"] = plan_sha
        ack_rec["plan_path"] = str(plan_path)
        set_global_recovery_ack(ecid, ack_rec)
        with ws.new_journal("recovery_ack", f"{ecid}_{intake['bdf']}", ecid=ecid) as aj:
            ack_kw = {k: v for k, v in ack_rec.items() if k != "ecid"}
            aj.log("recovery_acknowledged_plan", ecid=ecid, **ack_kw)

    if _is_ign_plan:
        record_global_authorized_ignore_plan(
            ecid,
            plan_sha,
            sorted(eff_saved_gpcs),
            [[g, t] for g, t in sorted(eff_saved_tpcs)],
            state_dir=str(ws.root.resolve()),
        )
    rec["latest_plan"] = str(plan_path)
    rec["latest_plan_sha256"] = plan_sha
    ws.save_card(ecid, rec)
    return combined


def _read_live_pci_ids(bdf: str, sim) -> tuple[int | None, int]:
    """Read live (pci_device, subsystem_device) from active sim or sysfs (fails closed on unreadable files)."""
    if sim is not None:
        c = sim.get_card(bdf)
        return int(c["pci_device"]), int(c["subsys_device"])
    dev_dir = sysfs_pci_device_dir(bdf)
    dev_f = dev_dir / "device"
    sub_f = dev_dir / "subsystem_device"
    if dev_f.exists():
        try:
            pci_dev: int | None = int(dev_f.read_text(encoding="utf-8").strip(), 16)
        except (OSError, ValueError) as exc:
            raise HardwareError(f"Cannot read live PCI device ID from {dev_f}: {exc}") from exc
    else:
        pci_dev = None
    if sub_f.exists():
        try:
            sub_dev = int(sub_f.read_text(encoding="utf-8").strip(), 16)
        except (OSError, ValueError) as exc:
            raise HardwareError(f"Cannot read live PCI subsystem ID from {sub_f}: {exc}") from exc
    else:
        sub_dev = 0
    return pci_dev, sub_dev


def execute_combined_burn(
    bdf: str,
    plan_path: Path,
    ws: FleetWorkspace,
    *,
    yes_burn: bool = False,
    skip_ff: bool = False,
    skip_column: bool = False,
    bank_cls=FuseBank,
    on_progress=None,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Dry-run validate (default) or execute FF + Column burn with zero trust in the plan file.

    Treats the plan JSON ONLY as an operator request: re-runs EVERY plan-time policy gate from live
    silicon (live SW-IFF check, pending cold-verify check, SKU/DEVID allow-list, column allow-list,
    zero defective-FBP unmasking, Pass-1 zero-column rule, Pass-2 live 0x20F1/0x145F/GFW=0x3FF +
    cold-verified Pass-1 receipt check), rebuilds FF records & column ops from live 512 rows +
    live OPT_* defect masks, requires bit-for-bit match, and holds on ANY post-write error or crash.
    """
    def _prog(msg: str) -> None:
        if on_progress is not None:
            on_progress(msg)

    from .sim import SimFuseBank, active_sim

    sim = active_sim()
    if bank_cls is FuseBank and sim is not None:
        bank_cls = SimFuseBank
    bdf = normalize_bdf(bdf)

    taint = active_volatile_probe_taint(ws)
    if taint is not None:
        raise HardwareError(
            f"REFUSED burn on tainted boot {taint.get('boot_id')}: volatile SW-IFF probe ran on "
            f"{taint.get('bdf')}. Cold-cycle before burning OTP."
        )

    plan_bytes = Path(plan_path).read_bytes()
    plan_sha256_live = sha256_bytes(plan_bytes)
    if expected_plan_sha256 is not None and plan_sha256_live != expected_plan_sha256:
        raise HardwareError(
            "REFUSED burn: plan file changed on disk after confirmation prompt "
            f"(expected sha256 {expected_plan_sha256[:12]}..., got {plan_sha256_live[:12]}...)"
        )
    plan = json.loads(plan_bytes.decode("utf-8"))
    if plan.get("schema") not in ("cimp-10g-combined-plan-v3", "cimp-10g-combined-plan-v2", "cmpctl-combined-plan-v2"):
        raise ValueError(f"Unsupported plan schema: {plan.get('schema')!r}")
    if plan["column"]["problems"] and not skip_column:
        raise HardwareError("Plan has column-fuse guard problems: " + "; ".join(plan["column"]["problems"]))

    ff_records_file = [] if skip_ff else list(plan["ff"]["records"])
    col_ops_file = [] if skip_column else [op for op in plan["column"]["ops"] if not op.get("already_satisfied")]

    plan_opts = _opts_from_plan_dict(plan["ff"].get("options") or {})
    sel_cols = () if skip_column else tuple(plan["column"].get("selected_targets") or ())
    pass_kind = str(plan.get("pass_kind") or "")

    with hardware_lock():
        bank = bank_cls(bdf, allow_writes=yes_burn)
        try:
            ecid, ecid_hex24, _ = read_ecid(bank)
            if ecid != plan["ecid"]:
                raise HardwareError(
                    f"CARD IDENTITY MISMATCH on {bdf}: live ECID={ecid}, plan ECID={plan['ecid']} - REFUSING!"
                )
            # Check host-global hold, unmatched crash journal, AND workspace hold
            active_hold = ws.get_partial_hold(ecid)
            if active_hold:
                raise HardwareError(
                    f"Card {ecid} is under PARTIAL_BURN_HOLD ({active_hold}) - inspect journal before retrying"
                )

            # Refuse if a prior burn has not yet passed cold-boot verification (host-global OR workspace)!
            card_rec = ws.load_card(ecid)
            _g_pend = get_pending_cold_verify(ecid)
            if isinstance(_g_pend, dict) and "corrupt_state_file" in _g_pend:
                raise HardwareError(
                    f"REFUSED burn on {ecid}: corrupt pending_cold_verify gate ({_g_pend}). "
                    "Inspect host-global state before retrying."
                )
            _ws_pend, _ = _prune_and_merge_ledgered_ws_gate(
                ecid, card_rec, ws, _g_pend, action_label="burn"
            )
            pend_cv = _g_pend if _g_pend is not None else _ws_pend
            if pend_cv is not None:
                _pdet = pend_cv.get("details") if isinstance(pend_cv.get("details"), dict) else {}
                next_cmd = (
                    f"cimp 10g intake --bdf {bdf}"
                    if pend_cv.get("kind") == "rir"
                    else _format_burn_verify_cmd(
                        str(_pdet.get("bdf") or bdf),
                        _pdet.get("plan_path"),
                        _pdet.get("state_dir") or ws.root,
                    )
                )
                raise HardwareError(
                    f"REFUSED burn on {ecid}: pending cold-boot verification from prior {pend_cv.get('kind')} burn "
                    f"(boot_id={pend_cv.get('boot_id')}). Perform a full cold power cycle and run `{next_cmd}` first."
                )

            # Recompute current effective saved exclusions (workspace + host-global) and refuse stale plans
            # that would silently re-enable excluded GPCs/TPCs unless explicitly built with --ignore-saved-exclusions.
            try:
                eff_burn_gpcs, eff_burn_tpcs, _ = effective_manual_exclusions(ws, ecid, card_rec=card_rec)
            except Exception as exc:
                raise HardwareError(f"REFUSED burn on {ecid}: {exc}") from exc
            plan_ff_opts_raw = plan["ff"].get("options") or {}
            ignore_saved_raw = plan_ff_opts_raw.get("ignore_saved_exclusions", False)
            if not isinstance(ignore_saved_raw, bool):
                raise HardwareError(
                    f"REFUSED burn on {ecid}: invalid non-boolean ignore_saved_exclusions flag in plan ({ignore_saved_raw!r})"
                )
            plan_touches_shaders = any(
                (fld == "gpc_disable" or str(fld).startswith("tpc_gpc"))
                for rec_f in ff_records_file
                for fld in (rec_f.get("fields") or ())
            )
            plan_gpcs_set = set(plan_opts.exclude_gpcs)
            plan_tpcs_set = set(plan_opts.exclude_tpcs)
            if not skip_ff and (plan_opts.include_shaders or plan_opts.disable_only or plan_touches_shaders):
                if ignore_saved_raw:
                    try:
                        auth_ign = get_global_authorized_ignore_plan(ecid, plan_sha256_live)
                    except Exception as exc:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: cannot verify authorized --ignore-saved-exclusions plan ({exc})"
                        ) from exc
                    if auth_ign is None:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: plan claims ignore_saved_exclusions=True but SHA-256 "
                            f"{plan_sha256_live[:16]}... is not an authorized --ignore-saved-exclusions plan "
                            "created on this host (plan may have been hand-edited). "
                            "Re-generate via `cimp 10g plan --ignore-saved-exclusions`."
                        )
                    auth_g, auth_t = auth_ign
                    raw_ign_g = plan_ff_opts_raw.get("ignored_saved_gpcs")
                    raw_ign_t = plan_ff_opts_raw.get("ignored_saved_tpcs")
                    if raw_ign_g is None or raw_ign_t is None:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: --ignore-saved-exclusions plan missing ignored_saved_gpcs/tpcs binding; "
                            "re-generate the plan."
                        )
                    p_ign_g, p_ign_t, bad_ig, bad_it = parse_strict_manual_exclusions(raw_ign_g, raw_ign_t)
                    if bad_ig or bad_it or p_ign_g != auth_g or p_ign_t != auth_t:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: plan ignored_saved exclusions do not match authorized host record; "
                            "re-generate via `cimp 10g plan --ignore-saved-exclusions`."
                        )
                    allowed_g = plan_gpcs_set | auth_g
                    allowed_t = plan_tpcs_set | auth_t
                    added_gpcs = sorted(eff_burn_gpcs - allowed_g)
                    added_tpcs = sorted(t for t in (eff_burn_tpcs - allowed_t) if t[0] not in allowed_g)
                    if added_gpcs or added_tpcs:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: new saved manual exclusions were added after this "
                            f"--ignore-saved-exclusions plan was created (added GPCs={added_gpcs}, "
                            f"added TPCs={[list(x) for x in added_tpcs]}). Re-generate the plan from fresh intake."
                        )
                else:
                    missing_gpcs = sorted(eff_burn_gpcs - plan_gpcs_set)
                    missing_tpcs = sorted(
                        t for t in (eff_burn_tpcs - plan_tpcs_set) if t[0] not in plan_gpcs_set
                    )
                    if missing_gpcs or missing_tpcs:
                        raise HardwareError(
                            f"REFUSED burn on {ecid}: plan is stale and does not cover current saved manual exclusions "
                            f"(missing GPCs={missing_gpcs}, missing TPCs={[list(x) for x in missing_tpcs]}). "
                            "Re-generate the plan from fresh intake (or pass --ignore-saved-exclusions explicitly if intentionally re-enabling)."
                        )

            # Live silicon SW-IFF detection (independent of taint files or HOME)
            live_sw_reasons = detect_live_sw_iff(bank)
            if live_sw_reasons:
                raise HardwareError(
                    f"REFUSED burn on {bdf}: live volatile SW-IFF override detected on silicon "
                    f"({'; '.join(live_sw_reasons)}). Perform a full cold power cycle first."
                )

            live_sku = bank.rd(C.OPT_REGS["devida"]) & 0xFFFF
            live_pci_dev, live_subsys = _read_live_pci_ids(bdf, sim)

            # Read live 512 rows & live OPT registers BEFORE any policy or rebuild step
            _prog(f"{bdf}: Reading live 512 OTP rows and rebuilding plan from silicon...")
            live_rows = bank.read_all_rows()
            live_opt = _read_opt_regs(bank)
            live_gfw = live_opt.get("gfw_boot", 0)

            # Pre-check host-global state dir ownership BEFORE any OTP writes (catches foreign pending_verify/recovery/etc.)
            if yes_burn:
                try:
                    verify_global_state_subdirs()
                except PermissionError as exc:
                    raise HardwareError(f"REFUSED burn on {bdf}: {exc}") from exc

            # Re-run partial-burn recovery / garbled-row gate directly from live silicon BEFORE row 1 (H5)!
            # Uses plan_sha256_live hashed from the exact same bytes parsed above (no TOCTOU).
            live_iff_rec_chk = bank.rd(C.REG_IFF_RECORD)
            live_iff_lo_chk = live_iff_rec_chk & 0x1FF
            eff_iff_lo_recov = live_iff_lo_chk if (C.FF_FIRST_RECORD_ROW < live_iff_lo_chk <= C.IFF_WINDOW_LO_DEFAULT) else C.IFF_WINDOW_LO_DEFAULT
            live_recov_state = _check_partial_recovery_state(
                ecid,
                live_rows,
                ws=ws,
                recovery_ack=plan.get("recovery_ack"),
                plan_sha256=plan_sha256_live,
                require_bound_global_ack=True,
                iff_lo=eff_iff_lo_recov,
                error_cls=HardwareError,
            )

            eff_live_sku = live_sku
            if eff_live_sku not in (0x2082, 0x20F1) and live_recov_state.get("acknowledged"):
                base_sku_live = _recover_sku_from_baseline(ecid, ws, live_rows=live_rows)
                if base_sku_live in (0x2082, 0x20F1):
                    eff_live_sku = base_sku_live

            # Re-run EVERY plan-time policy gate directly from live silicon!
            _validate_burn_policy(
                ecid=ecid,
                sku_id=eff_live_sku,
                ff_opts=plan_opts,
                col_targets=sel_cols,
                pass_kind=pass_kind,
                live_gfw=live_gfw,
                live_subsys=live_subsys,
                live_pci_device=live_pci_dev,
                require_pass1_receipt=True,
                live_rows=live_rows,
                live_opt=live_opt,
                is_live_hardware=(sim is None and bank_cls is FuseBank),
            )

            # Always derive iff_lo strictly from live hardware IFF_RECORD (never trust a plan file's iff_lo!)
            live_iff_rec = bank.rd(C.REG_IFF_RECORD)
            live_iff_lo = live_iff_rec & 0x1FF
            if not (C.FF_FIRST_RECORD_ROW < live_iff_lo <= C.IFF_WINDOW_LO_DEFAULT):
                raise HardwareError(
                    f"REFUSED burn on {bdf}: live IFF_RECORD=0x{live_iff_rec:08X} has invalid "
                    f"iff_lo=0x{live_iff_lo:03X} (expected 0x{C.FF_FIRST_RECORD_ROW + 1:03X}..0x{C.IFF_WINDOW_LO_DEFAULT:03X})"
                )
            plan_iff_lo = int(plan["ff"].get("iff_lo", live_iff_lo))
            if plan_iff_lo > live_iff_lo:
                raise HardwareError(
                    f"REFUSED burn on {bdf}: plan iff_lo=0x{plan_iff_lo:03X} exceeds live silicon "
                    f"IFF_RECORD lo=0x{live_iff_lo:03X}"
                )
            iff_lo = min(live_iff_lo, plan_iff_lo) if plan_iff_lo > C.FF_FIRST_RECORD_ROW else live_iff_lo

            # Compute live defect masks (merging raw OTP fuse rows 26/27 FBP_DEFECTIVE with live OPT regs!)
            live_defmasks: dict[str, int] = {}
            for fname, ff in C.FF_FIELDS.items():
                if ff.defective_reg is not None:
                    def_key = next(k for k, a in C.OPT_REGS.items() if a == ff.defective_reg)
                    live_defmasks[fname] = live_opt[def_key] & ((1 << ff.width) - 1)
            raw_fbp_def = extract_raw_fuse_fbp_defective(live_rows)
            if raw_fbp_def:
                live_defmasks["fbp_disable"] = (live_defmasks.get("fbp_disable", 0) | raw_fbp_def) & 0xFFF
                raw_p24 = expand_fbp_pair_mask(raw_fbp_def)
                for mf in ("fbio_disable", "fbpa_disable", "rop_l2_disable"):
                    live_defmasks[mf] = (live_defmasks.get(mf, 0) | raw_p24) & 0xFFFFFF

            # Rebuild FF plan from live rows + plan options and require exact bit-for-bit match!
            live_intake = {
                "ecid": ecid,
                "ecid_hex24": ecid_hex24,
                "bdf": bdf,
                "sku_id": eff_live_sku,
                "pci_device": (
                    eff_live_sku
                    if (
                        live_recov_state.get("acknowledged")
                        and live_sku not in (0x2082, 0x20F1)
                        and live_pci_dev is not None
                        and (live_pci_dev & 0xFFFF) == (live_sku & 0xFFFF)
                    )
                    else live_pci_dev
                ),
                "iff_lo": iff_lo,
                "rows_512": [f"0x{live_rows[r]:08X}" for r in range(C.ROW_COUNT)],
                "opt_regs": {
                    k: (f"0x{eff_live_sku:08X}" if (k == "devida" and (v & 0xFFFF) not in (0x2082, 0x20F1) and live_recov_state.get("acknowledged")) else f"0x{v:08X}")
                    for k, v in live_opt.items()
                },
            }
            ff_records: list[dict[str, Any]] = []
            if not skip_ff:
                rebuilt_ff = plan_from_intake(live_intake, plan_opts)
                rebuilt_recs = rebuilt_ff["records"]
                file_sig = [(int(r["row"]), int(r["chain"]), int(r["offset"]), int(r["record"])) for r in ff_records_file]
                rebuilt_sig = [(int(r["row"]), int(r["chain"]), int(r["offset"]), int(r["record"])) for r in rebuilt_recs]
                if file_sig != rebuilt_sig:
                    raise HardwareError(
                        "REFUSED: plan FF records do not match live silicon rebuild "
                        f"(plan has {len(file_sig)} record(s), live rebuild produced {len(rebuilt_sig)} record(s); "
                        "plan file may be tampered, reordered, or stale against current rows)"
                    )
                rebuilt_targets = {k: int(v, 16) for k, v in rebuilt_ff["targets"].items()}
                ind_issues = verify_ff_plan_independent(
                    live_rows,
                    rebuilt_recs,
                    rebuilt_targets,
                    iff_lo=iff_lo,
                    defmasks=live_defmasks,
                    sku_id=eff_live_sku,
                )
                if ind_issues:
                    raise HardwareError("Independent pre-burn FF verification failed: " + "; ".join(ind_issues))
                min_free = first_free_row(live_rows, iff_lo=iff_lo)
                for r in rebuilt_recs:
                    if int(r["row"]) < min_free:
                        raise HardwareError(f"REFUSED: FF row 0x{r['row']:03X} is below first_free_row 0x{min_free:03X}")
                # Use freshly rebuilt records (never trusting JSON burn_phase labels!)
                ff_records = rebuilt_recs

            # Rebuild column ops directly from live rows and require exact bit-for-bit match!
            col_ops: list[dict[str, Any]] = []
            if not skip_column:
                rebuilt_col = plan_column_fuses(
                    live_rows,
                    sel_cols,
                    auto_safe=False,
                    allow_fp64_resume=bool(live_recov_state.get("allow_fp64_resume")),
                )
                if rebuilt_col["problems"]:
                    raise HardwareError("Live column pre-burn guard failed: " + "; ".join(rebuilt_col["problems"]))
                rebuilt_pending = [op for op in rebuilt_col["ops"] if not op["already_satisfied"]]
                file_col_sig = [(int(o["row"]), int(o["delta"])) for o in col_ops_file]
                rebuilt_col_sig = [(int(o["row"]), int(o["delta"])) for o in rebuilt_pending]
                if file_col_sig != rebuilt_col_sig:
                    raise HardwareError(
                        "REFUSED: plan column ops do not match live silicon rebuild "
                        "(plan file may be tampered, reordered, or stale; re-run `cimp 10g plan`)"
                    )
                col_ops = rebuilt_pending

            pf_before = check_burn_preflight(bank)
            receipt: dict[str, Any] = {
                "utc": utc_now(),
                "boot_id": host_binding()["boot_id"],
                "bdf": bdf,
                "ecid": ecid,
                "plan_path": str(plan_path),
                "mode": "burn" if yes_burn else "dry-run",
                "skip_ff": bool(skip_ff),
                "skip_column": bool(skip_column),
                "ff_planned": len(ff_records),
                "column_planned": len(col_ops),
                "ff_burned": [],
                "column_burned": [],
                "preflight_before": pf_before,
                "burn_order": [],
            }

            if not yes_burn:
                receipt["status"] = "dry_run_ok"
                return receipt

            # Arming executes inside the burn journal AFTER recording any recovery acknowledgment.

            # Always recompute burn_phase from raw block coordinates & old/new values (NEVER trust JSON label!)
            def _recompute_phase(rec: dict[str, Any]) -> str:
                return classify_ff_burn_phase(
                    int(rec["chain"]), int(rec["offset"]), old=int(rec.get("old", 0)), new=int(rec.get("new", 0))
                )

            pre_col_ff = [r for r in ff_records if _recompute_phase(r) == "pre_column"]
            post_col_red_ff = [r for r in ff_records if _recompute_phase(r) == "post_column_red"]
            identity_ff = [r for r in ff_records if _recompute_phase(r) == "identity_last"]

            def _burn_ff_batch(batch: list[dict[str, Any]], phase_label: str, journal) -> None:
                if not batch:
                    return
                journal.log("burn_phase_begin", phase=phase_label, count=len(batch))
                for idx, rec in enumerate(batch, 1):
                    row = int(rec["row"])
                    word = int(rec["record"])
                    _prog(f"{bdf}: [{phase_label}] Burning FF row {idx}/{len(batch)} (0x{row:03X}: {','.join(rec['fields'])})...")
                    journal.log("ff_program_begin", phase=phase_label, index=idx, row=row, word=f"0x{word:08X}", fields=rec["fields"])
                    try:
                        got = bank.burn_ff_row(row, word, iff_lo=iff_lo)
                    except BaseException as exc:
                        journal.log(
                            "ff_burn_hold_error",
                            phase=phase_label,
                            row=row,
                            word=f"0x{word:08X}",
                            error_type=type(exc).__name__,
                            error=str(exc),
                        )
                        ws.set_partial_hold(
                            ecid,
                            {
                                "kind": "ff",
                                "bdf": bdf,
                                "phase": phase_label,
                                "row": row,
                                "word": f"0x{word:08X}",
                                "error_type": type(exc).__name__,
                                "error": str(exc),
                            },
                        )
                        raise
                    entry = {
                        "phase": phase_label,
                        "row": row,
                        "record": f"0x{word:08X}",
                        "readback": f"0x{got:08X}",
                        "fields": rec["fields"],
                        "ok": got == word,
                    }
                    receipt["ff_burned"].append(entry)
                    receipt["burn_order"].append(f"ff:{phase_label}:0x{row:03X}")
                    journal.log("ff_program_done", **entry)

            burn_journal_path: Path | None = None
            with ws.new_journal("burn", f"{ecid}_{bdf}", ecid=ecid) as journal:
                burn_journal_path = journal.path
                # Journal recovery acknowledgment BEFORE arming or writing burn-in-progress marker.
                if live_recov_state.get("acknowledged") and live_recov_state.get("ack"):
                    ack_fields = {k: v for k, v in live_recov_state["ack"].items() if k != "ecid"}
                    journal.log("recovery_acknowledged", ecid=ecid, **ack_fields)
                    rec_h = ws.load_card(ecid)
                    hist = list(rec_h.get("recovery_acknowledgments") or [])
                    hist.append(dict(live_recov_state["ack"]))
                    rec_h["recovery_acknowledgments"] = hist
                    ws.save_card(ecid, rec_h)

                # Always execute the proven ffmacro arming sequence before touching OTP!
                _prog(f"{bdf}: Arming fuse controller (EN_SW=1 -> CMD_SENSE_CTRL -> SBFE=0 -> WR_SECURE=0)...")
                receipt["arm"] = arm_dsov_open_card(bank)

                pf_now = check_burn_preflight(bank)
                if pf_now:
                    raise HardwareError("Pre-flight failed after arming: " + "; ".join(pf_now))

                set_burn_in_progress(
                    ecid,
                    {
                        "kind": "ff_and_column",
                        "bdf": bdf,
                        "plan_path": str(plan_path),
                        "plan_sha256": plan_sha256_live,
                        "journal_path": str(journal.path),
                        "pre_burn_rows_512": [f"0x{live_rows[r]:08X}" for r in range(C.ROW_COUNT)],
                        "planned_ff_records": ff_records,
                        "planned_col_ops": [{"row": int(o["row"]), "delta": int(o["delta"])} for o in col_ops],
                    },
                )
                journal.log(
                    "burn_start",
                    bdf=bdf,
                    ecid=ecid,
                    plan_path=str(plan_path),
                    ff_count=len(ff_records),
                    col_count=len(col_ops),
                    phase_counts={
                        "pre_column": len(pre_col_ff),
                        "column": len(col_ops),
                        "post_column_red": len(post_col_red_ff),
                        "identity_last": len(identity_ff),
                    },
                )

                # Phase 1: Green/Yellow FF records (shaders, memory, PCIe, media/mig/nvlink)
                _burn_ff_batch(pre_col_ff, "pre_column", journal)

                # Phase 2: Column fuses (OPT_ECC_EN strictly before OPT_ROW_REMAPPER_EN, plus fp64)
                if col_ops:
                    journal.log("burn_phase_begin", phase="column", count=len(col_ops))
                    for idx, op in enumerate(col_ops, 1):
                        row = int(op["row"])
                        exp_cur = int(op["current"])
                        delta = int(op["delta"])
                        _prog(
                            f"{bdf}: [column] Burning {op['target']} {op['role']} "
                            f"{idx}/{len(col_ops)} (row {row}, delta 0x{delta:08X})..."
                        )
                        journal.log(
                            "column_program_begin",
                            index=idx,
                            target=op["target"],
                            role=op["role"],
                            row=row,
                            delta=f"0x{delta:08X}",
                        )
                        try:
                            got = bank.burn_column_delta(row, exp_cur, delta)
                        except BaseException as exc:
                            journal.log(
                                "column_burn_hold_error",
                                target=op["target"],
                                role=op["role"],
                                row=row,
                                delta=f"0x{delta:08X}",
                                error_type=type(exc).__name__,
                                error=str(exc),
                            )
                            ws.set_partial_hold(
                                ecid,
                                {
                                    "kind": "column",
                                    "bdf": bdf,
                                    "target": op["target"],
                                    "role": op["role"],
                                    "row": row,
                                    "delta": f"0x{delta:08X}",
                                    "error_type": type(exc).__name__,
                                    "error": str(exc),
                                },
                            )
                            raise
                        entry = {
                            "target": op["target"],
                            "role": op["role"],
                            "row": row,
                            "delta": f"0x{delta:08X}",
                            "readback": f"0x{got:08X}",
                            "ok": got == (exp_cur | delta),
                        }
                        receipt["column_burned"].append(entry)
                        receipt["burn_order"].append(f"col:{op['target']}:{op['role']}:row{row}")
                        journal.log("column_program_done", **entry)

                # Phase 3: Red FF records (SM-speed C2/O78 + C2/O79)
                _burn_ff_batch(post_col_red_ff, "post_column_red", journal)

                # Phase 4: Identity FF records (DEVIDA / DEVIDB) DEAD LAST!
                _burn_ff_batch(identity_ff, "identity_last", journal)

                # Post-burn full 512-row snapshot saved immediately
                _prog(f"{bdf}: Reading post-burn 512-row dump for cold-boot verification baseline...")
                post_rows = bank.read_all_rows()
                stamp = receipt["utc"].replace(":", "").replace("-", "")
                post_path = ws.card_dir(ecid) / f"post_burn_{stamp}_{bdf.replace(':', '_')}.json"
                atomic_write_json(
                    post_path,
                    {
                        "utc": receipt["utc"],
                        "bdf": bdf,
                        "ecid": ecid,
                        "rows_512": [f"0x{post_rows[r]:08X}" for r in range(C.ROW_COUNT)],
                    },
                )
                receipt["post_dump_path"] = str(post_path)
                journal.log(
                    "burn_complete",
                    ecid=ecid,
                    plan_sha256=plan_sha256_live,
                    ff_burned=len(receipt["ff_burned"]),
                    column_burned=len(receipt["column_burned"]),
                    pass_kind=pass_kind,
                    post_dump_path=str(post_path),
                )
        finally:
            bank.close()

        journal_sha256 = sha256_bytes(burn_journal_path.read_bytes()) if (burn_journal_path and burn_journal_path.is_file()) else ""
        # Persist host-global pending cold-verify gate bound to this exact burn journal & plan SHA-256!
        ws.record_burn_gate(
            ecid,
            "ff_and_column",
            details={
                "bdf": bdf,
                "plan_path": str(Path(plan_path).resolve()),
                "plan_sha256": plan_sha256_live,
                "journal_path": str(burn_journal_path) if burn_journal_path else "",
                "journal_sha256": journal_sha256,
                "post_dump_path": receipt["post_dump_path"],
                "ff_burned": len(receipt["ff_burned"]),
                "column_burned": len(receipt["column_burned"]),
                "skip_ff": bool(skip_ff),
                "skip_column": bool(skip_column),
                "pass_kind": pass_kind,
                "state_dir": str(ws.root.resolve()),
                "disable_only": bool((plan.get("ff") or {}).get("options", {}).get("disable_only")),
                "exclude_gpcs": list((plan.get("ff") or {}).get("options", {}).get("exclude_gpcs") or []),
                "exclude_tpcs": [list(t) for t in ((plan.get("ff") or {}).get("options", {}).get("exclude_tpcs") or [])],
                "pre_burn_rows_512": [f"0x{live_rows[r]:08X}" for r in range(C.ROW_COUNT)],
                "planned_ff_records": ff_records,
                "planned_col_ops": [{"row": int(o["row"]), "delta": int(o["delta"])} for o in col_ops],
            },
        )
        clear_burn_in_progress(ecid)
        receipt["status"] = "burn_complete_needs_cold_boot"
        receipt["journal_path"] = str(burn_journal_path) if burn_journal_path else ""
        receipt["journal_sha256"] = journal_sha256
        rec_path = ws.card_dir(ecid) / f"burn_receipt_{bdf.replace(':', '_')}.json"
        atomic_write_json(rec_path, receipt)
        receipt["receipt_path"] = str(rec_path)



    return receipt


def verify_cold_boot(
    bdf: str,
    plan_path: Path,
    ws: FleetWorkspace,
    *,
    post_dump_path: Path | None = None,
    allow_same_boot: bool = False,
    bank_cls=FuseBank,
) -> dict[str, Any]:
    """Verify full 512-row persistence and native OPT_* registers after ONE cold power cycle."""
    from .sim import SimFuseBank, active_sim

    sim = active_sim()
    if allow_same_boot and sim is None:
        raise HardwareError(
            "REFUSED --allow-same-boot on real hardware: cold-boot verification requires a genuine S5 cold cycle "
            "(allow_same_boot is only permitted inside simulator sessions)."
        )
    if bank_cls is FuseBank and sim is not None:
        bank_cls = SimFuseBank
    bdf = normalize_bdf(bdf)
    plan_raw_bytes = Path(plan_path).read_bytes()
    plan_sha256_actual = sha256_bytes(plan_raw_bytes)
    plan = json.loads(plan_raw_bytes.decode("utf-8"))
    ecid_plan = plan["ecid"]
    hb = host_binding()

    with hardware_lock():
        rec = ws.load_card(ecid_plan)
        global_gate = get_pending_cold_verify(ecid_plan)
        if isinstance(global_gate, dict) and "corrupt_state_file" in global_gate:
            raise HardwareError(f"REFUSED cold verify for {ecid_plan}: corrupt pending_cold_verify gate ({global_gate})")
        ws_gate, _ = _prune_and_merge_ledgered_ws_gate(
            ecid_plan, rec, ws, global_gate, action_label="cold verify"
        )
        if global_gate is not None and ws_gate is not None:
            g_det = global_gate.get("details") if isinstance(global_gate.get("details"), dict) else {}
            w_det = ws_gate.get("details") if isinstance(ws_gate.get("details"), dict) else {}
            g_id = (str(global_gate.get("kind") or ""), str(global_gate.get("boot_id") or ""), str(g_det.get("plan_sha256") or "").lower())
            w_id = (str(ws_gate.get("kind") or ""), str(ws_gate.get("boot_id") or ""), str(w_det.get("plan_sha256") or "").lower())
            if g_id != w_id:
                g_pp = str(g_det.get("plan_path") or "PLAN_JSON")
                w_pp = str(w_det.get("plan_path") or "PLAN_JSON")
                g_sd = str(g_det.get("state_dir") or "").strip() or "STATE_DIR"
                g_cmd = _format_burn_verify_cmd(str(g_det.get("bdf") or bdf), g_det.get("plan_path"), g_sd)
                w_cmd = _format_burn_verify_cmd(str(w_det.get("bdf") or bdf), w_det.get("plan_path"), ws.root)
                raise HardwareError(
                    f"REFUSED cold verify for {ecid_plan}: conflicting host-global pending gate ({g_id}, plan={g_pp}) "
                    f"vs workspace pending gate ({w_id}, plan={w_pp}). "
                    f"Recovery: verify the host-global gate in its owning workspace first (`{g_cmd}`), "
                    f"then verify the workspace gate (`{w_cmd}`)."
                )
        gate = global_gate if global_gate is not None else ws_gate
        if gate is not None:
            if not allow_same_boot and gate.get("boot_id") == hb["boot_id"]:
                raise HardwareError(
                    f"Host boot_id ({hb['boot_id']}) has NOT changed since burn - perform a full S5 cold power cycle first!"
                )
            gate_plan_sha_pre = str((gate.get("details") or {}).get("plan_sha256") or "")
            if gate_plan_sha_pre and gate_plan_sha_pre != plan_sha256_actual:
                raise HardwareError(
                    f"REFUSED cold verify for {ecid_plan}: plan SHA-256 ({plan_sha256_actual[:12]}...) does not match "
                    f"the burned pending plan ({gate_plan_sha_pre[:12]}...). Verify using the exact plan file that was burned."
                )

        bank = bank_cls(bdf, allow_writes=False)
        try:
            ecid, _, _ = read_ecid(bank)
            if ecid != ecid_plan:
                raise HardwareError(f"ECID mismatch during cold verify on {bdf}: live={ecid}, plan={ecid_plan}")
            live_sw_reasons = detect_live_sw_iff(bank)
            if live_sw_reasons:
                raise HardwareError(
                    f"REFUSED cold verify on {bdf}: live volatile SW-IFF override detected on silicon "
                    f"({'; '.join(live_sw_reasons)}). Perform a full S5 cold power cycle first."
                )
            rows, rir_rows = bank.read_all_rows_two_pass()
            opt_regs = _read_opt_regs(bank)

            row_mismatches: list[dict[str, Any]] = []
            for ff_rec in plan["ff"]["records"]:
                r = int(ff_rec["row"])
                exp = int(ff_rec["record"])
                if rows[r] != exp:
                    row_mismatches.append({"row": r, "expected": f"0x{exp:08X}", "got": f"0x{rows[r]:08X}"})

            eff_post_dump = post_dump_path
            if (
                eff_post_dump is None
                and isinstance(gate, dict)
                and gate.get("kind") != "rir"
                and not str((gate.get("details") or {}).get("plan_sha256") or "")
            ):
                _g_pd = str((gate.get("details") or {}).get("post_dump_path") or "").strip()
                if _g_pd:
                    eff_post_dump = Path(_g_pd)
            if eff_post_dump is not None:
                pd_p = Path(eff_post_dump)
                if pd_p.is_symlink():
                    row_mismatches.append({"row": -1, "expected": "regular post_dump file", "got": f"symlink:{pd_p}"})
                elif pd_p.is_file():
                    try:
                        pd = json.loads(pd_p.read_text(encoding="utf-8"))
                        post_rows = [int(x, 16) for x in pd["rows_512"]]
                    except (OSError, ValueError, KeyError, TypeError) as exc:
                        row_mismatches.append({"row": -1, "expected": "valid post_dump JSON rows_512", "got": f"malformed:{exc}"})
                    else:
                        if len(post_rows) != C.ROW_COUNT:
                            row_mismatches.append({"row": -1, "expected": f"{C.ROW_COUNT} rows", "got": str(len(post_rows))})
                        else:
                            for r in range(C.ROW_COUNT):
                                if rows[r] != post_rows[r]:
                                    row_mismatches.append({"row": r, "expected": f"0x{post_rows[r]:08X}", "got": f"0x{rows[r]:08X}"})

            crc_val = bank.rd(C.REG_CRC_STATUS) & 0xFF
            crc_ok = crc_val == 0x55

            gpc = opt_regs["gpc_disable"] & 0xFF
            tpcs = [opt_regs[f"tpc_gpc{i}_disable"] & 0xFF for i in range(8)]
            tpc_act, sm_act = sm_count_from_masks(gpc, tpcs)
            exp_sm = int(plan["ff"]["summary"]["sm_after"])
            ff_opts_v = plan["ff"].get("options") or {}
            check_sm = bool(
                ff_opts_v.get("include_shaders", True)
                or ff_opts_v.get("disable_only", False)
                or ff_opts_v.get("tpc_exclude_only", False)
            )
            sm_ok = (sm_act == exp_sm) if check_sm else True
            if check_sm and "gpc_disable" in plan["ff"].get("targets", {}):
                exp_gpc = int(plan["ff"]["targets"]["gpc_disable"], 16) & 0xFF
                if gpc != exp_gpc:
                    sm_ok = False

            speeds = [opt_regs[k] for k in _SM_SPEED_OPT_KEYS]
            sm_speed_ok = all(s == 0 for s in speeds) if plan["ff"]["options"].get("include_smspeed", True) else True

            pcie_ok = (
                (opt_regs["disable_gen3_speed"] & 1) == 0
                and (opt_regs["pcie_boot_gen3_dis"] & 1) == 0
            ) if plan["ff"]["options"].get("include_pcie", True) else True

            fbp_str = f"0x{opt_regs['fbp_disable'] & 0xFFF:03X}"
            fbp_ok = fbp_str == plan["ff"]["summary"]["fbp_after"]

            devida_str = f"0x{opt_regs['devida'] & 0xFFFF:04X}"
            devida_ok = devida_str == plan["ff"]["summary"]["devida_after"]
            devidb_ok = True
            if "devidb" in plan["ff"]["targets"]:
                exp_db = int(plan["ff"]["targets"]["devidb"], 16)
                devidb_ok = (opt_regs["devidb"] & 0xFFFF) == exp_db

            gate_det_pre = (
                gate.get("details")
                if isinstance(gate, dict) and isinstance(gate.get("details"), dict)
                else {}
            )
            plan_col_targets = tuple((plan.get("column") or {}).get("selected_targets") or ())
            plan_col_pending = int((plan.get("column") or {}).get("pending_count", 0))
            gate_skipped_cols = False
            if isinstance(gate, dict) and gate.get("kind") == "ff_and_column":
                if gate_det_pre.get("skip_column") is True:
                    gate_skipped_cols = True
                elif (
                    plan_col_pending > 0
                    and "column_burned" in gate_det_pre
                    and int(gate_det_pre.get("column_burned", -1)) == 0
                    and len(gate_det_pre.get("planned_col_ops") or []) == 0
                ):
                    # Recovery for already-locked gates created by earlier builds with `burn --skip-column`
                    gate_skipped_cols = True
            eff_col_targets = () if gate_skipped_cols else plan_col_targets
            col_verify = verify_column_fuses_cold(
                rows,
                opt_regs,
                eff_col_targets,
                auto_safe=True,
            )
            if gate_skipped_cols:
                col_verify["skipped_by_burn_gate"] = True
                col_verify["skipped_plan_targets"] = list(plan_col_targets)

            passed = (
                (not row_mismatches)
                and crc_ok
                and sm_ok
                and sm_speed_ok
                and pcie_ok
                and devida_ok
                and devidb_ok
                and fbp_ok
                and col_verify["verified"]
            )
            result = {
                "schema": "cimp-10g-cold-verify-v3",
                "gate_cleared": False,
                "gate_clear_reason": "verify_failed",
                "utc": utc_now(),
                "host": hb,
                "bdf": bdf,
                "ecid": ecid,
                "passed": passed,
                "row_mismatches": row_mismatches,
                "crc_status": f"0x{crc_val:02X}",
                "crc_ok": crc_ok,
                "dsov": bank.rd(C.REG_DSOV) & 1,
                "gpcs_active": 8 - popcount(gpc),
                "tpcs_active": tpc_act,
                "sms_active": sm_act,
                "sm_ok": sm_ok,
                "fbp_disable": fbp_str,
                "fbp_ok": fbp_ok,
                "devida": devida_str,
                "devida_ok": devida_ok,
                "sm_speed_full": all(s == 0 for s in speeds),
                "pcie_ok": pcie_ok,
                "lnkcap2": f"0x{opt_regs['lnkcap2']:08X}",
                "live_gen": (opt_regs["lnksta"] >> 16) & 0xF,
                "live_width": (opt_regs["lnksta"] >> 20) & 0x3F,
                "column": col_verify,
            }
            plan_ff_opts = plan["ff"].get("options") or {}
            gate_det = (gate or {}).get("details") if isinstance(gate, dict) else {}
            gate_det = gate_det if isinstance(gate_det, dict) else {}
            gate_sd_raw = str(gate_det.get("state_dir") or "").strip() if isinstance(gate, dict) else ""
            _is_dis_gate = (
                bool(plan_ff_opts.get("disable_only"))
                or bool(gate_det.get("disable_only"))
                or str(gate_det.get("pass_kind") or "") == "disable_only"
            )
            _has_open_rec = get_global_pre_burn_recovery(ecid) is not None
            if (
                passed
                and isinstance(gate, dict)
                and gate_sd_raw
                and Path(gate_sd_raw).resolve() != ws.root.resolve()
                and (_is_dis_gate or _has_open_rec)
            ):
                result["gate_cleared"] = False
                result["gate_clear_reason"] = "wrong_workspace_state_dir"
                result["receipt_path"] = None
                _fix_ws_cmd = _format_burn_verify_cmd(bdf, plan_path, gate_sd_raw)
                result.setdefault("warnings", []).append(
                    f"pending burn gate belongs to workspace {Path(gate_sd_raw).resolve()}, not {ws.root.resolve()}; "
                    f"gate was NOT cleared and nothing was persisted here. Re-run `{_fix_ws_cmd}`."
                )
                return result

            out_path = ws.card_dir(ecid) / f"cold_verify_{bdf.replace(':', '_')}.json"
            result["receipt_path"] = str(out_path)
            if passed:
                # Record host-global Pass-1 cold-verify receipt ONLY when bound to a real Pass-1 burn journal
                # from an earlier boot with full Pass-1 silicon readback (DEVIDA/B=0x20F1, SM-speed=0, ff_burned>=1).
                new_devid = opt_regs["devida"] & 0xFFFF
                new_devidb = opt_regs["devidb"] & 0xFFFF
                p1_burn_boot = str((gate or {}).get("boot_id") or "") if isinstance(gate, dict) else ""
                p1_ff_burned = int(gate_det.get("ff_burned", 0))
                p1_plan_sha = str(gate_det.get("plan_sha256") or "")
                p1_journal_path = str(gate_det.get("journal_path") or "")
                p1_journal_sha = str(gate_det.get("journal_sha256") or "")
                is_pass1_plan = (
                    plan.get("pass_kind") == "pass1_a100_40g_ff"
                    or (plan["ff"].get("options") or {}).get("rebrand") == "a100-40g"
                )
                journal_valid = False
                if p1_journal_path and p1_journal_sha:
                    jp_chk = Path(p1_journal_path)
                    if not jp_chk.is_symlink() and jp_chk.is_file():
                        journal_valid = sha256_bytes(jp_chk.read_bytes()) == p1_journal_sha
                if (
                    global_gate is not None
                    and is_pass1_plan
                    and not allow_same_boot
                    and new_devid == 0x20F1
                    and new_devidb == 0x20F1
                    and result["sm_speed_full"]
                    and len(plan["ff"]["records"]) > 0
                    and p1_ff_burned >= len(plan["ff"]["records"])
                    and p1_plan_sha == plan_sha256_actual
                    and bool(p1_burn_boot)
                    and p1_burn_boot not in ("prior_boot", "unknown", hb["boot_id"])
                    and journal_valid
                ):
                    expected_ff_attest = [
                        {"row": int(r["row"]), "record": f"0x{int(r['record']):08X}"}
                        for r in plan["ff"]["records"]
                    ]
                    p1_path = record_pass1_cold_verify_receipt(
                        ecid,
                        {
                            "verified_cold_boot": True,
                            "pass1_burn_boot_id": p1_burn_boot,
                            "cold_verify_boot_id": hb["boot_id"],
                            "devida": devida_str,
                            "devidb": f"0x{new_devidb:04X}",
                            "gfw_boot": f"0x{opt_regs['gfw_boot']:08X}",
                            "ff_burned": p1_ff_burned,
                            "plan_sha256": plan_sha256_actual,
                            "expected_ff_records": expected_ff_attest,
                            "journal_path": p1_journal_path,
                            "journal_sha256": p1_journal_sha,
                            "expected_sm_count": sm_act,
                            "receipt_path": str(out_path),
                        },
                    )
                    result["pass1_receipt_path"] = str(p1_path)
                    result["pass1_receipt_minted"] = True
                elif is_pass1_plan:
                    existing_p1 = get_pass1_cold_verify_receipt(ecid)
                    has_valid_existing_p1 = False
                    if existing_p1 is not None:
                        try:
                            _validate_pass1_receipt_for_pass2(
                                ecid, existing_p1, hb, live_opt=opt_regs, live_rows=rows
                            )
                            has_valid_existing_p1 = True
                        except (HardwareError, ValueError, TypeError, KeyError, OSError, UnicodeDecodeError):
                            has_valid_existing_p1 = False
                    if has_valid_existing_p1 and (gate is None or global_gate is None):
                        result["pass1_receipt_already_present"] = True
                    else:
                        result["pass1_receipt_minted"] = False
                        if gate is None:
                            result["pass1_receipt_not_minted_reason"] = (
                                "no_pending_gate_to_mint_host_global_pass1_receipt"
                            )
                        elif global_gate is None:
                            result["pass1_receipt_not_minted_reason"] = (
                                "workspace_only_pending_gate_cannot_mint_host_global_pass1_receipt"
                            )
                        elif allow_same_boot or p1_burn_boot in ("", "prior_boot", "unknown", hb["boot_id"]):
                            result["pass1_receipt_not_minted_reason"] = "same_boot_or_missing_burn_boot_id"
                        elif new_devid != 0x20F1 or new_devidb != 0x20F1 or not result["sm_speed_full"]:
                            result["pass1_receipt_not_minted_reason"] = "silicon_not_pass1_a100_40g_ready"
                        elif not journal_valid:
                            result["pass1_receipt_not_minted_reason"] = "pass1_journal_missing_or_hash_mismatch"
                        else:
                            result["pass1_receipt_not_minted_reason"] = "pass1_plan_or_ff_count_mismatch"

                gate_col_burned = int(gate_det.get("column_burned") or 0)
                gate_burned_any = (p1_ff_burned + gate_col_burned) >= 1
                gate_matched_plan = (
                    isinstance(gate, dict)
                    and gate.get("kind") != "rir"
                    and bool(p1_plan_sha)
                    and p1_plan_sha == plan_sha256_actual
                )
                gate_plan_path = str(gate_det.get("plan_path") or "").strip()
                gate_ff_raw = gate_det.get("ff_burned")
                gate_col_raw = gate_det.get("column_burned")
                plan_ff_cnt = len(plan["ff"]["records"])
                plan_col_cnt = len([op for op in plan["column"]["ops"] if not op.get("already_satisfied")])
                legacy_path_ok = (
                    bool(gate_plan_path)
                    and not Path(plan_path).is_symlink()
                    and not Path(gate_plan_path).is_symlink()
                    and os.path.realpath(str(plan_path)) == os.path.realpath(gate_plan_path)
                )
                legacy_ff_ok = isinstance(gate_ff_raw, int) and not isinstance(gate_ff_raw, bool) and gate_ff_raw == plan_ff_cnt
                legacy_col_ok = (
                    True
                    if gate_skipped_cols and isinstance(gate_col_raw, int) and not isinstance(gate_col_raw, bool) and gate_col_raw == 0
                    else (
                        (plan_col_cnt == 0)
                        if gate_col_raw is None
                        else (isinstance(gate_col_raw, int) and not isinstance(gate_col_raw, bool) and gate_col_raw == plan_col_cnt)
                    )
                )
                gate_post_dump = str(gate_det.get("post_dump_path") or "").strip()
                legacy_post_dump_ok = False
                if gate_post_dump:
                    _lpd = Path(gate_post_dump)
                    if not _lpd.is_symlink() and _lpd.is_file():
                        try:
                            _lpd_obj = json.loads(_lpd.read_text(encoding="utf-8"))
                            _lpd_rows = [int(x, 16) for x in _lpd_obj["rows_512"]]
                            _plan_ff_in_dump = all(
                                _lpd_rows[int(fr["row"])] == int(fr["record"])
                                for fr in plan["ff"]["records"]
                            )
                            _plan_col_in_dump = True if gate_skipped_cols else all(
                                (_lpd_rows[int(op["row"])] & int(op["delta"])) == int(op["delta"])
                                for op in plan["column"]["ops"]
                                if not op.get("already_satisfied")
                            )
                            legacy_post_dump_ok = (
                                len(_lpd_rows) == C.ROW_COUNT
                                and all(rows[r] == _lpd_rows[r] for r in range(C.ROW_COUNT))
                                and _plan_ff_in_dump
                                and _plan_col_in_dump
                            )
                        except (OSError, ValueError, KeyError, TypeError):
                            legacy_post_dump_ok = False
                legacy_gate_no_sha = (
                    isinstance(gate, dict)
                    and gate.get("kind") != "rir"
                    and not p1_plan_sha
                    and legacy_path_ok
                    and legacy_ff_ok
                    and legacy_col_ok
                    and legacy_post_dump_ok
                )
                pre_clear_ok = True

                # Persist --disable-only explicit GPC/TPC exclusions BEFORE clearing the pending gate
                # (and also idempotently on a passing re-verify with no gate) into BOTH workspace and
                # host-global manual_exclusions so neither I/O errors nor workspace switches can drop them.
                if pre_clear_ok and (gate_matched_plan or gate is None) and plan_ff_opts.get("disable_only"):
                    eg_set, et_set, bad_plan_g, bad_plan_t = _parse_strict_manual_exclusions(
                        plan_ff_opts.get("exclude_gpcs"), plan_ff_opts.get("exclude_tpcs")
                    )
                    if bad_plan_g or bad_plan_t:
                        pre_clear_ok = False
                        result["exclusions_persisted"] = False
                        result["gate_cleared"] = False
                        result["gate_clear_reason"] = "malformed_plan_exclusions"
                        result.setdefault("warnings", []).append(
                            f"refused persisting malformed plan exclusions (gpcs={bad_plan_g!r}, tpcs={bad_plan_t!r})"
                        )
                    elif eg_set or et_set:
                        # EDITOPT protection: claimed exclusions must actually be disabled in live cold silicon,
                        # and on a gate-None re-verify the plan SHA must match an authentic recorded/ledgered burn.
                        not_dis = _exclusions_disabled_in_opt(opt_regs, eg_set, et_set)
                        sha_untrusted = False
                        if gate is None and not not_dis:
                            _rec_chk = ws.load_card(ecid)
                            _known_shas = {
                                str(_rec_chk.get("latest_plan_sha256") or "").strip().lower(),
                                str(_rec_chk.get("last_verified_plan_sha256") or "").strip().lower(),
                            }
                            _g_ex_chk = None
                            try:
                                _g_ex_chk = get_global_manual_exclusions(ecid)
                            except Exception:
                                _g_ex_chk = None
                            if isinstance(_g_ex_chk, dict):
                                _known_shas.update(
                                    str(x).strip().lower() for x in (_g_ex_chk.get("plan_sha256s") or []) if x
                                )
                            _known_shas.discard("")
                            _in_ledger = is_plan_sha_in_cleared_ledger(ecid, plan_sha256_actual)
                            if (not _in_ledger) and (plan_sha256_actual not in _known_shas):
                                sha_untrusted = True
                        if not_dis or sha_untrusted:
                            pre_clear_ok = False
                            result["exclusions_persisted"] = False
                            result["gate_cleared"] = False
                            result["gate_clear_reason"] = (
                                "plan_exclusions_not_disabled_on_silicon" if not_dis else "unverified_reverify_plan_sha"
                            )
                            if not_dis:
                                result.setdefault("warnings", []).append(
                                    f"refused persisting --disable-only exclusions not disabled on live cold silicon: {', '.join(not_dis)}"
                                )
                            else:
                                result.setdefault("warnings", []).append(
                                    "refused persisting --disable-only exclusions from an unrecorded/edited plan copy during gate-None re-verify"
                                )
                        else:
                            try:
                                rec_ex = ws.load_card(ecid)
                                prev_gpcs, prev_tpcs, malformed_g, malformed_t = _parse_strict_manual_exclusions(
                                    rec_ex.get("manual_exclude_gpcs"), rec_ex.get("manual_exclude_tpcs")
                                )
                                if malformed_g or malformed_t:
                                    q_prev = rec_ex.get("malformed_manual_exclusions_quarantine")
                                    q_obj = dict(q_prev) if isinstance(q_prev, dict) else {}
                                    if malformed_g:
                                        q_g = list(q_obj.get("manual_exclude_gpcs") or [])
                                        for mg in malformed_g:
                                            if mg not in q_g:
                                                q_g.append(mg)
                                            result.setdefault("warnings", []).append(
                                                f"quarantined malformed manual_exclude_gpcs entry {mg!r} in malformed_manual_exclusions_quarantine"
                                            )
                                        q_obj["manual_exclude_gpcs"] = q_g
                                    if malformed_t:
                                        q_t = list(q_obj.get("manual_exclude_tpcs") or [])
                                        for mt in malformed_t:
                                            if mt not in q_t:
                                                q_t.append(mt)
                                            result.setdefault("warnings", []).append(
                                                f"quarantined malformed manual_exclude_tpcs entry {mt!r} in malformed_manual_exclusions_quarantine"
                                            )
                                        q_obj["manual_exclude_tpcs"] = q_t
                                    rec_ex["malformed_manual_exclusions_quarantine"] = q_obj
                                # Persist ONLY this plan's verified exclusions into host-global (never stale
                                # card.json entries from this workspace that could resurrect tombstoned exclusions).
                                save_global_manual_exclusions(
                                    ecid,
                                    sorted(eg_set),
                                    [[g, t] for g, t in sorted(et_set)],
                                    plan_sha256=plan_sha256_actual,
                                    state_dir=str(ws.root.resolve()),
                                    replace_gpcs=False,
                                    replace_tpcs=False,
                                )
                                g_after = get_global_manual_exclusions(ecid) or {}
                                g_after_g, g_after_t, _, _ = parse_strict_manual_exclusions(
                                    g_after.get("manual_exclude_gpcs"), g_after.get("manual_exclude_tpcs")
                                )
                                tomb_g, tomb_t, _, _ = parse_strict_manual_exclusions(
                                    g_after.get("explicitly_cleared_gpcs"), g_after.get("explicitly_cleared_tpcs")
                                )
                                rec_ex["manual_exclude_gpcs"] = sorted((prev_gpcs - tomb_g) | g_after_g | eg_set)
                                rec_ex["manual_exclude_tpcs"] = [
                                    [g, t] for g, t in sorted((prev_tpcs - tomb_t) | g_after_t | et_set)
                                ]
                                rec_ex["last_verified_plan_sha256"] = plan_sha256_actual
                                ws.save_card(ecid, rec_ex)
                                result["exclusions_persisted"] = True
                            except Exception as _ex_exc:
                                pre_clear_ok = False
                                result["exclusions_persisted"] = False
                                result["gate_cleared"] = False
                                result["gate_clear_reason"] = "manual_exclusion_persistence_failed"
                                _fix_ex_cmd = _format_burn_verify_cmd(bdf, plan_path, ws.root)
                                _g_ex_path = global_manual_exclusions_path(ecid)
                                _ex_msg = str(_ex_exc)
                                if ("host-global" in _ex_msg) or (str(_g_ex_path) in _ex_msg):
                                    _repair_hint = f"Repair or remove host-global manual_exclusions file {_g_ex_path}"
                                else:
                                    _repair_hint = "Free disk space or repair card.json"
                                result.setdefault("warnings", []).append(
                                    f"failed to persist --disable-only manual exclusions before clearing gate ({_ex_exc}); "
                                    "pending gate was NOT cleared so subsequent shader plans cannot re-enable excluded TPCs/GPCs. "
                                    f"{_repair_hint} and re-run `{_fix_ex_cmd}`."
                                )

                # Evaluate pre-burn recovery state BEFORE clearing the gate so intermediate-burn chaining
                # cannot leave unchained recovery state behind a cleared gate (RECFAIL).
                g_rec_now = get_global_pre_burn_recovery(ecid)
                rec_matches_this_verify = False
                rec_orig_sha_done = ""
                need_chain_recovery = False
                if (
                    pre_clear_ok
                    and gate_matched_plan
                    and gate_burned_any
                    and isinstance(g_rec_now, dict)
                    and "corrupt_recovery_file" not in g_rec_now
                ):
                    rec_orig_sha = str(g_rec_now.get("plan_sha256") or "")
                    rec_last_sha = str(g_rec_now.get("latest_plan_sha256") or "")
                    plan_orig_sha = str(plan.get("recovery_origin_plan_sha256") or "")
                    orig_cols = list(g_rec_now.get("planned_col_ops") or [])
                    orig_cols_satisfied = all(
                        (rows.get(int(op["row"]), 0) & int(op["delta"])) == int(op["delta"])
                        for op in orig_cols
                        if "row" in op and "delta" in op
                    )
                    fp64_still_asym = (((rows.get(6, 0) >> 27) & 1) != ((rows.get(7, 0) >> 27) & 1))
                    g_ack_v = get_global_recovery_ack(ecid)
                    is_acked_plan = (
                        isinstance(g_ack_v, dict)
                        and "corrupt_recovery_ack_file" not in g_ack_v
                        and str(g_ack_v.get("ecid") or "") == ecid
                        and str(g_ack_v.get("plan_sha256") or "") == plan_sha256_actual
                    )
                    if (
                        (rec_orig_sha and (plan_sha256_actual == rec_orig_sha or plan_orig_sha == rec_orig_sha))
                        or (rec_last_sha and plan_sha256_actual == rec_last_sha)
                    ):
                        if (is_acked_plan and not fp64_still_asym) or (orig_cols_satisfied and not fp64_still_asym):
                            rec_matches_this_verify = True
                            rec_orig_sha_done = rec_orig_sha or plan_sha256_actual
                    if not rec_matches_this_verify and isinstance(gate_det.get("pre_burn_rows_512"), list):
                        need_chain_recovery = True

                if pre_clear_ok and need_chain_recovery:
                    try:
                        # An unrelated plan (e.g. --disable-only) burned and cold-verified while Pass-2 recovery
                        # remains open: chain its verified rows BEFORE clearing the gate so recovery cannot go unchained.
                        set_global_pre_burn_recovery(
                            ecid,
                            pre_burn_rows_512=list(gate_det["pre_burn_rows_512"]),
                            planned_ff_records=list(gate_det.get("planned_ff_records") or []),
                            planned_col_ops=list(gate_det.get("planned_col_ops") or []),
                            plan_path=str(Path(plan_path).resolve()),
                            plan_sha256=plan_sha256_actual,
                            reason="verified_intermediate_burn",
                        )
                        rec_ws_ch = ws.load_card(ecid)
                        if rec_ws_ch.get("pre_burn_clean_rows_512"):
                            ws_atts = list(rec_ws_ch.get("interrupted_burn_attempts") or [])
                            if not ws_atts:
                                ws_atts.append({
                                    "plan_sha256": str(rec_ws_ch.get("interrupted_burn_plan_sha256") or ""),
                                    "pre_burn_rows_512": list(rec_ws_ch["pre_burn_clean_rows_512"]),
                                    "planned_ff_records": list(rec_ws_ch.get("interrupted_burn_plan_records") or []),
                                    "planned_col_ops": list(rec_ws_ch.get("interrupted_burn_col_ops") or []),
                                })
                            ws_atts.append({
                                "utc": utc_now(),
                                "plan_path": str(Path(plan_path).resolve()),
                                "plan_sha256": plan_sha256_actual,
                                "pre_burn_rows_512": list(gate_det["pre_burn_rows_512"]),
                                "planned_ff_records": list(gate_det.get("planned_ff_records") or []),
                                "planned_col_ops": list(gate_det.get("planned_col_ops") or []),
                            })
                            rec_ws_ch["interrupted_burn_attempts"] = ws_atts
                            ws.save_card(ecid, rec_ws_ch)
                    except Exception as _chain_exc:
                        pre_clear_ok = False
                        result["gate_cleared"] = False
                        result["gate_clear_reason"] = "recovery_chain_persistence_failed"
                        result.setdefault("warnings", []).append(
                            f"failed to chain verified intermediate burn into pre-burn recovery before clearing gate ({_chain_exc}); "
                            f"pending gate was NOT cleared. Resolve storage error and re-run `{_format_burn_verify_cmd(bdf, plan_path, ws.root)}`."
                        )

                if not pre_clear_ok:
                    pass
                elif gate is None or gate_matched_plan or legacy_gate_no_sha:
                    cleared_now = ws.clear_cold_verify(
                        ecid,
                        summary={
                            "sms_active": sm_act,
                            "devida": result["devida"],
                            "receipt": str(out_path),
                            "column_skipped_by_burn_gate": bool(gate_skipped_cols),
                        },
                        expected_gate=gate,
                        expect_no_gate=(gate is None),
                    )
                    result["gate_cleared"] = bool(cleared_now)
                    if not cleared_now:
                        result["gate_clear_reason"] = "pending_gate_changed_concurrently"
                    elif gate is None:
                        result["gate_clear_reason"] = "no_pending_gate"
                    elif legacy_gate_no_sha:
                        result["gate_clear_reason"] = "legacy_gate_cleared"
                    else:
                        result["gate_clear_reason"] = "matched_plan_cleared"
                else:
                    result["gate_cleared"] = False
                    result["gate_clear_reason"] = "pending_gate_plan_mismatch_or_post_dump_invalid"
                try:
                    atomic_write_json(out_path, result)
                except Exception as _rcpt_exc:
                    result.setdefault("warnings", []).append(
                        f"could not persist cold-verify receipt ({out_path}): {_rcpt_exc}"
                    )

                # Clear completed pre-burn recovery after the gate clears (failing closed if clear fails).
                try:
                    if result.get("gate_cleared") and rec_matches_this_verify:
                        clear_global_pre_burn_recovery(ecid, completed_origin_sha=rec_orig_sha_done)
                        rec_clr = ws.load_card(ecid)
                        changed_clr = False
                        for rk in (
                            "pre_burn_clean_rows_512",
                            "interrupted_burn_plan_records",
                            "interrupted_burn_col_ops",
                            "interrupted_burn_plan_sha256",
                            "interrupted_burn_attempts",
                        ):
                            if rk in rec_clr:
                                del rec_clr[rk]
                                changed_clr = True
                        if changed_clr:
                            ws.save_card(ecid, rec_clr)
                except Exception as _rec_exc:
                    result.setdefault("warnings", []).append(
                        f"skipped pre-burn recovery clear after gate clear: {_rec_exc}"
                    )

                # Prune ONLY on a matched pending gate clear (never gate-None re-verify!), and ONLY
                # saved exclusions that were DISABLED in this gate's pre-burn rows and are ENABLED now.
                if (
                    result.get("gate_cleared")
                    and gate_matched_plan
                    and isinstance(gate, dict)
                    and bool(plan_ff_opts.get("ignore_saved_exclusions"))
                    and not bool(plan_ff_opts.get("disable_only"))
                    and not bool(plan_ff_opts.get("tpc_exclude_only"))
                ):
                    try:
                        pre_rows_raw = gate_det.get("pre_burn_rows_512")
                        if not isinstance(pre_rows_raw, list) or len(pre_rows_raw) != C.ROW_COUNT:
                            result.setdefault("warnings", []).append(
                                "skipped pruning re-enabled exclusions: pending gate lacked pre_burn_rows_512 baseline"
                            )
                        else:
                            from .ff_plan import get_field, replay_ff
                            pre_rows_int = {
                                ri: (int(v, 16) if isinstance(v, str) else int(v)) & 0xFFFFFFFF
                                for ri, v in enumerate(pre_rows_raw)
                            }
                            pre_blk = replay_ff(pre_rows_int)
                            pre_gpc_mask = get_field(pre_blk, "gpc_disable") & 0xFF
                            pre_tpc_masks = [get_field(pre_blk, f"tpc_gpc{gi}_disable") & 0xFF for gi in range(8)]
                            cur_eff_g, cur_eff_t, _ = effective_manual_exclusions(ws, ecid)
                            # Restrict candidates strictly to exclusions that were disabled BEFORE this burn!
                            pre_dis_g = {g for g in cur_eff_g if ((pre_gpc_mask >> g) & 1)}
                            pre_dis_t = {
                                (g, t)
                                for (g, t) in cur_eff_t
                                if ((pre_gpc_mask >> g) & 1) or ((pre_tpc_masks[g] >> t) & 1)
                            }
                            act_g, act_t = _active_exclusions_in_opt(opt_regs, pre_dis_g, pre_dis_t)
                            if act_g or act_t:
                                save_global_manual_exclusions(
                                    ecid,
                                    exclude_gpcs=None,
                                    exclude_tpcs=None,
                                    plan_sha256=plan_sha256_actual,
                                    state_dir=str(ws.root.resolve()),
                                    remove_gpcs=sorted(act_g) if act_g else None,
                                    remove_tpcs=[[g, t] for g, t in sorted(act_t)] if act_t else None,
                                )
                                rec_pr = ws.load_card(ecid)
                                p_g0, p_t0, _, _ = parse_strict_manual_exclusions(
                                    rec_pr.get("manual_exclude_gpcs"), rec_pr.get("manual_exclude_tpcs")
                                )
                                if act_g:
                                    rec_pr["manual_exclude_gpcs"] = sorted(p_g0 - act_g)
                                if act_t:
                                    rec_pr["manual_exclude_tpcs"] = [[g, t] for g, t in sorted(p_t0 - act_t)]
                                ws.save_card(ecid, rec_pr)
                                result["exclusions_pruned_active"] = {
                                    "gpcs": sorted(act_g),
                                    "tpcs": [list(x) for x in sorted(act_t)],
                                }
                                try:
                                    atomic_write_json(out_path, result)
                                except Exception:
                                    pass
                    except Exception as _pr_exc:
                        result.setdefault("warnings", []).append(
                            f"skipped pruning re-enabled exclusions after gate clear: {_pr_exc}"
                        )

                try:
                    if result.get("gate_cleared"):
                        rec_sm = ws.load_card(ecid)
                        rec_sm["expected_sm_count"] = sm_act
                        rec_sm["last_cold_verify_path"] = str(out_path)
                        ws.save_card(ecid, rec_sm)
                except Exception as _sm_exc:
                    result.setdefault("warnings", []).append(
                        f"skipped card expected_sm_count update after gate clear: {_sm_exc}"
                    )

                try:
                    rec_cur = ws.load_card(ecid)
                    prev_in = rec_cur.get("latest_intake") if result.get("gate_cleared") else None
                    snap = None
                    if prev_in and Path(prev_in).exists():
                        try:
                            snap = json.loads(Path(prev_in).read_text(encoding="utf-8"))
                        except (OSError, ValueError, TypeError) as _in_exc:
                            snap = None
                            result.setdefault("warnings", []).append(
                                f"skipped latest_intake refresh ({prev_in}): {_in_exc}"
                            )
                    if isinstance(snap, dict):
                        snap["utc"] = result["utc"]
                        snap["host"] = hb
                        snap["dsov"] = result["dsov"]
                        snap["devida"] = result["devida"]
                        snap["devidb"] = f"0x{opt_regs['devidb'] & 0xFFFF:04X}"
                        snap["gfw_boot"] = f"0x{opt_regs['gfw_boot']:08X}"
                        new_devid_snap = opt_regs["devida"] & 0xFFFF
                        snap["sku_id"] = new_devid_snap
                        if new_devid_snap in C.SKU_INFO:
                            snap["sku_name"] = C.SKU_INFO[new_devid_snap]["name"]
                        iff_lo_cur = int(snap.get("iff_lo", C.IFF_WINDOW_LO_DEFAULT))
                        used_ff = [r for r in range(C.FF_FIRST_RECORD_ROW, iff_lo_cur) if rows[r] != 0]
                        first_free = (max(used_ff) + 1) if used_ff else C.FF_FIRST_RECORD_ROW
                        snap["first_free_ff_row"] = first_free
                        snap["free_ff_rows"] = max(0, iff_lo_cur - first_free)
                        lnksta = opt_regs["lnksta"]
                        lnkcap2 = opt_regs["lnkcap2"]
                        snap["pcie"] = {
                            "lnkcap2": f"0x{lnkcap2:08X}",
                            "lnksta": f"0x{lnksta:08X}",
                            "live_gen": (lnksta >> 16) & 0xF,
                            "live_width": (lnksta >> 20) & 0x3F,
                            "lane_defective": f"0x{opt_regs['pcie_lane_defective']:04X}",
                            "gen3_dis": opt_regs["disable_gen3_speed"] & 1,
                            "boot_gen23_dis": opt_regs["pcie_boot_gen23_dis"] & 1,
                            "boot_gen3_dis": opt_regs["pcie_boot_gen3_dis"] & 1,
                            "gen4_dis": (opt_regs["pcie_magic_bits_d"] >> 25) & 1,
                        }
                        snap["rows_512"] = [f"0x{rows[r]:08X}" for r in range(C.ROW_COUNT)]
                        snap["rir_rows_8"] = [f"0x{w:08X}" for w in rir_rows]
                        snap["opt_regs"] = {k: f"0x{v:08X}" for k, v in opt_regs.items()}
                        stamp = result["utc"].replace(":", "").replace("-", "")
                        refreshed_path = ws.card_dir(ecid) / f"verified_intake_{stamp}_{bdf.replace(':', '_')}.json"
                        refreshed_sha = atomic_write_json(refreshed_path, snap)
                        rec_cur["latest_intake"] = str(refreshed_path)
                        rec_cur["latest_intake_sha256"] = refreshed_sha
                    rec_cur["dsov"] = result["dsov"]
                    rec_cur["sms_now"] = sm_act
                    if new_devid in C.SKU_INFO:
                        rec_cur["sku_id"] = new_devid
                        rec_cur["sku_name"] = C.SKU_INFO[new_devid]["name"]
                        gib_per_fbp = int(C.SKU_INFO[new_devid].get("gib_per_fbp", 4))
                        rec_cur["exposed_unlocked_gib"] = (12 - popcount(opt_regs["fbp_disable"] & 0xFFF)) * gib_per_fbp
                    ws.save_card(ecid, rec_cur)
                except Exception as _cur_exc:
                    result.setdefault("warnings", []).append(
                        f"skipped card record refresh after gate clear: {_cur_exc}"
                    )
            if passed:
                try:
                    atomic_write_json(out_path, result)
                except OSError as _wr_exc:
                    result.setdefault("warnings", []).append(
                        f"could not rewrite receipt after post-clear refresh: {_wr_exc}"
                    )
            else:
                atomic_write_json(out_path, result)
            return result
        finally:
            bank.close()
