"""Stage 3b: Guarded GA100 OTP column-fuse planner and verifier.

Single-bit delta-only 0->1 writes for PRI + RED column fuse pairs (matching ffmacro discipline):
  - ecc:       OPT_ECC_EN (0x820228)             rows 6/7   bit 28
  - row_remap: OPT_ROW_REMAPPER_EN (0x82102C)    rows 48/49 bit 5
  - fp64:      OPT_SM_SPEED_SELECT_DP_CONTROL    rows 6/7   bit 27
  (strictly matches CiMP 8 GB core column allow-list: ecc, row_remap, fp64 only)

CRITICAL SILICON GUARDS (preventing GSP Booter 0x57 on (1,1) ECC-locked dies):
  1. Never burn OPT_ECC_EN_CONTROL (rows 6/7 bit 29) or non-allowlisted rows/bits.
  2. If rows 6/7 bit 29 == 1 (a (1,1) ECC-locked die):
       - Refuse BOTH `ecc` AND `row_remap` (or auto-skip both when auto_safe=True).
       - `fp64` remains safe and allowed.
  3. On a clean (0,0) die, refuse `row_remap` unless `ecc` is ALREADY set (bit 28 == 1/1)
     OR `ecc` is co-selected in the same plan.
  4. Order `ecc` strictly BEFORE `row_remap`, and emit one single-bit CMD_WRITE per (target, row).
  5. Verify every delta passes RIR two-layout safety checks.
"""
from __future__ import annotations

from typing import Any

from . import constants as C
from .bar0 import rir_two_layout_safe

# Deterministic safe execution order across targets (ecc strictly precedes row_remap).
COLUMN_TARGET_ORDER: tuple[str, ...] = ("ecc", "row_remap", "fp64")


def plan_column_fuses(
    rows: dict[int, int],
    target_names: list[str] | tuple[str, ...] = C.DEFAULT_COLUMN_TARGETS,
    *,
    auto_safe: bool = False,
    allow_fp64_resume: bool = False,
) -> dict[str, Any]:
    """Compute guarded single-bit per-row delta writes from a 512-row fuse array snapshot."""
    raw_names = list(dict.fromkeys(target_names))
    for n in raw_names:
        if n not in C.COLUMN_TARGETS:
            raise ValueError(f"Unknown column target {n!r} (valid: {', '.join(C.COLUMN_TARGETS)})")

    # Sort into deterministic safe target order (ecc always before row_remap).
    rank = {name: idx for idx, name in enumerate(COLUMN_TARGET_ORDER)}
    selected_names = sorted(raw_names, key=lambda n: rank.get(n, 99))

    r6, r7 = rows[6], rows[7]
    ecc_locked_11 = ((r6 >> 29) & 1) == 1 or ((r7 >> 29) & 1) == 1
    ecc_already_on = (((r6 >> 28) & 1) == 1 and ((r7 >> 28) & 1) == 1) and not ecc_locked_11

    skipped: list[dict[str, str]] = []
    if auto_safe and ecc_locked_11:
        kept: list[str] = []
        for n in selected_names:
            if n in ("ecc", "row_remap"):
                skipped.append({
                    "target": n,
                    "reason": "Auto-skipped on (1,1) ECC-locked die (rows 6/7 bit 29 = 1; prevents Booter 0x57)",
                })
            else:
                kept.append(n)
        selected_names = kept

    selected = [C.COLUMN_TARGETS[n] for n in selected_names]
    problems: list[str] = []
    ops: list[dict[str, Any]] = []
    sim_rows = dict(rows)

    for t in selected:
        # 0. Asymmetric fp64 (rows 6/7 bit 27) refusal (matches 8 GB core discipline).
        # Only a verified clean k=5 interrupted Pass-2 recovery (PRI=1, RED=0 with allow_fp64_resume=True) may finish RED.
        if t.name == "fp64":
            pri_b = (rows[t.pri_row] >> t.burn_bit) & 1
            red_b = (rows[t.red_row] >> t.burn_bit) & 1
            if pri_b != red_b and not (allow_fp64_resume and pri_b == 1 and red_b == 0):
                problems.append(
                    f"fp64: asymmetric bit {t.burn_bit} across rows {t.pri_row}/{t.red_row} "
                    f"(r{t.pri_row}=0x{rows[t.pri_row]:08X}, r{t.red_row}=0x{rows[t.red_row]:08X}); refusing to auto-complete"
                )
        # 1. Cross-row guard (e.g. row_remap checks rows 6/7 bit 29 == 0)
        if t.cross_guard is not None:
            (gr_pri, gr_red), gbit, gexp, greason = t.cross_guard
            for role, grow in (("PRI", gr_pri), ("RED", gr_red)):
                gval = (rows[grow] >> gbit) & 1
                if gval != gexp:
                    problems.append(f"{t.name} (cross-guard {role} row {grow}): {greason} (raw=0x{rows[grow]:08X})")

        # 2. Ordering dependency (row_remap requires ecc already set or co-selected)
        if t.requires_target == "ecc":
            if not ecc_already_on and "ecc" not in selected_names:
                problems.append(
                    f"{t.name}: requires OPT_ECC_EN (rows 6/7 bit 28) already set or co-planned with 'ecc'"
                )

        # 3. Same-row guards, static allow-list check, and single-bit op emission
        for role, row in (("PRI", t.pri_row), ("RED", t.red_row)):
            if row in C.DENY_COLUMN_ROWS or (row, t.burn_bit) in C.DENY_COLUMN_ROW_BITS:
                problems.append(f"{t.name}: hard-denied column target row {row} bit {t.burn_bit}")
                continue
            if (row, t.burn_bit) not in C.ALLOWED_COLUMN_ROW_BITS:
                problems.append(f"{t.name}: column target (row {row}, bit {t.burn_bit}) not in static allowlist")
                continue
            orig_val = rows[row]
            if t.guard_bit is not None:
                gbit, gexp, greason = t.guard_bit
                if ((orig_val >> gbit) & 1) != gexp:
                    problems.append(f"{t.name} ({role} row {row}): {greason} (raw=0x{orig_val:08X})")
            cur = sim_rows[row]
            mask = 1 << t.burn_bit
            delta = mask & ~cur
            safe, safe_msg = (True, "noop") if delta == 0 else rir_two_layout_safe(delta)
            if not safe:
                problems.append(f"column row {row} delta 0x{delta:08X} failed RIR two-layout guard: {safe_msg}")
            exp_after = cur | delta
            sim_rows[row] = exp_after
            ops.append({
                "target": t.name,
                "role": role,
                "row": row,
                "bit": t.burn_bit,
                "fields": [f"{t.name}(b{t.burn_bit})"],
                "current": cur,
                "wanted_mask": mask,
                "delta": delta,
                "expected_after": exp_after,
                "already_satisfied": delta == 0,
                "rir_check": safe_msg,
            })

    # Explicit invariant: ecc rows must strictly precede row_remap rows.
    ecc_positions = [idx for idx, op in enumerate(ops) if op.get("target") == "ecc"]
    remap_positions = [idx for idx, op in enumerate(ops) if op.get("target") == "row_remap"]
    if ecc_positions and remap_positions and max(ecc_positions) >= min(remap_positions):
        problems.append("Unsafe column burn order: ecc rows must strictly precede row_remap rows")

    return {
        "schema": "cimp-10g-column-plan-v3",
        "ecc_locked_11": ecc_locked_11,
        "selected_targets": selected_names,
        "skipped": skipped,
        "problems": problems,
        "ops": ops,
        "pending_count": sum(1 for op in ops if not op["already_satisfied"]),
    }


def verify_column_fuses_cold(
    rows: dict[int, int],
    opt_regs: dict[str, int],
    target_names: list[str] | tuple[str, ...] = C.DEFAULT_COLUMN_TARGETS,
    *,
    auto_safe: bool = True,
) -> dict[str, Any]:
    """Cold-boot verification of column OTP rows AND live native OPT_* registers."""
    plan = plan_column_fuses(rows, target_names, auto_safe=auto_safe)
    opt_checks: list[dict[str, Any]] = []
    opt_reg_map = {
        0x820228: "opt_ecc_en",
        0x82102C: "opt_row_remapper_en",
        0x820168: "opt_sm_ttu_en",
        0x820224: "sm_speed_dp",
        0x820510: "opt_vgx_en",
    }
    all_opts_ok = True
    for name in plan["selected_targets"]:
        t = C.COLUMN_TARGETS[name]
        if t.opt_reg is None:
            continue
        key = opt_reg_map.get(t.opt_reg)
        if key is None or key not in opt_regs:
            continue
        val = opt_regs[key] & 1
        ok = val == t.opt_expected
        if not ok:
            all_opts_ok = False
        opt_checks.append({
            "target": name,
            "reg": f"0x{t.opt_reg:06X}",
            "value": val,
            "expected": t.opt_expected,
            "ok": ok,
        })
    all_rows_ok = plan["pending_count"] == 0 and len(plan["problems"]) == 0
    return {
        "verified": all_rows_ok and all_opts_ok,
        "ecc_locked_11": plan["ecc_locked_11"],
        "selected_targets": plan["selected_targets"],
        "skipped": plan["skipped"],
        "problems": plan["problems"],
        "rows_ok": all_rows_ok,
        "opts_ok": all_opts_ok,
        "opt_checks": opt_checks,
        "ops": plan["ops"],
    }
