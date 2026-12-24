#!/usr/bin/env python3
"""CiMP 10 GB CMP 170HX (0x2082) All-In-One CLI (`cimp 10g`).

Software-only 10 GB unlock, 48 GiB stack probing, strict-order FF + column burning,
flaky-TPC exclusion matrix, and proven two-pass A100-PCIE-40GB (0x20F1) conversion:
  cimp 10g intake       driverless BAR0 (or live /dev/gpcprobe) 512+8-row dump, RIR + 6-stack HBM binning
  cimp 10g probe48g     screen saved intakes or run fail-closed volatile SW-IFF + FLR + PRAMIN 48 GiB probe
  cimp 10g rir          open PLM via gpu_unlock.ko (0x2082 only) and burn proven row-0 RIR DSOV (0x00950015)
  cimp 10g plan         build and independently verify strict-order FF + column plan (proven two-pass A100-40GB)
  cimp 10g tpc-matrix   interactive 8x8 GPC x TPC manual exclusion editor (defective cells locked)
  cimp 10g burn         rebuild from live rows and execute verified 10 GB burn (dry-run by default)
  cimp 10g verify-cold  cold-boot 512-row + native OPT_* + column fuse persistence verification
  cimp 10g a100         A100-PCIE-40GB (0x20F1 / 92.00.90.00.08) preflight, bridge clamp/restore, flash, InfoROM

Adapted from mattbelli/cmpctl (MIT License; see tools/ten_gb/LICENSE-cmpctl) with CiMP
strict burn ordering, live silicon plan rebuild, BDF-verified flashing, and fail-closed guards.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(HERE)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from ten_gb import constants as C  # noqa: E402
from ten_gb.a100_vbios import (  # noqa: E402
    a100_preflight,
    flash_a100_vbios,
    inspect_pci_bridge_readiness,
    repair_pci_bridge_for_flash,
    restore_pci_bridge_after_flash,
)
from ten_gb.bar0 import HardwareError, discover_pci_ga100, normalize_bdf  # noqa: E402
from ten_gb.burn import create_combined_plan, execute_combined_burn, verify_cold_boot  # noqa: E402
from ten_gb.ff_plan import FFPlanOptions  # noqa: E402
from ten_gb.inforom import provision_inforom  # noqa: E402
from ten_gb.intake import (  # noqa: E402
    format_intake_card_details,
    intake_card_driverless,
    intake_card_live_gpcprobe,
)
from ten_gb.probe48g import run_volatile_48g_probe, screen_48g_candidates  # noqa: E402
from ten_gb.rir import execute_rir_open, open_plm_via_gpu_unlock, plan_rir_dsov_clear  # noqa: E402
from ten_gb.sim import active_sim  # noqa: E402
from ten_gb.state import FleetWorkspace, sha256_bytes  # noqa: E402
from ten_gb.tpc_matrix import edit_tpc_matrix  # noqa: E402


def _ws(state_dir: str = "") -> FleetWorkspace:
    return FleetWorkspace.open(state_dir or None)


def _confirm_tty(expected: str, prompt: str, *, non_interactive_ok: bool = False) -> None:
    """Require an exact typed confirmation word on interactive TTYs before OTP or VBIOS writes.

    --non-interactive-confirm is ONLY permitted inside an active SimMachine workspace (never on real hardware).
    """
    if non_interactive_ok and active_sim() is None:
        raise SystemExit(
            "REFUSED: --non-interactive-confirm is only allowed in simulated test workspaces, never on live hardware."
        )
    if not sys.stdin.isatty():
        if non_interactive_ok and active_sim() is not None:
            return
        raise SystemExit(
            "REFUSED: destructive write requires an interactive TTY confirmation."
        )
    ans = input(f"{prompt}\nType exact confirmation '{expected}' to proceed: ").strip()
    if ans != expected:
        raise SystemExit(f"Aborted (typed {ans!r}, expected {expected!r}).")


def _parse_int_list(raw: str) -> tuple[int, ...]:
    if not raw.strip():
        return ()
    return tuple(sorted({int(x.strip(), 0) for x in raw.split(",") if x.strip()}))


def _parse_tpc_list(raw: str) -> tuple[tuple[int, int], ...]:
    if not raw.strip():
        return ()
    out: set[tuple[int, int]] = set()
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if ":" not in tok:
            raise SystemExit(f"Invalid --exclude-tpc item {tok!r} (expected GPC:TPC, e.g. 2:5)")
        g_s, t_s = tok.split(":", 1)
        out.add((int(g_s.strip()), int(t_s.strip())))
    return tuple(sorted(out))


def _resolve_intake(ws: FleetWorkspace, intake_arg: str, ecid_arg: str) -> dict[str, Any]:
    if intake_arg:
        p = Path(intake_arg)
        if not p.is_file():
            raise SystemExit(f"Intake JSON not found: {p}")
        return json.loads(p.read_text(encoding="utf-8"))
    if ecid_arg:
        rec = ws.load_card(ecid_arg)
        ip = rec.get("latest_intake")
        if not ip or not Path(ip).is_file():
            raise SystemExit(f"No saved intake JSON for ECID {ecid_arg}")
        return json.loads(Path(ip).read_text(encoding="utf-8"))
    cards = ws.list_cards()
    if len(cards) == 1 and cards[0].get("latest_intake") and Path(cards[0]["latest_intake"]).is_file():
        return json.loads(Path(cards[0]["latest_intake"]).read_text(encoding="utf-8"))
    raise SystemExit("Pass --intake PATH or --ecid ECID (multiple or zero cards in workspace)")


def _cmd_intake(a) -> int:
    ws = _ws(a.state_dir)
    if a.bdf:
        bdfs = [normalize_bdf(a.bdf)]
    else:
        gpus = discover_pci_ga100()
        if not gpus:
            raise SystemExit("No GA100 PCI devices found (pass --bdf to target one explicitly)")
        bdfs = [g["bdf"] for g in gpus]
    results = []
    for bdf in bdfs:
        if a.live_peek:
            snap = intake_card_live_gpcprobe(bdf, ws)
        else:
            snap = intake_card_driverless(bdf, ws)
        results.append(snap)
    if a.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))
    else:
        for snap in results:
            for ln in format_intake_card_details(snap):
                print(ln)
            if snap.get("intake_path"):
                print(f"  Saved intake: {snap['intake_path']}")
    return 0


def _cmd_probe48g(a) -> int:
    ws = _ws(a.state_dir)
    if a.p48_cmd == "screen":
        rows = screen_48g_candidates(ws)
        if a.json:
            print(json.dumps(rows, indent=2))
        else:
            if not rows:
                print("No saved intake snapshots in workspace. Run `cimp 10g intake` first.")
                return 0
            for r in rows:
                flag = "48G-CANDIDATE" if r["candidate_48g"] else "40G-MAX"
                print(
                    f"  {r['bdf']} ({r['ecid']}) {r['sku']} DSOV={r['dsov']} "
                    f"FBP_DIS={r['fbp_disable']} FBP_DEF={r['fbp_defective']} -> {flag} ({r['reason']})"
                )
        return 0
    if a.p48_cmd == "run":
        target_mask = int(a.fbp_mask, 0)
        res = run_volatile_48g_probe(
            a.bdf,
            ws,
            sweep_mib=a.sweep_mib,
            target_fbp_mask=target_mask,
            do_flr=not a.no_flr,
            execute=a.execute,
        )
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            if not res.get("executed"):
                print(f"[{res.get('status', 'dry_run')}] {res.get('note', '')}")
            else:
                cls = res.get("classification") or {}
                print(
                    f"probe48g {res['bdf']} ({res['ecid']}): {cls.get('verdict')} "
                    f"(GFW={res.get('gfw_after_swiff')}, STATUS_OPT_FBP={res.get('status_opt_fbp_after_swiff')}, "
                    f"FBPA_ACTIVE={res.get('fbpa_num_active_after_swiff')})"
                )
                print(f"  {cls.get('note', '')}")
                print(f"  Receipt: {res.get('receipt_path')}")
                print("  IMPORTANT: cold-reboot before running intake or planning any OTP burn.")
        if not res.get("executed"):
            return 0 if res.get("status") == "dry_run" else 1
        cls = res.get("classification") or {}
        return 0 if cls.get("eligible_target") else 1
    raise SystemExit(f"Unknown probe48g subcommand: {a.p48_cmd}")


def _cmd_rir(a) -> int:
    ws = _ws(a.state_dir)
    if a.rir_cmd == "open-plm":
        bdfs = [normalize_bdf(a.bdf)]
        if not a.execute:
            res = {
                "status": "dry_run",
                "bdfs": bdfs,
                "ok": True,
                "note": "Dry run only. Pass --execute to load/unload gpu_unlock.ko and open BAR0 PLMs (0x2082 only).",
            }
        else:
            res = open_plm_via_gpu_unlock(
                bdfs,
                ws,
                on_progress=(None if a.json else (lambda m: print(f"[rir] {m}", file=sys.stderr))),
            )
            res.setdefault("status", "opened")
            res.setdefault("ok", True)
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"open-plm {bdfs[0]}: status={res.get('status')} {res.get('note', '')}")
        return 0 if res.get("ok", True) else 1

    if a.rir_cmd == "plan":
        snap = _resolve_intake(ws, a.intake, a.ecid)
        rows = {i: int(h, 16) for i, h in enumerate(snap["rows_512"])}
        rir_rows = [int(h, 16) for h in snap["rir_rows_8"]]
        devidb = int(snap["devidb"], 16) if snap.get("devidb") else None
        pci_dev = int((snap.get("pci") or {}).get("device", snap["sku_id"]))
        plan = plan_rir_dsov_clear(
            rows,
            rir_rows,
            dsov=int(snap["dsov"]),
            sku_id=int(snap["sku_id"]),
            pci_device=pci_dev,
            devidb=devidb,
            iff_lo=int(snap.get("iff_lo", C.IFF_WINDOW_LO_DEFAULT)),
        )
        plan["bdf"] = snap["bdf"]
        plan["ecid"] = snap["ecid"]
        if a.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"RIR Plan {plan['bdf']} ({plan['ecid']}): status={plan.get('status')}")
            if plan.get("reason"):
                print(f"  {plan['reason']}")
            for op in plan.get("ops", []):
                print(
                    f"  RIR row {op['rir_row']} (direct FUSEADDR 0x{op['alias_fuseaddr']:03X}) "
                    f"delta=0x{op['delta']:08X} ({op.get('label', '')})"
                )
        return 0 if plan.get("status") in ("ready", "already_open") else 1

    if a.rir_cmd == "burn":
        if a.yes_burn:
            _confirm_tty(
                f"BURN RIR {normalize_bdf(a.bdf)}",
                f"About to burn irreversible 10 GB RIR DSOV row-0 record (0x00950015) on {normalize_bdf(a.bdf)}.",
                non_interactive_ok=a.non_interactive_confirm,
            )
        res = execute_rir_open(
            a.bdf,
            ws,
            yes_burn=a.yes_burn,
            auto_open_plm=bool(a.auto_open_plm or a.yes_burn),
            on_progress=(None if a.json else (lambda m: print(f"[rir] {m}", file=sys.stderr))),
        )
        plan_st = (res.get("plan") or {}).get("status", res.get("status", "unknown"))
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            print(
                f"RIR Burn {res.get('bdf')} ({res.get('ecid')}): mode={res.get('mode')} "
                f"plan_status={plan_st} burned={len(res.get('burned') or [])}"
            )
            if res.get("pre_backup_path"):
                print(f"  Backup: {res['pre_backup_path']}")
        ok_dry = (not a.yes_burn) and plan_st in ("ready", "already_open", "already_burned_needs_cold_boot", "needs_plm_opener")
        ok_burn = a.yes_burn and (plan_st in ("ready", "already_open", "already_burned_needs_cold_boot") or bool(res.get("burned")))
        return 0 if (ok_dry or ok_burn) else 1

    raise SystemExit(f"Unknown rir subcommand: {a.rir_cmd}")


def _cmd_plan(a) -> int:
    ws = _ws(a.state_dir)
    snap = _resolve_intake(ws, a.intake, a.ecid)
    ecid = snap["ecid"]

    try:
        excl_gpcs = set(_parse_int_list(a.exclude_gpc))
        excl_tpcs = set(_parse_tpc_list(a.exclude_tpc))
    except ValueError as exc:
        print(f"REFUSED: invalid --exclude-gpc / --exclude-tpc value ({exc})", file=sys.stderr)
        return 1

    fbp_mask: int | None = None
    if a.enable_48g:
        fbp_mask = 0x000
    elif a.fbp_mask:
        try:
            fbp_mask = int(a.fbp_mask, 0)
        except ValueError as exc:
            print(f"REFUSED: invalid --fbp-mask value {a.fbp_mask!r} ({exc})", file=sys.stderr)
            return 1

    # Unmasking factory-defective FBPs is disabled in this build (48 GiB only on OPT_FBP_DEFECTIVE == 0x000)
    opt_fbp_def = int((snap.get("opt_regs") or {}).get("fbp_defective", "0x0"), 16) & 0xFFF
    if fbp_mask is not None and (fbp_mask & opt_fbp_def) != opt_fbp_def:
        raise SystemExit(
            f"REFUSED: requested FBP target 0x{fbp_mask:03X} would unmask factory-defective FBPs "
            f"(OPT_FBP_DEFECTIVE=0x{opt_fbp_def:03X}). Unmasking defective FBPs is disabled in this build; "
            "48 GiB is only supported on clean dies with OPT_FBP_DEFECTIVE == 0x000."
        )

    pass_mode = a.pass_num
    if pass_mode == 2:
        # Refuse FF-only options that would otherwise be silently ignored under --pass 2!
        conflicts: list[str] = []
        if excl_gpcs:
            conflicts.append("--exclude-gpc")
        if excl_tpcs:
            conflicts.append("--exclude-tpc")
        if a.enable_48g:
            conflicts.append("--48g")
        if a.fbp_mask:
            conflicts.append("--fbp-mask")
        if a.a100_40g:
            conflicts.append("--a100-40g")
        if a.nvlink:
            conflicts.append("--nvlink")
        if a.mig:
            conflicts.append("--mig")
        if a.nvdec:
            conflicts.append("--nvdec")
        if a.nvjpg_ofa:
            conflicts.append("--nvjpg-ofa")
        if a.also_burn_devidb:
            conflicts.append("--also-burn-devidb")
        if a.full_gen4_magic_d:
            conflicts.append("--full-gen4-magic-d")
        if a.no_shaders:
            conflicts.append("--no-shaders")
        if a.no_pcie:
            conflicts.append("--no-pcie")
        if a.no_smspeed:
            conflicts.append("--no-smspeed")
        if conflicts:
            raise SystemExit(
                f"REFUSED: --pass 2 is column-fuses-only and cannot be combined with FF flags: {', '.join(conflicts)}"
            )
        ff_opts = FFPlanOptions(
            include_shaders=False,
            include_pcie=False,
            include_smspeed=False,
            include_nvlink=False,
            rebrand=None,
        )
        cols = tuple(x.strip() for x in a.columns.split(",") if x.strip()) if a.columns else C.DEFAULT_COLUMN_TARGETS
    else:
        rebrand = "a100-40g" if (a.a100_40g or pass_mode == 1) else None
        disable_only = bool(getattr(a, "disable_only", False))
        ff_opts = FFPlanOptions(
            exclude_gpcs=tuple(sorted(excl_gpcs)),
            exclude_tpcs=tuple(sorted(excl_tpcs)),
            include_shaders=False if disable_only else (not a.no_shaders),
            include_pcie=False if disable_only else (not a.no_pcie),
            full_gen4_magic_d=a.full_gen4_magic_d,
            include_smspeed=False if disable_only else (not a.no_smspeed),
            include_nvlink=False if disable_only else a.nvlink,
            include_mig_sys_pipe=False if disable_only else a.mig,
            keep_off_sys_pipe=_parse_int_opt("--keep-off-sys-pipe", a.keep_off_sys_pipe),
            include_nvdec=False if disable_only else a.nvdec,
            keep_off_nvdec=_parse_int_opt("--keep-off-nvdec", a.keep_off_nvdec),
            include_nvjpg_ofa=False if disable_only else a.nvjpg_ofa,
            keep_off_nvjpg_ofa=_parse_int_opt("--keep-off-nvjpg-ofa", a.keep_off_nvjpg_ofa),
            fbp_target_mask=fbp_mask,
            allow_unmask_defective_fbp=False,
            rebrand=rebrand,
            also_burn_devidb=bool(rebrand == "a100-40g" or a.also_burn_devidb),
            disable_only=disable_only,
        )
        if a.columns:
            cols: tuple[str, ...] | None = tuple(x.strip() for x in a.columns.split(",") if x.strip())
        elif rebrand == "a100-40g" or disable_only:
            cols = ()  # Proven Pass 1 / disable-only step: ZERO columns!
        else:
            cols = None  # Let create_combined_plan pick SKU-safe defaults (() on 0x2082, DEFAULT on 0x20F1 Pass 2)

    ack_recov = bool(getattr(a, "acknowledge_partial_recovery", False))
    recov_reason = str(getattr(a, "recovery_reason", "") or "").strip()
    if ack_recov:
        if len(recov_reason) < 4:
            print(
                "REFUSED: --acknowledge-partial-recovery requires --recovery-reason (at least 4 chars).",
                file=sys.stderr,
            )
            return 1
        _confirm_tty(
            f"RECOVER {ecid}",
            f"About to acknowledge garbled/partial rows on {ecid} (reason: {recov_reason!r}) and build recovery plan.",
            non_interactive_ok=False,
        )

    try:
        plan = create_combined_plan(
            snap,
            ws,
            ff_opts=ff_opts,
            column_targets=cols,
            auto_safe_column=not a.strict_column,
            merge_saved_exclusions=not a.ignore_saved_exclusions,
            acknowledge_partial_recovery=ack_recov,
            recovery_reason=recov_reason,
        )
    except (ValueError, RuntimeError, HardwareError, PermissionError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(plan, indent=2))
    else:
        ff = plan["ff"]
        summ = ff["summary"]
        col = plan["column"]
        print(f"10GB Plan ({ecid}, {plan.get('pass_kind', 'standard')}): {plan['plan_path']}")
        print(
            f"  SMs: {summ['sm_before']} -> {summ['sm_after']} | "
            f"FBP: {summ['fbp_before']} -> {summ['fbp_after']} | "
            f"DEVIDA: {summ['devida_before']} -> {summ['devida_after']}"
        )
        print(
            f"  FF records: {len(ff['records'])} | Column pending: {col['pending_count']} "
            f"(ecc_locked_11={col['ecc_locked_11']})"
        )
        for r in ff["records"]:
            print(f"    [FF:{r.get('burn_phase', 'pre_column')}] row 0x{r['row']:03X} word=0x{r['record']:08X} {','.join(r['fields'])}")
        for op in col["ops"]:
            if not op["already_satisfied"]:
                print(f"    [COL] row {op['row']} delta=0x{op['delta']:08X} {','.join(op['fields'])}")
        if col["problems"]:
            print("  COLUMN GUARD PROBLEMS:")
            for prb in col["problems"]:
                print(f"    - {prb}")
    return 0 if not plan["column"]["problems"] else 1


def _cmd_tpc_matrix(a) -> int:
    from ten_gb.state import effective_manual_exclusions

    ws = _ws(a.state_dir)
    snap = _resolve_intake(ws, a.intake, a.ecid)
    ecid = snap["ecid"]
    opt = {k: int(v, 16) for k, v in snap["opt_regs"].items()}
    gpc_def = opt.get("gpc_defective", 0) & 0xFF
    if isinstance(snap.get("gpc_tpc_map"), list) and len(snap["gpc_tpc_map"]) == 8:
        tpc_defs = [int(row["tpc_defective"], 16) & 0xFF for row in snap["gpc_tpc_map"]]
    else:
        tpc_defs = [opt.get(f"tpc_gpc{g}_defective", 0) & 0xFF for g in range(8)]
    eff_gpcs, eff_tpcs, meta = effective_manual_exclusions(ws, ecid)
    cur_gpcs = sorted(eff_gpcs)
    cur_tpcs = sorted(eff_tpcs)
    g_g = sorted(meta["global_gpcs"])
    g_t = sorted(meta["global_tpcs"])
    if g_g or g_t:
        print(
            f"Effective saved exclusions (workspace + host-global): "
            f"GPCs={cur_gpcs} TPCs={cur_tpcs} (host-global: GPCs={g_g} TPCs={g_t})"
        )
    res = edit_tpc_matrix(
        ecid,
        gpc_def,
        tpc_defs,
        manual_exclude_gpcs=cur_gpcs,
        manual_exclude_tpcs=cur_tpcs,
        force_text=bool(a.text),
    )
    if res is None:
        print("Canceled; manual exclusions unchanged.")
        return 0
    new_gpcs, new_tpcs = res
    ws.set_manual_exclusions(
        ecid,
        exclude_gpcs=list(new_gpcs),
        exclude_tpcs=[[g, t] for g, t in new_tpcs],
        replace_global=True,
    )
    print(f"Saved manual exclusions for {ecid} (workspace + host-global): GPCs={new_gpcs} TPCs={new_tpcs}")
    return 0


def _cmd_burn(a) -> int:
    ws = _ws(a.state_dir)
    plan_path = Path(a.plan)
    if not plan_path.is_file():
        raise SystemExit(f"Plan file not found: {plan_path}")
    try:
        plan_bytes = plan_path.read_bytes()
        plan_sha_confirmed = sha256_bytes(plan_bytes)
        plan = json.loads(plan_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"REFUSED: unreadable or corrupt plan JSON {plan_path}: {exc}", file=sys.stderr)
        return 1
    ecid = plan.get("ecid", "")
    if a.yes_burn:
        _confirm_tty(
            f"BURN 10G {ecid}",
            (
                f"About to execute irreversible 10 GB OTP burn on {normalize_bdf(a.bdf)} ({ecid}): "
                f"{len(plan['ff']['records'])} FF row(s), {plan['column']['pending_count']} column row(s)."
            ),
            non_interactive_ok=a.non_interactive_confirm,
        )
    res = execute_combined_burn(
        a.bdf,
        plan_path,
        ws,
        yes_burn=a.yes_burn,
        skip_column=a.skip_column,
        on_progress=(None if a.json else (lambda m: print(f"[burn] {m}", file=sys.stderr))),
        expected_plan_sha256=plan_sha_confirmed,
    )
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"10GB Burn {res['bdf']} ({res['ecid']}): status={res['status']} | "
            f"FF={len(res['ff_burned'])}/{res['ff_planned']} Col={len(res['column_burned'])}/{res['column_planned']}"
        )
        if res.get("post_dump_path"):
            from ten_gb.burn import _format_burn_verify_cmd

            print(f"  Post-burn dump: {res['post_dump_path']}")
            _vcmd = _format_burn_verify_cmd(res["bdf"], plan_path, ws.root)
            print(f"  NEXT: perform one full S5/AC cold power cycle, then run `{_vcmd}`.")
    return 0 if res.get("status") in ("burn_complete_needs_cold_boot", "burned", "dry_run_ok") else 1


def _cmd_verify_cold(a) -> int:
    ws = _ws(a.state_dir)
    plan_path = Path(a.plan)
    if not plan_path.is_file():
        raise SystemExit(f"Plan file not found: {plan_path}")
    res = verify_cold_boot(
        a.bdf,
        plan_path,
        ws,
        allow_same_boot=a.allow_same_boot,
    )
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Cold Verify {res['bdf']} ({res['ecid']}): passed={res['passed']} gate_cleared={res.get('gate_cleared', True)} | "
            f"SMs={res['sms_active']} DEVIDA={res['devida']} Col={res['column']['verified']}"
        )
        if not res.get("gate_cleared", True):
            print(f"  WARNING: pending cold-verify gate NOT cleared ({res.get('gate_clear_reason')})")
        if res.get("pass1_receipt_minted") is False:
            print(
                f"  WARNING: host-global Pass-1 receipt was NOT minted ({res.get('pass1_receipt_not_minted_reason')}); "
                "Pass-2 column burns will be refused until a host-global Pass-1 receipt exists."
            )
        pruned = res.get("exclusions_pruned_active")
        if isinstance(pruned, dict) and (pruned.get("gpcs") or pruned.get("tpcs")):
            p_g = pruned.get("gpcs") or []
            p_t = [f"{g}:{t}" for g, t in (pruned.get("tpcs") or [])]
            print(f"  Pruned re-enabled saved exclusions: GPCs={p_g} TPCs={p_t}")
        for _warn in res.get("warnings") or []:
            print(f"  WARNING: {_warn}")
        if res.get("row_mismatches"):
            for mm in res["row_mismatches"]:
                print(f"  MISMATCH: {mm}")
    return 0 if (res.get("passed") and res.get("gate_cleared", True)) else 1


def _cmd_clear_hold(a) -> int:
    ws = _ws(a.state_dir)
    ecid = a.ecid.strip()
    active_hold = ws.get_partial_hold(ecid)
    if not active_hold:
        out = {"ecid": ecid, "cleared": False, "note": "No active partial-burn hold found for this ECID."}
        print(json.dumps(out, indent=2) if a.json else out["note"])
        return 0
    if not a.yes_clear_hold:
        out = {
            "ecid": ecid,
            "cleared": False,
            "active_hold": active_hold,
            "note": "Dry run only. Inspect hardware journal and pass --yes-clear-hold after verifying card state.",
        }
        print(json.dumps(out, indent=2) if a.json else f"Active hold on {ecid}: {active_hold}\nPass --yes-clear-hold to clear.")
        return 1
    _confirm_tty(
        f"CLEAR HOLD {ecid}",
        f"About to clear PARTIAL_BURN_HOLD on {ecid} (reason={a.reason!r}). Confirm you have inspected the journal and live fuse rows.",
        non_interactive_ok=a.non_interactive_confirm,
    )
    res = ws.clear_partial_hold(ecid, reason=a.reason)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Cleared PARTIAL_BURN_HOLD for {ecid} (reason={a.reason!r}). Run fresh intake before planning.")
    return 0


def _cmd_a100(a) -> int:
    ws = _ws(a.state_dir)
    if a.a100_cmd == "preflight":
        res = a100_preflight(a.bdf, a.profile, Path(a.rom), nvflashk=a.nvflashk, ws=ws)
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"A100 Preflight {a.bdf} ({a.profile}): ready={res.get('ready')}")
            for issue in res.get("issues", []):
                print(f"  ISSUE: {issue}")
            for w in res.get("warnings", []):
                print(f"  WARN: {w}")
        return 0 if res.get("ready") else 1

    if a.a100_cmd == "bridge":
        if a.restore_lnkctl2 is not None:
            orig_v = None if a.restore_lnkctl2 in ("auto", "") else int(a.restore_lnkctl2, 0)
            res = restore_pci_bridge_after_flash(a.bdf, orig_v, execute=a.yes)
        elif a.repair:
            res = repair_pci_bridge_for_flash(a.bdf, execute=a.yes)
        else:
            res = inspect_pci_bridge_readiness(a.bdf)
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"PCIe Bridge {a.bdf}: ready={res.get('ready', res.get('ok'))}")
            for w in res.get("warnings", []):
                print(f"  WARN: {w}")
            for issue in res.get("issues", []):
                print(f"  ISSUE: {issue}")
        return 0 if res.get("ready", res.get("ok", True)) else 1

    if a.a100_cmd == "flash":
        if a.execute:
            _confirm_tty(
                f"FLASH {a.profile.upper()} {normalize_bdf(a.bdf)}",
                f"About to back up BAR0 NV_PROM and cross-flash {Path(a.rom).name} onto {normalize_bdf(a.bdf)}.",
                non_interactive_ok=a.non_interactive_confirm,
            )
        res = flash_a100_vbios(
            a.bdf,
            a.profile,
            Path(a.rom),
            ws,
            nvflashk=a.nvflashk,
            adapter_index=a.index,
            allow_multi_card=a.allow_multi_card,
            yes_flash=a.execute,
            interactive_tty=(not (a.non_interactive_confirm and active_sim() is not None)) and sys.stdin.isatty(),
            on_progress=(None if a.json else (lambda m: print(f"[a100] {m}", file=sys.stderr))),
        )
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"A100 Flash {a.bdf}: status={res.get('status')} backup={res.get('backup_dir')}")
        return 0 if res.get("status") in ("flashed_needs_cold_boot", "flashed", "dry_run_ok") else 1

    if a.a100_cmd == "inforom":
        ecc_flags_set = sum(bool(x) for x in (a.enable_ecc, a.no_ecc, a.disable_ecc))
        if ecc_flags_set > 1:
            raise SystemExit("REFUSED: specify at most one of --enable-ecc, --no-ecc, or --disable-ecc")
        norm_if_bdf = normalize_bdf(a.bdf)
        if a.execute:
            if a.disable_ecc:
                _confirm_tty(
                    f"DISABLE ECC {norm_if_bdf}",
                    f"WARNING: ECC is ON now or requested OFF; this will turn InfoROM ECC (EEN) OFF on {norm_if_bdf}.",
                    non_interactive_ok=a.non_interactive_confirm,
                )
            elif a.no_ecc:
                _confirm_tty(
                    f"INFOROM {norm_if_bdf}",
                    f"About to sync InfoROM with EEN kept OFF (--no-ecc; refuses if EEN is already ON) on {norm_if_bdf}.",
                    non_interactive_ok=a.non_interactive_confirm,
                )
            elif a.enable_ecc:
                _confirm_tty(
                    f"INFOROM {norm_if_bdf}",
                    f"About to update InfoROM with EEN=ON (--enable-ecc) on {norm_if_bdf}.",
                    non_interactive_ok=a.non_interactive_confirm,
                )
            else:
                _confirm_tty(
                    f"INFOROM {norm_if_bdf}",
                    f"About to update InfoROM (IMG / EEN derived from live OTP fuse ECC; refuses clearing active EEN without --disable-ecc) on {norm_if_bdf}.",
                    non_interactive_ok=a.non_interactive_confirm,
                )
        if a.disable_ecc:
            ecc_arg: bool | None = False
            allow_dis_ecc = True
        elif a.no_ecc:
            ecc_arg = False
            allow_dis_ecc = False
        elif a.enable_ecc:
            ecc_arg = True
            allow_dis_ecc = False
        else:
            ecc_arg = None  # Derive strictly from live fuse OPT_ECC_EN and b29 lock state!
            allow_dis_ecc = False
        res = provision_inforom(
            a.bdf,
            ws.root / "backups" / "inforom",
            nvflash=a.nvflash,
            enable_ecc=ecc_arg,
            allow_disable_ecc=allow_dis_ecc,
            match_adapter_ids=a.match_img_ids,
            dry_run=not a.execute,
            index=a.index,
            ws=ws,
            on_progress=(None if a.json else (lambda m: print(f"[inforom] {m}", file=sys.stderr))),
        )
        if a.json:
            print(json.dumps(res, indent=2))
        else:
            note_no_write = " (already up to date; no write needed)" if (not res.get("dry_run") and not res.get("flashed") and res.get("verified")) else ""
            print(
                f"InfoROM {a.bdf}: flashed={res.get('flashed')} verified={res.get('verified')} "
                f"enable_ecc={res.get('enable_ecc')} een_after={res.get('een_enabled_after')} "
                f"added={res.get('added')} img_updated={res.get('img_pci_ids_updated')}{note_no_write}"
            )
            for w in res.get("warnings") or []:
                print(f"  WARN: {w}")
        return 0 if (res.get("verified") or res.get("dry_run")) else 1

    raise SystemExit(f"Unknown 10g a100 subcommand: {a.a100_cmd}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp 10g",
        description="10 GB CMP 170HX (0x2082) software RIR unlock, 48 GiB probe, strict-order burn, and two-pass A100-40GB conversion",
    )
    p.add_argument("--state-dir", default="", help="workspace directory (default: ~/.config/cimp/ten-gb)")
    sub = p.add_subparsers(dest="subcmd", required=True)

    sp = sub.add_parser("intake", help="capture 512+8-row dump, decode RIR slots, and classify 40/48 GiB HBM topology")
    sp.add_argument("--bdf", default="", help="target PCI BDF (default: all discovered GA100 devices)")
    sp.add_argument("--live-peek", action="store_true", help="allow read-only live peek via /dev/gpcprobe while nvidia.ko is loaded")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("probe48g", help="screen 48 GiB candidates or run fail-closed volatile SW-IFF + PRAMIN probe")
    p48 = sp.add_subparsers(dest="p48_cmd", required=True)
    p48s = p48.add_parser("screen", help="read-only screen of saved intake snapshots for 6-stack 48 GiB candidates")
    p48s.add_argument("--json", action="store_true", help="emit JSON output")
    p48r = p48.add_parser("run", help="run zero-OTP volatile SW-IFF + FLR + >48 MiB PRAMIN probe on one DSOV=0 CMP card")
    p48r.add_argument("--bdf", required=True, help="driverless DSOV=0 stock-VBIOS GPU PCI BDF")
    p48r.add_argument("--sweep-mib", type=int, default=64, help="MiB to sweep in [52, 512] (default: 64)")
    p48r.add_argument("--fbp-mask", default="0x000", help="target 12-bit FBP disable mask (default: 0x000 = 12 FBPs / 48 GiB)")
    p48r.add_argument("--no-flr", action="store_true", help="skip automatic GPU-only PCIe FLR after volatile SW-IFF staging")
    p48r.add_argument("--execute", action="store_true", help="actually apply volatile overrides and sweep (default: dry-run)")
    p48r.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("rir", help="10 GB (0x2082 only) software RIR DSOV opener (PLM open + proven row-0 0x00950015)")
    pr = sp.add_subparsers(dest="rir_cmd", required=True)
    pro = pr.add_parser("open-plm", help="open DEBUGCTRL/FUSEWDATA/FUSECTRL PLMs via gpu_unlock.ko on 0x2082 and unload cleanly")
    pro.add_argument("--bdf", required=True, help="target stock 10 GB (0x2082) PCI BDF")
    pro.add_argument("--execute", action="store_true", help="load/unload gpu_unlock.ko and verify BAR0 PLMs (default: dry-run)")
    pro.add_argument("--json", action="store_true", help="emit JSON output")
    prp = pr.add_parser("plan", help="compute proven row-0 RIR DSOV clear plan from saved intake (read-only)")
    prp.add_argument("--intake", default="", help="path to intake JSON")
    prp.add_argument("--ecid", default="", help="card ECID in workspace")
    prp.add_argument("--json", action="store_true", help="emit JSON output")
    prb = pr.add_parser("burn", help="burn proven row-0 0x00950015 RIR DSOV record on 0x2082 (dry-run by default)")
    prb.add_argument("--bdf", required=True, help="target stock 10 GB (0x2082) PCI BDF")
    prb.add_argument("--auto-open-plm", action="store_true", help="open PLMs via gpu_unlock.ko automatically during --yes-burn")
    prb.add_argument("--yes-burn", action="store_true", help="actually burn irreversible RIR OTP slot")
    prb.add_argument("--non-interactive-confirm", action="store_true", help="simulator-only test override (refused on live hardware)")
    prb.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("plan", help="generate and independently verify strict-order 10 GB FF + column burn plan")
    sp.add_argument("--intake", default="", help="path to intake JSON")
    sp.add_argument("--ecid", default="", help="card ECID in workspace")
    sp.add_argument("--pass", dest="pass_num", type=int, choices=(1, 2), default=None, help="two-pass A100-40GB shortcut (1=FF+DEVID, 2=columns only)")
    sp.add_argument("--exclude-gpc", default="", help="comma-separated GPC indices to mask out (e.g. 3)")
    sp.add_argument("--exclude-tpc", default="", help="comma-separated GPC:TPC pairs to mask out (e.g. 2:5,4:1)")
    sp.add_argument("--ignore-saved-exclusions", action="store_true", help="ignore exclusions saved via tpc-matrix")
    sp.add_argument("--disable-only", action="store_true", help="pure disable-direction pass (step 1 of mixed GPC/FBP split before cold verify)")
    sp.add_argument("--acknowledge-partial-recovery", action="store_true", help="explicitly permit re-planning after inspecting a garbled interrupted burn (requires --recovery-reason and typed ECID confirmation)")
    sp.add_argument("--recovery-reason", default="", help="required justification text when passing --acknowledge-partial-recovery")
    sp.add_argument("--no-shaders", action="store_true", help="omit shader unlock")
    sp.add_argument("--no-pcie", action="store_true", help="omit PCIe Gen3/Gen4 unlock")
    sp.add_argument("--full-gen4-magic-d", action="store_true", help="use full 5-bit A100 MAGIC_D instead of minimal bit-25 clear")
    sp.add_argument("--no-smspeed", action="store_true", help="omit SM-speed unlock")
    sp.add_argument("--nvlink", action="store_true", help="opt-in: clear OPT_NVLINK_DISABLE (kept unchanged by default)")
    sp.add_argument("--mig", action="store_true", help="include GPC0-safe OPT_SYS_PIPE_DISABLE (MIG) unlock")
    sp.add_argument("--keep-off-sys-pipe", default="0x0", help="bitmask of SYS_PIPE bits to keep disabled under --mig (e.g. 0x80)")
    sp.add_argument("--nvdec", action="store_true", help="include NVDEC unlock")
    sp.add_argument("--keep-off-nvdec", default="0x0", help="bitmask of NVDEC units to keep disabled under --nvdec (e.g. 0x02)")
    sp.add_argument("--nvjpg-ofa", action="store_true", help="include NVJPG + OFA unlock")
    sp.add_argument("--keep-off-nvjpg-ofa", default="0", help="keep NVJPG/OFA disabled (0 or 1)")
    sp.add_argument("--48g", dest="enable_48g", action="store_true", help="target all 12 FBPs (0x000 = 48 GiB; clean OPT_FBP_DEFECTIVE == 0x000 dies only)")
    sp.add_argument("--fbp-mask", default="", help="explicit atomic 12-bit FBP target mask (e.g. 0x000)")
    sp.add_argument("--a100-40g", action="store_true", help="Pass-1 A100-PCIE-40GB FF + DEVIDA/DEVIDB=0x20F1 (defers columns to Pass 2)")
    sp.add_argument("--also-burn-devidb", action="store_true", help="also burn DEVIDB alongside DEVIDA")
    sp.add_argument("--columns", default="", help="comma-separated column targets (default: ecc,row_remap,fp64; empty for Pass-1 a100-40g)")
    sp.add_argument("--strict-column", action="store_true", help="hard-fail instead of auto-skipping ecc/row_remap on (1,1) ECC-locked dies")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("tpc-matrix", help="interactive 8x8 GPC x TPC manual exclusion editor (defective cells locked)")
    sp.add_argument("--intake", default="", help="path to intake JSON")
    sp.add_argument("--ecid", default="", help="card ECID in workspace")
    sp.add_argument("--text", action="store_true", help="use plain text prompt instead of curses UI")

    sp = sub.add_parser("burn", help="rebuild from live rows and execute verified 10 GB plan (dry-run by default)")
    sp.add_argument("--bdf", required=True, help="driverless DSOV=0 GPU PCI BDF")
    sp.add_argument("--plan", required=True, help="path to combined plan JSON from `cimp 10g plan`")
    sp.add_argument("--yes-burn", action="store_true", help="actually arm and burn irreversible OTP fuses")
    sp.add_argument("--skip-column", action="store_true", help="burn FF records only, skipping column deltas")
    sp.add_argument("--non-interactive-confirm", action="store_true", help="simulator-only test override (refused on live hardware)")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("verify-cold", help="verify 512-row + OPT_* + column fuse persistence after S5 cold power cycle")
    sp.add_argument("--bdf", required=True, help="driverless cold-booted GPU PCI BDF")
    sp.add_argument("--plan", required=True, help="path to combined plan JSON that was burned")
    sp.add_argument("--allow-same-boot", action="store_true", help="override boot_id change check (testing only)")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("a100", help="A100-PCIE-40GB (0x20F1 / 92.00.90.00.08) preflight, bridge clamp/restore, flash, InfoROM")
    pa = sp.add_subparsers(dest="a100_cmd", required=True)
    pap = pa.add_parser("preflight", help="fail-closed preflight for A100-PCIE-40GB (0x20F1) or 80GB (0x20B5) VBIOS")
    pap.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    pap.add_argument("--rom", required=True, help="path to signed HPE A100 VBIOS ROM (e.g. 92.00.90.00.08)")
    pap.add_argument("--profile", default="a100-40g", choices=("a100-40g", "a100-80g"), help="target A100 profile (default: a100-40g)")
    pap.add_argument("--nvflashk", default="nvflashk", help="path or binary name for nvflashk")
    pap.add_argument("--json", action="store_true", help="emit JSON output")

    pab = pa.add_parser("bridge", help="inspect, Gen1-clamp, or restore upstream PCIe bridge MEM32/PREF64/LnkCtl2")
    pab.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    pab.add_argument("--repair", action="store_true", help="plan (or with --yes, apply) bridge window/Gen1 clamp")
    pab.add_argument("--restore-lnkctl2", nargs="?", const="auto", default=None, metavar="HEX", help="restore upstream bridge LnkCtl2 (saved pre-clamp value or explicit Gen2..Gen5 hex)")
    pab.add_argument("--yes", action="store_true", help="apply bridge writes")
    pab.add_argument("--json", action="store_true", help="emit JSON output")

    paf = pa.add_parser("flash", help="BDF-verified BAR0 NV_PROM backup + interactive single-op nvflashk -6")
    paf.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    paf.add_argument("--rom", required=True, help="path to signed HPE A100 VBIOS ROM")
    paf.add_argument("--profile", default="a100-40g", choices=("a100-40g", "a100-80g"), help="target A100 profile (default: a100-40g)")
    paf.add_argument("--nvflashk", default="nvflashk", help="path or binary name for nvflashk")
    paf.add_argument("--index", type=int, default=None, help="optional nvflashk adapter index (cross-checked against BDF)")
    paf.add_argument("--allow-multi-card", action="store_true", help="allow flashing on a multi-GPU host with BDF-verified --index")
    paf.add_argument("--execute", action="store_true", help="actually flash VBIOS (default: dry-run)")
    paf.add_argument("--non-interactive-confirm", action="store_true", help="simulator-only test override (refused on live hardware)")
    paf.add_argument("--json", action="store_true", help="emit JSON output")

    pai = pa.add_parser("inforom", help="InfoROM IMG + fuse-derived EEN/ECC update (BDF-verified, Booter 0x57 guarded)")
    pai.add_argument("--bdf", required=True, help="target GPU PCI BDF")
    pai.add_argument("--nvflash", default="nvflash", help="path or binary name for nvflash")
    pai.add_argument("--enable-ecc", action="store_true", help="explicitly request EEN=ON (Pass 2; refused unless live OTP ECC is active and GFW==0x3FF)")
    pai.add_argument("--no-ecc", action="store_true", help="keep EEN=OFF for Pass-1 IMG sync (refuses if InfoROM EEN is already ON; use --disable-ecc to turn active ECC OFF)")
    pai.add_argument("--disable-ecc", action="store_true", help="explicitly clear InfoROM EEN from ON to OFF (requires typed DISABLE ECC <BDF> confirmation)")
    pai.add_argument("--match-img-ids", action="store_true", help="update InfoROM IMG PCI IDs to match live A100 adapter")
    pai.add_argument("--index", type=int, default=None, help="optional nvflash adapter index (cross-checked against BDF)")
    pai.add_argument("--execute", action="store_true", help="actually write patched InfoROM (default: dry-run)")
    pai.add_argument("--non-interactive-confirm", action="store_true", help="simulator-only test override (refused on live hardware)")
    pai.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("clear-hold", help="inspect or explicitly clear an ECID partial-burn hold after journal review")
    sp.add_argument("--ecid", required=True, help="card ECID whose PARTIAL_BURN_HOLD to inspect/clear")
    sp.add_argument("--reason", default="owner_verified", help="audit reason recorded in journal and card history")
    sp.add_argument("--yes-clear-hold", action="store_true", help="actually clear the hold (requires interactive TTY phrase)")
    sp.add_argument("--non-interactive-confirm", action="store_true", help="simulator-only test override")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    return p


def _parse_int_opt(flag: str, raw: str) -> int:
    try:
        return int(str(raw), 0)
    except ValueError as exc:
        raise ValueError(f"invalid integer for {flag}: {raw!r}") from exc


def _dispatch_10g(a) -> int:
    if a.subcmd == "intake":
        return _cmd_intake(a)
    if a.subcmd == "probe48g":
        return _cmd_probe48g(a)
    if a.subcmd == "rir":
        return _cmd_rir(a)
    if a.subcmd == "plan":
        return _cmd_plan(a)
    if a.subcmd == "tpc-matrix":
        return _cmd_tpc_matrix(a)
    if a.subcmd == "burn":
        return _cmd_burn(a)
    if a.subcmd == "verify-cold":
        return _cmd_verify_cold(a)
    if a.subcmd == "clear-hold":
        return _cmd_clear_hold(a)
    if a.subcmd == "a100":
        return _cmd_a100(a)
    raise SystemExit(f"Unknown 10g subcommand: {a.subcmd}")



def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return int(_dispatch_10g(a))
    except (HardwareError, ValueError, RuntimeError, PermissionError, OSError, json.JSONDecodeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
