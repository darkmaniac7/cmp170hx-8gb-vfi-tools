#!/usr/bin/env python3
"""CiMP post-unlock GA100 diagnostics CLI (`cimp diag`).

Works on both 8 GB (0x20C2 / 0x20B5) and 10 GB (0x2082 / 0x20F1) GA100 cards:
  cimp diag sm-check     per-SM silicon health (IMC, cbank, SMEM, RegFile, INT32/FP32/FP64, FP16/BF16 WMMA)
                         with optional %smid -> candidate (GPC, TPC) mapping
  cimp diag vram-stress  full-VRAM multi-pattern + pinned H2D/D2H CE copy stress
  cimp diag pramin       driverless L2-evicting (52..512 MiB) BAR0 PRAMIN memory sweep
  cimp diag qualify      unified qualification gate (SM/BF16, per-model idle leakage, PCIe AER, VRAM/ECC/Xid)
  cimp diag blackbox     decode InfoROM Blackbox objects (BBX/DEM/OMS/EEN/ECC/RPR/IMG) from ROM or live GPU
  cimp diag bridge       inspect, clamp, or restore upstream PCIe bridge MEM32/PREF64 windows and LnkCtl2
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(HERE)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from ten_gb.a100_vbios import (  # noqa: E402
    inspect_pci_bridge_readiness,
    repair_pci_bridge_for_flash,
    restore_pci_bridge_after_flash,
)
from ten_gb.inforom import decode_blackbox_bytes, read_blackbox_live  # noqa: E402
from ten_gb.probe48g import run_pramin_standalone  # noqa: E402
from ten_gb.bar0 import HardwareError, hardware_lock, normalize_bdf  # noqa: E402
from ten_gb.qualify import (  # noqa: E402
    qualify_fleet,
    query_nvidia_smi_fleet,
    resolve_caller_cuda_visible_uuids,
    run_sm_health_check,
    run_vram_stress,
)
from ten_gb.state import FleetWorkspace, atomic_write_json  # noqa: E402


def _default_build_dir(state_dir: str = "") -> Path:
    ws = FleetWorkspace.open(state_dir or None)
    return ws.root / "bin"


def _load_snapshot(path: str) -> dict | None:
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"Snapshot file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        regs = data.get("regs") if isinstance(data.get("regs"), dict) else data
        dsov_raw = regs.get("DSOV", data.get("dsov"))
        if dsov_raw is not None:
            try:
                dsov_v = int(dsov_raw, 0) if isinstance(dsov_raw, str) else int(dsov_raw)
            except (TypeError, ValueError):
                dsov_v = 1
            if dsov_v == 0:
                raise ValueError(f"Snapshot {p} has DSOV=0 (not a cold boot); pass a cold DSOV=1 post-burn snapshot")
    return data


def _check_ga100_target(hit: dict, *, allow_non_ga100: bool = False) -> None:
    if allow_non_ga100:
        return
    if not bool(hit.get("is_ga100")):
        raise ValueError(
            f"target GPU {hit.get('index')} ({hit.get('bdf')}, {hit.get('name')}) is not a GA100 "
            "(pass --all-gpus to explicitly target a non-GA100 device)"
        )


def _resolve_uuid_for_bdf(bdf: str, *, allow_non_ga100: bool = False) -> tuple[str, str]:
    want = normalize_bdf(bdf)
    rows = query_nvidia_smi_fleet()
    hit = next((r for r in rows if r["bdf"] == want), None)
    if hit is None:
        raise SystemExit(f"REFUSED: target BDF {want} not found in nvidia-smi output")
    _check_ga100_target(hit, allow_non_ga100=allow_non_ga100)
    uuid = str(hit.get("uuid") or "").strip()
    if not uuid or uuid.upper() in ("N/A", "[N/A]"):
        raise SystemExit(f"REFUSED: target BDF {want} has no readable NVIDIA UUID")
    return want, uuid


def _resolve_uuid_for_gpu_index(gpu_idx: int, *, allow_non_ga100: bool = False) -> tuple[str, str]:
    """Map nvidia-smi GPU index N to (bdf, uuid) so --gpu N is always UUID-pinned at ordinal 0."""
    rows = query_nvidia_smi_fleet()
    hit = next((r for r in rows if int(r["index"]) == int(gpu_idx)), None)
    if hit is None:
        raise SystemExit(f"REFUSED: GPU index {gpu_idx} not found in nvidia-smi output")
    _check_ga100_target(hit, allow_non_ga100=allow_non_ga100)
    uuid = str(hit.get("uuid") or "").strip()
    if not uuid or uuid.upper() in ("N/A", "[N/A]"):
        raise SystemExit(f"REFUSED: GPU index {gpu_idx} ({hit['bdf']}) has no readable NVIDIA UUID")
    return str(hit["bdf"]), uuid


def _cmd_sm_check(a) -> int:
    n_targets = int(bool(a.all)) + int(a.gpu is not None) + int(bool(a.bdf))
    if n_targets == 0:
        raise SystemExit(
            "REFUSED: sm-check requires explicit --bdf <bdf>, --gpu <idx>, or --all "
            "(prevents testing unintended GPUs on multi-GPU hosts)."
        )
    if n_targets > 1:
        raise ValueError("REFUSED: sm-check accepts only one of --bdf, --gpu, or --all")
    snap = _load_snapshot(a.snapshot)
    cuda_vis = None
    exp_bdf = None
    allow_non_ga = bool(getattr(a, "all_gpus", False))
    disp_gpu_idx = int(a.gpu) if (not a.all and a.gpu is not None) else None
    if a.bdf:
        exp_bdf, cuda_vis = _resolve_uuid_for_bdf(a.bdf, allow_non_ga100=allow_non_ga)
        gpu_idx: int | None = 0
    elif a.gpu is not None:
        exp_bdf, cuda_vis = _resolve_uuid_for_gpu_index(int(a.gpu), allow_non_ga100=allow_non_ga)
        gpu_idx = 0
    else:
        gpu_idx = None
        fleet = query_nvidia_smi_fleet()
        caller_uuids = resolve_caller_cuda_visible_uuids(fleet, include_non_ga100=allow_non_ga)
        if caller_uuids is not None:
            cuda_vis = ",".join(caller_uuids)
        elif not allow_non_ga:
            ga_cards = [c for c in fleet if bool(c.get("is_ga100"))]
            if not ga_cards:
                raise RuntimeError(
                    "No GA100 GPUs detected for sm-check --all (pass --all-gpus to include non-GA100 devices)"
                )
            for c in ga_cards:
                u = str(c.get("uuid") or "").strip()
                if u in ("", "N/A", "[N/A]"):
                    raise RuntimeError("Missing GPU UUID for GA100 card; refusing unpinned sm-check --all")
            cuda_vis = ",".join(str(c["uuid"]).strip() for c in ga_cards)
    res = run_sm_health_check(
        _default_build_dir(a.state_dir),
        gpu_index=gpu_idx,
        iters=a.iters,
        self_test=a.self_test,
        snapshot=snap,
        cuda_visible_devices=cuda_vis,
        expected_bdf=exp_bdf,
    )
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for g in res["gpus"]:
            status = "PASS" if g["passed"] else "FAIL"
            shown_idx = disp_gpu_idx if disp_gpu_idx is not None else g["gpu_index"]
            print(
                f"GPU {shown_idx} ({g['bdf']} | {g['name']}): {status} | "
                f"SMs={g['sm_count']} full_cov={g['full_coverage']} faults={g['fault_count']}"
            )
            if g["failing_smids"]:
                print(f"  failing_smids={g['failing_smids']} tests={g['failing_tests']}")
            for c in g.get("candidate_tpcs", []):
                print(
                    f"  candidate SM {c['smid']} -> GPC {c['candidate_gpc']} TPC {c['candidate_tpc']} "
                    f"(verify via SW-IFF before permanent burn)"
                )
    return 0 if res["passed"] else 1


def _cmd_vram_stress(a) -> int:
    if a.bdf and a.gpu is not None:
        raise ValueError("REFUSED: vram-stress accepts only one of --bdf or --gpu")
    if a.gpu is None and not a.bdf:
        raise SystemExit(
            "REFUSED: vram-stress requires explicit --bdf <bdf> or --gpu <idx> "
            "(prevents stressing GPU 0 by accident on multi-GPU hosts)."
        )
    cuda_vis = None
    exp_bdf = None
    allow_non_ga = bool(getattr(a, "all_gpus", False))
    disp_gpu_idx = int(a.gpu) if a.gpu is not None else None
    if a.bdf:
        exp_bdf, cuda_vis = _resolve_uuid_for_bdf(a.bdf, allow_non_ga100=allow_non_ga)
        gpu_idx = 0
    else:
        exp_bdf, cuda_vis = _resolve_uuid_for_gpu_index(int(a.gpu), allow_non_ga100=allow_non_ga)
        gpu_idx = 0
    res = run_vram_stress(
        _default_build_dir(a.state_dir),
        gpu_index=gpu_idx,
        fraction=a.fraction,
        passes=a.passes,
        cuda_visible_devices=cuda_vis,
        expected_bdf=exp_bdf,
    )
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        status = "PASS" if res["passed"] else "FAIL"
        shown_idx = disp_gpu_idx if disp_gpu_idx is not None else res["gpu_index"]
        print(
            f"GPU {shown_idx} VRAM/CE stress (frac={res['fraction']:.2f}, {res['passes']} pass(es)): {status} | "
            f"errors={res.get('errors', 'N/A')} sm_errors={res.get('sm_errors', 'N/A')} ce_errors={res.get('ce_errors', 'N/A')}"
        )
    return 0 if res["passed"] else 1


def _cmd_pramin(a) -> int:
    if not (52 <= int(a.sweep_mib) <= 512):
        raise SystemExit(f"REFUSED: --sweep-mib must be between 52 and 512 MiB (got {a.sweep_mib})")
    res = run_pramin_standalone(a.bdf, sweep_mib=a.sweep_mib, build_dir=_default_build_dir(a.state_dir))
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        m = res.get("metrics") or {}
        status = "PASS" if res["passed"] else "FAIL"
        print(
            f"PRAMIN {res['bdf']} ({res['sweep_mib']} MiB): {status} | "
            f"bad_words={m.get('bad_words', 'N/A')}/{m.get('total_words', 'N/A')}"
        )
        if res.get("stderr"):
            print(res["stderr"], file=sys.stderr)
    return 0 if res["passed"] else 1


def _cmd_qualify(a) -> int:
    n_q_targets = int(bool(a.all)) + int(a.gpu is not None) + int(bool(a.bdf))
    if n_q_targets > 1:
        raise ValueError("REFUSED: qualify accepts at most one of --bdf, --gpu, or --all")
    ws = FleetWorkspace.open(a.state_dir or None)
    snap = _load_snapshot(a.snapshot)
    gpu_idx = None if a.all or a.gpu is None else int(a.gpu)
    with hardware_lock():
        res = qualify_fleet(
            ws,
            gpu_index=gpu_idx,
            target_bdf=(a.bdf or None),
            sm_iters=a.iters,
            vram_passes=a.vram_passes,
            vram_fraction=a.vram_fraction,
            skip_vram=a.skip_vram,
            include_all_gpus=bool(a.all_gpus),
            snapshot=snap,
            remediate=bool(a.remediate),
            swiff_verified_receipt=(a.swiff_verified_receipt or None),
            idle_settle_s=float(a.idle_settle),
            allow_ecc_disabled=bool(a.allow_ecc_disabled),
            allow_partial_vram=bool(a.allow_partial_vram),
            allow_unverified_sm_count=bool(getattr(a, "allow_unverified_sm_count", False)),
            min_pcie_gen=int(getattr(a, "min_pcie_gen", 3)),
            min_pcie_width=int(getattr(a, "min_pcie_width", 4)),
            on_progress=(None if a.json else (lambda msg, _c=None, _t=None: print(f"[diag] {msg}", file=sys.stderr))),
        )
    if a.out:
        atomic_write_json(Path(a.out), res)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Qualification: {res['passed_cards']}/{res['total_cards']} passed "
            f"(receipt: {res['report_path']})"
        )
        for c in res["cards"]:
            st = "PASS" if c["passed"] else "FAIL"
            lk = c["idle_leakage"]
            tc_v = lk.get("temp_c")
            t_suf = f" @{tc_v:.0f}C" if tc_v is not None else ""
            idle_s = f"{lk['idle_w']:.1f}W{t_suf}" if lk.get("idle_w") is not None else "N/A"
            if not c["aer"].get("aer_readable"):
                aer = "UNREADABLE"
            elif c["aer"].get("has_uncorrectable_aer"):
                aer = "UE"
            else:
                aer = "OK"
            sm = c["sm_health"] or {}
            vh = c["vram_health"]
            print(
                f"  GPU {c['index']} {c['bdf']} ({c['memory_total_mib']} MiB, {c['pcie_link']}): {st} | "
                f"SM={'PASS' if sm.get('passed') else 'FAIL'} | "
                f"Idle={idle_s} ({lk['status']}) | AER={aer} | VRAM={vh['status']}"
            )
            for wrn in (c.get("card_spec_check") or {}).get("warnings") or []:
                print(f"    SPEC WARN: {wrn}")
            if not c["passed"]:
                for iss in (c.get("card_spec_check") or {}).get("issues") or []:
                    print(f"    SPEC FAIL: {iss}")
                if not lk.get("passed") and lk.get("note"):
                    print(f"    IDLE FAIL: {lk['note']}")
                if not c["aer"].get("aer_readable") or c["aer"].get("has_uncorrectable_aer"):
                    print(f"    AER FAIL: {c['aer'].get('error') or c['aer'].get('uesta') or 'uncorrectable AER'}")
                if not vh.get("passed"):
                    for rsn in vh.get("reasons") or []:
                        print(f"    VRAM FAIL: {rsn}")
                if sm and not sm.get("passed") and sm.get("error"):
                    print(f"    SM FAIL: {sm['error']}")
            if c.get("remediation_plan"):
                rp = c["remediation_plan"]
                print(
                    f"    SW-IFF verified remediation queued: exclude TPCs {rp.get('added_exclude_tpcs')} "
                    f"(plan={rp.get('plan_path')})"
                )
            elif c.get("remediation_advisory"):
                adv = c["remediation_advisory"]
                print(f"    Advisory: {adv.get('note')}")
    return 0 if res["all_passed"] else 1


def _cmd_blackbox(a) -> int:
    if a.rom:
        p = Path(a.rom)
        if not p.is_file():
            raise SystemExit(f"ROM file not found: {p}")
        res = decode_blackbox_bytes(p.read_bytes())
        res["source"] = str(p)
    elif a.bdf:
        res = read_blackbox_live(a.bdf)
        res["source"] = a.bdf
    else:
        raise SystemExit("Pass --rom PATH or --bdf BDF")
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        tags = sorted((res.get("objects") or {}).keys())
        print(f"InfoROM Blackbox ({res['source']}): objects={tags} slot_counts={res.get('prom_journal_slot_counts', {})}")
        for k in ("een_enabled", "img_pci_ids", "bbx_present", "rpr_present"):
            if k in res:
                print(f"  {k}: {res[k]}")
    return 0


def _cmd_bridge(a) -> int:
    if a.restore_lnkctl2 is not None:
        orig_v = None if a.restore_lnkctl2 in ("auto", "") else int(a.restore_lnkctl2, 0)
        res = restore_pci_bridge_after_flash(a.bdf, orig_v, execute=bool(a.yes))
        if not a.yes:
            res["note"] = "Dry run only. Pass --restore-lnkctl2 --yes to restore upstream PCIe bridge LnkCtl2."
    elif a.repair:
        if not a.yes:
            res = repair_pci_bridge_for_flash(a.bdf, execute=False)
            res["note"] = "Dry run only. Pass --repair --yes to apply upstream PCIe bridge register writes."
        else:
            res = repair_pci_bridge_for_flash(a.bdf, execute=True)
    else:
        res = inspect_pci_bridge_readiness(a.bdf)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        ok = res.get("ready", res.get("ok", False))
        print(f"PCIe Bridge ({a.bdf}): ready={ok} upstream={res.get('upstream_bridge', 'N/A')}")
        for w in res.get("warnings", []):
            print(f"  WARN: {w}")
        for issue in res.get("issues", []):
            print(f"  ISSUE: {issue}")
        for op in res.get("repair_writes", []):
            print(f"  REPAIR: {op}")
    return 0 if res.get("ready", res.get("ok", True)) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp diag",
        description="Post-unlock GA100 diagnostics (SM/BF16 health, idle leakage, PCIe AER, VRAM/PRAMIN, InfoROM Blackbox, bridge clamp)",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    sp = sub.add_parser("sm-check", help="run per-SM silicon health check (IMC/SMEM/RegFile/FP64/FP16/BF16 WMMA)")
    sp.add_argument("--bdf", default="", help="target a single GPU by PCI BDF (UUID-pinned)")
    sp.add_argument("--gpu", type=int, default=None, help="CUDA GPU index under PCI_BUS_ID order")
    sp.add_argument("--all", action="store_true", help="explicitly test all visible CUDA GPUs")
    sp.add_argument("--all-gpus", action="store_true", help="allow targeting non-GA100 GPUs")
    sp.add_argument("--iters", type=int, default=3, help="kernel iterations per GPU (default: 3)")
    sp.add_argument("--self-test", action="store_true", help="inject synthetic faults to verify fault reporting")
    sp.add_argument("--snapshot", default="", help="optional 8GB vfi_snap or 10GB intake JSON to map failing %%smid -> GPC:TPC")
    sp.add_argument("--state-dir", default="", help="workspace directory for compiled helper binaries")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("vram-stress", help="run full-VRAM multi-pattern + pinned H2D/D2H CE stress")
    sp.add_argument("--bdf", default="", help="target a single GPU by PCI BDF (UUID-pinned)")
    sp.add_argument("--gpu", type=int, default=None, help="CUDA GPU index under PCI_BUS_ID order")
    sp.add_argument("--fraction", type=float, default=0.94, help="fraction of free VRAM to test (0.05..0.98, default: 0.94)")
    sp.add_argument("--passes", type=int, default=2, help="full-VRAM passes (default: 2)")
    sp.add_argument("--all-gpus", action="store_true", help="allow targeting non-GA100 GPUs")
    sp.add_argument("--state-dir", default="", help="workspace directory for compiled helper binaries")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("pramin", help="run driverless L2-evicting (52..512 MiB) BAR0 PRAMIN memory sweep")
    sp.add_argument("--bdf", required=True, help="driverless GPU PCI BDF (e.g. 0000:01:00.0)")
    sp.add_argument("--sweep-mib", type=int, default=64, help="MiB to sweep (52..512 MiB; default 64)")
    sp.add_argument("--state-dir", default="", help="workspace directory for compiled helper binaries")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("qualify", help="run unified qualification gate (SM/BF16, idle leakage, AER, VRAM/ECC/Xid)")
    sp.add_argument("--gpu", type=int, default=None, help="nvidia-smi GPU index (default: all GA100 GPUs)")
    sp.add_argument("--bdf", default="", help="target a single GPU by PCI BDF (e.g. 0000:41:00.0)")
    sp.add_argument("--all", action="store_true", help="qualify all GA100 GPUs")
    sp.add_argument("--all-gpus", action="store_true", help="include non-GA100 NVIDIA GPUs in qualification")
    sp.add_argument("--iters", type=int, default=3, help="SM health check iterations (default: 3)")
    sp.add_argument("--skip-vram", action="store_true", help="skip CUDA VRAM/CE stress pass")
    sp.add_argument("--vram-passes", type=int, default=2, help="VRAM stress passes (default: 2)")
    sp.add_argument("--vram-fraction", type=float, default=0.94, help="VRAM fraction for stress pass (default: 0.94)")
    sp.add_argument("--idle-settle", type=float, default=30.0, help="max seconds to settle warm or post-work GPUs before reading idle power/P-state (default: 30; 0 disables)")
    sp.add_argument("--allow-ecc-disabled", action="store_true", help="explicitly permit ECC Disabled on native A100 cards")
    sp.add_argument("--allow-partial-vram", action="store_true", help="explicitly permit VRAM stress below 50 percent of total VRAM")
    sp.add_argument("--allow-unverified-sm-count", action="store_true", help="explicitly allow qualification without a post-burn snapshot or ECID SM-count record")
    sp.add_argument("--min-pcie-gen", type=int, default=3, help="minimum required observed PCIe link gen 1..4 (default: 3; use 1 or 2 for Gen1/Gen2 risers)")
    sp.add_argument("--min-pcie-width", type=int, default=4, help="minimum required observed PCIe link width 1/4/8/16 (default: 4; use 16 for cap-modded cards)")
    sp.add_argument("--snapshot", default="", help="optional single-card 8GB vfi_snap or 10GB intake JSON for %%smid -> GPC:TPC mapping")
    sp.add_argument("--state-dir", default="", help="workspace directory (default: ~/.config/cimp/ten-gb)")
    sp.add_argument("--remediate", action="store_true", help="queue targeted TPC-only FF plan when paired with --swiff-verified-receipt")
    sp.add_argument("--swiff-verified-receipt", default="", help="JSON receipt proving candidate (GPC, TPC) was isolated via SW-IFF and re-tested clean")
    sp.add_argument("--out", default="", help="optional path to write 0600 JSON receipt")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("blackbox", help="decode InfoROM Blackbox objects (BBX/DEM/OMS/EEN/ECC/RPR) from ROM or live GPU")
    sp.add_argument("--rom", default="", help="path to saved 1 MiB VBIOS/PROM dump")
    sp.add_argument("--bdf", default="", help="live GPU PCI BDF (reads via /dev/gpcprobe or BAR0)")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    sp = sub.add_parser("bridge", help="inspect, clamp, or restore upstream PCIe bridge MEM32/PREF64 windows and LnkCtl2")
    sp.add_argument("--bdf", required=True, help="GPU PCI BDF (e.g. 0000:01:00.0)")
    sp.add_argument("--repair", action="store_true", help="plan (or with --yes, apply) upstream PCIe bridge window/Gen1 clamp fix")
    sp.add_argument("--restore-lnkctl2", nargs="?", const="auto", default=None, metavar="HEX", help="restore upstream PCIe bridge LnkCtl2 (saved pre-clamp value or explicit Gen2..Gen5 hex)")
    sp.add_argument("--yes", action="store_true", help="apply bridge writes (required with --repair or --restore-lnkctl2)")
    sp.add_argument("--json", action="store_true", help="emit JSON output")

    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        if a.subcmd == "sm-check":
            return _cmd_sm_check(a)
        if a.subcmd == "vram-stress":
            return _cmd_vram_stress(a)
        if a.subcmd == "pramin":
            return _cmd_pramin(a)
        if a.subcmd == "qualify":
            return _cmd_qualify(a)
        if a.subcmd == "blackbox":
            return _cmd_blackbox(a)
        if a.subcmd == "bridge":
            return _cmd_bridge(a)
    except (ValueError, RuntimeError, HardwareError, PermissionError, OSError, json.JSONDecodeError) as exc:
        msg = str(exc)
        low_m = msg.lower()
        if ("nvidia-smi not found" in low_m or "nvidia-smi failed" in low_m or "could not communicate with the nvidia driver" in low_m):
            msg += " (Stage 7 [D] / qualify requires the NVIDIA driver loaded and nvcc; standard driverless pci-stub benches cannot run CUDA diagnostics)"
        if getattr(a, "json", False) and a.subcmd == "qualify":
            print(json.dumps({"all_passed": False, "passed_cards": 0, "total_cards": 0, "cards": [], "error": msg}, indent=2))
        print(msg if msg.startswith("REFUSED:") else f"REFUSED: {msg}", file=sys.stderr)
        return 75 if "holds" in msg else 1
    raise SystemExit(f"Unknown diag subcommand: {a.subcmd}")


if __name__ == "__main__":
    sys.exit(main())
