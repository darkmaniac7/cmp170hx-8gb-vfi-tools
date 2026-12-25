#!/usr/bin/env python3
"""CiMP HBM memory CLI dispatcher: `cimp mem run`, `cimp mem topo`, and `cimp mem` triage.

- `cimp mem run`: SHA-256-pinned memtest_vulkan v0.5.0 runner + headless Vulkan ICD +
  guarded bench --temp-driver mode + IFTTT Next-Step workflow verdict + 0600 receipt.
- `cimp mem topo`: read-only GA100 6-stack HBM2e physical topology decoder.
- `cimp mem [triage args]`: delegates directly to tools/mem/badblk_plan.py (full backward compatibility).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(HERE)
MEM_DIR = os.path.join(TOOLS_DIR, "mem")
for _p in (HERE, TOOLS_DIR, MEM_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import badblk_plan as bp  # noqa: E402
import hbm_topo as ht  # noqa: E402
import mem_runner as mr  # noqa: E402


def _resolve_card_snapshot_path(card_cfg: dict[str, Any]) -> str:
    """Resolve the local cold snapshot JSON path for a card entry (snapshot_local or plan_local/die_dump)."""
    cand = str(card_cfg.get("snapshot_local") or "").strip()
    if cand and os.path.isfile(cand):
        return cand
    plan_dir = str(card_cfg.get("plan_local") or "").strip()
    die_dump = str(card_cfg.get("die_dump") or "").strip()
    if plan_dir and die_dump:
        p = os.path.join(plan_dir, die_dump)
        if os.path.isfile(p):
            return p
    return ""


def _resolve_profile_card(
    cimp_mod, profile: str, card_arg: str = ""
) -> tuple[dict[str, Any], dict[str, Any], list[str] | None, dict[str, str] | None]:
    """Resolve bench profile, selected card config, SSH command prefix, and bench env if cimp_mod is available."""
    if cimp_mod is None or not hasattr(cimp_mod, "resolve"):
        return {}, {}, None, None
    try:
        eff, _src, cards = cimp_mod.resolve(profile)
    except Exception:
        return {}, {}, None, None
    if not isinstance(eff, dict):
        eff = {}
    if not isinstance(cards, dict):
        cards = {}
    label = (card_arg or eff.get("card") or "").strip()
    card_cfg = dict(cards.get(label) or {}) if label else {}
    ssh_cmd: list[str] | None = None
    ssh_env: dict[str, str] | None = None
    try:
        if eff.get("bench_host"):
            if hasattr(cimp_mod, "bench_env"):
                _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
                ssh_cmd = ["ssh"] + list(batch) + ["cimp-bench"]
                ssh_env = dict(env)
            elif hasattr(cimp_mod, "ssh_base"):
                ssh_cmd = list(cimp_mod.ssh_base(eff))
    except Exception:
        ssh_cmd = None
        ssh_env = None
    return eff, card_cfg, ssh_cmd, ssh_env


def build_run_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="cimp mem run",
        description=(
            "Run SHA-256-pinned memtest_vulkan v0.5.0 (local, SSH, bench --temp-driver, or --mock-log replay), "
            "run badblk_plan triage + runtime telemetry extraction, save a private (0600) receipt, and emit IFTTT next steps."
        ),
    )
    ap.add_argument("--card", default="", help="card label from profile (used for receipt binding and bench lookup)")
    ap.add_argument("--bdf", default="", help="target GPU PCI BDF (DDDD:BB:DD.F or BB:DD.F)")
    ap.add_argument("--local", action="store_true", help="run memtest_vulkan locally on this host")
    ap.add_argument("--host", default="", help="run memtest_vulkan on a remote host (user@host)")
    ap.add_argument("--temp-driver", action="store_true", help="on a cold-boot (DSOV=1, or 10 GB permanent RIR DSOV=0; EN_SW=0) pci-stub bench, temporarily load nvidia/nvidia-uvm and restore on exit")
    ap.add_argument("--driver-dir", default="", help="directory holding nvidia.ko + nvidia-uvm.ko (or 'system' for modprobe) under --temp-driver")
    ap.add_argument("--vk-dir", default="", help="directory containing libEGL_nvidia.so.0 for headless Vulkan ICD generation")
    ap.add_argument("--memtest-bin", default="", help="path to memtest_vulkan binary (verified against pinned v0.5.0 SHA-256)")
    ap.add_argument("--fetch", action="store_true", help="download and SHA-256-verify pinned memtest_vulkan v0.5.0 into ~/.cache/cimp/memtest_vulkan/")
    ap.add_argument("--allow-unpinned", action="store_true", help="allow running a memtest_vulkan binary whose SHA-256 differs from pinned v0.5.0")
    ap.add_argument("--allow-loaded-nvidia", action="store_true", help="explicitly allow --temp-driver when nvidia module is already loaded")
    ap.add_argument("--duration", "--timeout", dest="duration", type=float, default=mr.DEFAULT_DURATION_S,
                    help="maximum run duration in seconds before clean stop (default %.0fs for full 5-min standard pass)" % mr.DEFAULT_DURATION_S)
    ap.add_argument("--snapshot", default="", help="path to vfi_snap.py cold snapshot JSON for live die-ID verification and card binding")
    ap.add_argument("--save-receipt", default="", help="write private (0600) card-bound triage + IFTTT receipt JSON to PATH")
    ap.add_argument("--vram-gib", type=float, default=None, help="explicit VRAM geometry in GiB (e.g. 64 or 80)")
    ap.add_argument("--mock-log", default="", help="offline replay: triage an existing memtest_vulkan log file instead of executing hardware")
    ap.add_argument("--mock-nsmi", default="", help="offline replay: optional nvidia-smi -q text file paired with --mock-log")
    ap.add_argument("--mock-dmesg", default="", help="offline replay: optional dmesg log file paired with --mock-log")
    ap.add_argument("--json", action="store_true", help="emit structured JSON output including report and ifttt")
    return ap


def cmd_mem_run(cimp_mod=None, profile: str = "default", argv: list[str] | None = None) -> int:
    ap = build_run_parser()
    a = ap.parse_args(argv)

    eff, card_cfg, profile_ssh, profile_env = _resolve_profile_card(cimp_mod, profile, a.card)
    card_label = (a.card or eff.get("card") or "").strip()
    bdf = (a.bdf or card_cfg.get("bdf") or eff.get("bdf") or "").strip()
    host = (a.host or "").strip()
    ssh_cmd = None
    ssh_env = None
    if not a.mock_log and not a.local and not host:
        if a.temp_driver or eff.get("bench_host"):
            host = str(eff.get("bench_host") or "").strip()
            ssh_cmd = profile_ssh
            ssh_env = profile_env
        else:
            # Default to local if neither --host nor bench profile is configured
            a.local = True

    snapshot = (a.snapshot or "").strip()
    if not snapshot and a.temp_driver:
        snapshot = _resolve_card_snapshot_path(card_cfg)
    if not bdf and not snapshot and a.temp_driver and cimp_mod is not None:
        try:
            import cimp_media as cmed
            ds = cmed.probe_target_driver_state(cimp_mod, profile, eff=eff, host="" if profile_ssh else host)
            if isinstance(ds, dict) and ds.get("ok") and ds.get("bdf"):
                bdf = str(ds["bdf"]).strip()
        except Exception:
            pass

    def _stream(chunk: str) -> None:
        if not a.json:
            sys.stdout.write(chunk)
            sys.stdout.flush()

    if not a.mock_log and not a.json:
        print(
            "Note: memtest_vulkan prints progress every ~30s during the 5-min soak (30s quiet pauses between lines are normal; Ctrl+C cancels cleanly).",
            file=sys.stderr,
            flush=True,
        )

    try:
        res = mr.run_mem_e2e(
            card_label=card_label,
            bdf=bdf,
            local=bool(a.local),
            host=host,
            temp_driver=bool(a.temp_driver),
            driver_dir=a.driver_dir,
            vk_dir=a.vk_dir,
            memtest_bin=a.memtest_bin,
            fetch=bool(a.fetch),
            allow_unpinned=bool(a.allow_unpinned),
            allow_loaded_nvidia=bool(a.allow_loaded_nvidia),
            duration=float(a.duration),
            snapshot=snapshot,
            save_receipt=a.save_receipt,
            mock_log=a.mock_log,
            mock_nsmi=a.mock_nsmi,
            mock_dmesg=a.mock_dmesg,
            vram_gib=a.vram_gib,
            ssh_cmd=ssh_cmd,
            ssh_env=ssh_env,
            stream_cb=_stream if (not a.mock_log and not a.json) else None,
        )
    except (OSError, ValueError, RuntimeError, mr.LockBusyError) as exc:
        if a.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("ERROR: %s" % exc, file=sys.stderr)
        return 2

    ok_run = bool(res.get("ok", False))
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if ok_run else 1

    rep = res.get("report")
    if isinstance(rep, dict) and rep.get("verdict"):
        for ln in bp.format_report_lines(rep):
            print(ln)
        print("")
    dh = res.get("device_health")
    if isinstance(dh, dict):
        ecc_s = ""
        v_dram = dh.get("volatile_ecc_dram_correctable_run")
        v_sram = dh.get("volatile_ecc_sram_correctable_run")
        v_dbe = dh.get("volatile_ecc_uncorrectable")
        if v_dram is not None or v_dbe is not None:
            ecc_s = " hbm_dram_sbe=%s ecc_dbe=%s" % (
                v_dram if v_dram is not None else "-",
                v_dbe if v_dbe is not None else "-",
            )
        if v_sram is not None and v_sram > 0:
            ecc_s += " ondie_sram_sbe=%s" % v_sram
        bh = dh.get("bank_remap_histogram")
        if isinstance(bh, dict) and bh:
            tot_b = sum(int(v) for v in bh.values())
            ecc_s += " banks_max=%d/%d" % (int(bh.get("max") or 0), tot_b)
        print("Device Health: status=%s app_passed=%s cleared_for_production=%s%s" % (
            dh.get("status", "?"), dh.get("app_passed"), dh.get("cleared_for_production"), ecc_s
        ))
        for blk in (dh.get("blockers") or []):
            print("  [!] %s" % blk)
        for wrn in (dh.get("warnings") or []):
            print("  [~] %s" % wrn)
        print("")
    if isinstance(res.get("ifttt"), dict):
        for ln in mr.format_ifttt_lines(res["ifttt"]):
            print(ln)
    if res.get("receipt_path"):
        print("\nSaved private (0600) HBM receipt -> %s" % res["receipt_path"])
    if res.get("evidence_path"):
        print("\nPreserved failed-run evidence (0600, NOT a verified receipt) -> %s" % res["evidence_path"])
    if res.get("restore") is not None:
        rst = res["restore"]
        print("Temp-driver restore: ok=%s driver=%s nvidia_still_loaded=%s" % (
            rst.get("ok"), rst.get("restored_driver"), rst.get("nvidia_still_loaded")
        ))
    if not ok_run:
        print("ERROR: %s" % (res.get("error") or "cimp mem run failed"), file=sys.stderr)
        return 1
    return 0


def cmd_mem_topo(cimp_mod=None, profile: str = "default", argv: list[str] | None = None) -> int:
    rest = list(argv or [])
    # Convenience: allow `--card <label>` when no snapshot/mask was explicitly given
    if "--card" in rest:
        idx = rest.index("--card")
        if idx + 1 < len(rest):
            card_lbl = rest[idx + 1]
            rest = rest[:idx] + rest[idx + 2:]
            _eff, card_cfg, _ssh, _env = _resolve_profile_card(cimp_mod, profile, card_lbl)
            snap_p = _resolve_card_snapshot_path(card_cfg)
            has_pos_or_mask = any(
                (not tok.startswith("-")) or tok in ("--fbp-disable", "--fbp-defective")
                for tok in rest
            )
            if snap_p and not has_pos_or_mask:
                rest = [snap_p] + rest
    return ht.main(rest)


def main(cimp_mod=None, profile: str = "default", argv: list[str] | None = None) -> int:
    rest = list(argv if argv is not None else sys.argv[1:])
    if rest and rest[0] == "run":
        return cmd_mem_run(cimp_mod=cimp_mod, profile=profile, argv=rest[1:])
    if rest and rest[0] == "topo":
        return cmd_mem_topo(cimp_mod=cimp_mod, profile=profile, argv=rest[1:])
    return bp.main(rest)


if __name__ == "__main__":
    raise SystemExit(main())
