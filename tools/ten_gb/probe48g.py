"""Automated 6th-HBM-stack / candidate-stack detector and volatile SW-IFF PRAMIN probe.

Adapted from mattbelli/cmpctl (MIT License; see LICENSE-cmpctl) and hardened with:
  - Fail-closed STATUS_OPT_FBP + FBPA_NUM_ACTIVE verification before accepting 0 errors
    (prevents false-positive CLEAN verdicts if the volatile unmask did not take effect).
  - Optional GPU-only PCIe FLR after volatile SW-IFF staging so devinit re-trains the
    newly unmasked HBM stack(s) on live hardware.
  - Configurable target FBP mask (default 0x000 = all 12 FBPs / 48 GiB on 10 GB; also
    supports e.g. 0x840 = 10 FBPs / 80 GiB or 0x000 = 12 FBPs / 96 GiB on 8 GB cards).

Zero OTP writes and zero InfoROM writes.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from . import constants as C
from .bar0 import FuseBank, HardwareError, hardware_lock, normalize_bdf, read_ecid, require_driverless, sysfs_pci_device_dir, trigger_gpu_flr
from .intake import decode_hbm_topology, popcount
from .state import FleetWorkspace, atomic_write_json, host_binding, record_volatile_probe_taint, sha256_bytes, utc_now

# 11 FBP-family fuse registers overridden in volatile SW-IFF stack probing.
VOLATILE_48G_CLEAR_REGS: tuple[tuple[str, int], ...] = (
    ("OPT_FBP_DISABLE", 0x820364),
    ("OPT_FBPA_DISABLE", 0x820368),
    ("OPT_FBIO_DISABLE", 0x82036C),
    ("OPT_ROP_L2_DISABLE", 0x8202C4),
    ("OPT_FBP_DISABLE_CP", 0x820234),
    ("OPT_FBPA_DISABLE_CP", 0x820454),
    ("OPT_ROP_L2_DISABLE_CP", 0x8202E4),
    ("OPT_FBP_DEFECTIVE", 0x8205CC),
    ("OPT_FBPA_DEFECTIVE", 0x8205D0),
    ("OPT_FBIO_DEFECTIVE", 0x8205D4),
    ("OPT_ROP_L2_DEFECTIVE", 0x8205E8),
)

_FBP_12BIT_REGS = frozenset({0x820364, 0x820234, 0x8205CC})


def expand_fbp_to_24bit(fbp_mask: int) -> int:
    """Expand a 12-bit FBP mask into a 24-bit FBPA/FBIO/ROP_L2 mask (2 bits per FBP)."""
    out = 0
    for f in range(12):
        if (fbp_mask >> f) & 1:
            out |= 0x3 << (2 * f)
    return out


def validate_target_fbp_mask(fbp_mask: int) -> None:
    """Validate 12-bit target FBP mask against the GA100 Atomic Crossbar Pairing Law."""
    if not (0 <= fbp_mask <= 0xFFF) or fbp_mask == 0xFFF:
        raise ValueError(f"Invalid target FBP mask 0x{fbp_mask:X}")
    for a, b in C.ATOMIC_FBP_PAIRS:
        if ((fbp_mask >> a) & 1) != ((fbp_mask >> b) & 1):
            raise ValueError(
                f"Target FBP mask 0x{fbp_mask:03X} violates GA100 Atomic Crossbar Pairing Law on pair {{{a},{b}}}"
            )


def screen_48g_candidates(ws: FleetWorkspace) -> list[dict[str, Any]]:
    """Read-only screen using saved ECID intake dumps."""
    out: list[dict[str, Any]] = []
    for rec in ws.list_cards():
        intake_path = rec.get("latest_intake")
        if not intake_path or not Path(intake_path).exists():
            continue
        snap = json.loads(Path(intake_path).read_text(encoding="utf-8"))
        opt = {k: int(v, 16) for k, v in snap["opt_regs"].items()}
        hbm = decode_hbm_topology(
            opt["fbp_disable"],
            opt["fbp_defective"],
            opt["fbpa_disable"],
            opt["fbpa_defective"],
            int(snap["sku_id"]),
            fbio_def=opt.get("fbio_defective", 0),
            rop_l2_def=opt.get("rop_l2_defective", 0),
            rop_l2_cp=opt.get("rop_l2_disable_cp", 0),
        )
        out.append({
            "ecid": snap["ecid"],
            "bdf": snap["bdf"],
            "sku": snap["sku_name"],
            "dsov": snap["dsov"],
            "fbp_disable": f"0x{opt['fbp_disable']:03X}",
            "fbp_defective": f"0x{opt['fbp_defective']:03X}",
            "candidate_48g": hbm["candidate_48g"],
            "reason": hbm["candidate_48g_reason"] or "5_physical_stacks_40gb_max",
            "stack_diagnosis": hbm.get("stack_diagnosis", ""),
        })
    return out


def compile_pramin_probe(build_dir: Path) -> Path:
    """Compile bundled tools/diag/pramin_probe.c into build_dir/pramin_probe."""
    src = C.asset_path("native", "pramin_probe.c")
    if not src.exists():
        raise FileNotFoundError(f"Missing native helper source: {src}")
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise RuntimeError("C compiler (gcc/cc) required to build pramin_probe")
    build_dir.mkdir(parents=True, exist_ok=True)
    out_bin = build_dir / "pramin_probe"
    if out_bin.exists() and out_bin.stat().st_mtime >= src.stat().st_mtime:
        return out_bin
    res = subprocess.run(
        [cc, "-O2", "-Wall", str(src), "-o", str(out_bin)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed compiling pramin_probe ({cc} rc={res.returncode}):\n{res.stderr}")
    return out_bin


def classify_pramin_result(
    *,
    gfw_boot: int,
    total_words: int,
    bad_words: int,
    l2_cp_mask: int = 0,
    status_opt_fbp: int | None = None,
    expected_fbp_mask: int = 0,
    fbpa_num_active: int | None = None,
    expected_active_fbps: int | None = None,
    gib_per_fbp: int = 4,
) -> dict[str, Any]:
    """Classify volatile SW-IFF PRAMIN sweep output fail-closed into an actionable verdict."""
    target_fbps = 12 - popcount(expected_fbp_mask & 0xFFF)
    target_gib = target_fbps * gib_per_fbp
    fallback_gib = max(0, (target_fbps - 2) * gib_per_fbp) if target_fbps >= 10 else 40

    if (gfw_boot & 0xFF) != 0xFF:
        return {
            "verdict": "FWSEC_TRAP_UNBOOTABLE",
            "eligible_48g": False,
            "eligible_target": False,
            "recommended_capacity_gib": fallback_gib,
            "note": f"GFW_BOOT=0x{gfw_boot:08X} (dead HUBMMU/FWSEC path on unmasked FBP) - keep at {fallback_gib} GiB",
        }

    # Fail-closed hardware unmask confirmation: never accept 0 errors if the target mask did not take effect.
    if status_opt_fbp is not None and (status_opt_fbp & 0xFFF) != (expected_fbp_mask & 0xFFF):
        return {
            "verdict": "UNMASK_NOT_ACTIVE",
            "eligible_48g": False,
            "eligible_target": False,
            "recommended_capacity_gib": fallback_gib,
            "note": (
                f"STATUS_OPT_FBP=0x{status_opt_fbp & 0xFFF:03X} != target 0x{expected_fbp_mask & 0xFFF:03X} - "
                "volatile FBP unmask did not latch on silicon (GPU-only FLR required; refusing false-positive pass)"
            ),
        }
    exp_active = expected_active_fbps if expected_active_fbps is not None else target_fbps
    if fbpa_num_active is not None and fbpa_num_active != exp_active:
        return {
            "verdict": "UNMASK_NOT_ACTIVE",
            "eligible_48g": False,
            "eligible_target": False,
            "recommended_capacity_gib": fallback_gib,
            "note": (
                f"FBPA_NUM_ACTIVE={fbpa_num_active} != expected {exp_active} - "
                "memory controller did not train all target FBPs (refusing false-positive pass)"
            ),
        }

    if total_words <= 0:
        return {
            "verdict": "INCOMPLETE_SWEEP",
            "eligible_48g": False,
            "eligible_target": False,
            "recommended_capacity_gib": fallback_gib,
            "note": "PRAMIN sweep tested 0 words",
        }

    bad_pct = (bad_words / total_words) * 100.0
    if bad_words == 0:
        if l2_cp_mask != 0:
            return {
                "verdict": "48GB_SPLIT_ECC_CANDIDATE",
                "eligible_48g": target_fbps == 12 and gib_per_fbp == 4,
                "eligible_target": True,
                "recommended_capacity_gib": target_gib,
                "bad_pct": 0.0,
                "note": (
                    f"0 DRAM errors across {total_words} words, but L2_CP=0x{l2_cp_mask:X} non-zero - "
                    "use split ECC (DRAM ECC ON, L2 ECC OFF) + defective LTC way-0 clamp"
                ),
            }
        return {
            "verdict": "CLEAN_48GB_FULL_ECC" if (target_fbps == 12 and gib_per_fbp == 4) else "CLEAN_CANDIDATE_STACK",
            "eligible_48g": target_fbps == 12 and gib_per_fbp == 4,
            "eligible_target": True,
            "recommended_capacity_gib": target_gib,
            "bad_pct": 0.0,
            "note": f"0 DRAM errors across {total_words} words and clean L2 - eligible for {target_gib} GiB full ECC",
        }
    if bad_pct >= 10.0:
        return {
            "verdict": "DEAD_OR_DUMMY_6TH_STACK",
            "eligible_48g": False,
            "eligible_target": False,
            "recommended_capacity_gib": fallback_gib,
            "bad_pct": round(bad_pct, 4),
            "note": f"{bad_words}/{total_words} bad ({bad_pct:.2f}%) - unpopulated/dead HBM stack; {fallback_gib} GiB max",
        }
    return {
        "verdict": "MARGINAL_6TH_STACK_ERRORS",
        "eligible_48g": False,
        "eligible_target": False,
        "recommended_capacity_gib": fallback_gib,
        "bad_pct": round(bad_pct, 4),
        "note": f"{bad_words}/{total_words} bad ({bad_pct:.4f}%) - unstable HBM stack; stay at {fallback_gib} GiB",
    }


MAX_PRAMIN_SWEEP_MIB = 512


def run_pramin_standalone(bdf: str, *, sweep_mib: int = 64, build_dir: Path | None = None) -> dict[str, Any]:
    """Compile and execute tools/diag/pramin_probe.c on a verified driverless GA100 BDF (zero fuse writes).

    Enforces require_driverless(), hardware_lock(), GA100 PMC_BOOT_0 verification, temporary
    driver_override=pci-stub pinning, and a strict [52, 512] MiB sweep cap so driver-owned VRAM
    can never be overwritten.
    """
    from .sim import active_sim

    bdf = normalize_bdf(bdf)
    req_mib = int(sweep_mib)
    if req_mib < 52 or req_mib > MAX_PRAMIN_SWEEP_MIB:
        raise ValueError(f"sweep_mib must be in [52, {MAX_PRAMIN_SWEEP_MIB}] MiB (got {req_mib})")
    sim = active_sim()
    if sim is not None:
        with hardware_lock():
            require_driverless(bdf, allow_bound_for_read=False)
            gfw, total_words, bad_words = sim.run_pramin_sim(bdf, req_mib)
            metrics = {
                "bdf": bdf,
                "sweep_mib": req_mib,
                "gfw_boot": f"0x{gfw:08X}",
                "total_words": int(total_words),
                "bad_words": int(bad_words),
            }
        return {
            "utc": utc_now(),
            "bdf": bdf,
            "sweep_mib": req_mib,
            "exit_code": 0 if int(metrics.get("bad_words", -1)) == 0 else 1,
            "stdout": json.dumps(metrics),
            "stderr": "",
            "metrics": metrics,
            "passed": int(metrics.get("bad_words", -1)) == 0 and int(metrics.get("total_words", 0)) > 0,
            "simulated": True,
        }
    require_driverless(bdf, allow_bound_for_read=False)
    bdir = build_dir or (Path.home() / ".config" / "cimp" / "ten-gb" / "bin")
    dev_dir = sysfs_pci_device_dir(bdf)
    ov_path = dev_dir / "driver_override"
    orig_ov: str | None = None
    ov_pinned = False
    with hardware_lock():
        # Verify GA100 BAR0 responsiveness before running native PRAMIN writes
        bank = FuseBank(bdf, allow_writes=False)
        try:
            boot0 = bank.rd(C.REG_PMC_BOOT_0)
            if (boot0 & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
                raise HardwareError(f"Refusing PRAMIN write on non-GA100 {bdf} (PMC_BOOT_0=0x{boot0:08X})")
        finally:
            bank.close()
        probe_bin = compile_pramin_probe(bdir)
        # Re-verify driverless and pin driver_override=pci-stub across the native PRAMIN sweep
        require_driverless(bdf, allow_bound_for_read=False)
        if ov_path.is_file():
            try:
                orig_ov = ov_path.read_text(encoding="utf-8", errors="ignore").strip()
                ov_path.write_text("pci-stub\n", encoding="utf-8")
                ov_pinned = True
            except OSError:
                ov_pinned = False
        try:
            proc = subprocess.run(
                [str(probe_bin), bdf, str(req_mib)],
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            if ov_pinned:
                try:
                    restore_ov = "" if (orig_ov in (None, "", "(null)")) else orig_ov
                    ov_path.write_text(restore_ov + "\n", encoding="utf-8")
                except OSError:
                    pass
    out: dict[str, Any] = {
        "utc": utc_now(),
        "bdf": bdf,
        "sweep_mib": max(52, int(sweep_mib)),
        "exit_code": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "metrics": None,
        "passed": False,
    }
    try:
        parsed = json.loads(proc.stdout)
        out["metrics"] = parsed
        out["passed"] = (proc.returncode == 0 and int(parsed.get("bad_words", -1)) == 0 and int(parsed.get("total_words", 0)) > 0)
    except json.JSONDecodeError:
        pass
    return out


def run_volatile_48g_probe(
    bdf: str,
    ws: FleetWorkspace,
    *,
    sweep_mib: int = 64,
    target_fbp_mask: int = 0x000,
    do_flr: bool = True,
    execute: bool = False,
    bank_cls=FuseBank,
) -> dict[str, Any]:
    """Run (or dry-run) a zero-OTP volatile SW-IFF stack PRAMIN probe on one DSOV=0 card."""
    from .sim import SimFuseBank, active_sim

    validate_target_fbp_mask(target_fbp_mask)
    target_24 = expand_fbp_to_24bit(target_fbp_mask)
    expected_active_fbps = 12 - popcount(target_fbp_mask & 0xFFF)

    sim = active_sim()
    if bank_cls is FuseBank and sim is not None:
        bank_cls = SimFuseBank
    req_mib = int(sweep_mib)
    if req_mib < 52 or req_mib > MAX_PRAMIN_SWEEP_MIB:
        raise ValueError(f"sweep_mib must be in [52, {MAX_PRAMIN_SWEEP_MIB}] MiB (got {req_mib})")
    bdf = normalize_bdf(bdf)
    # Refuse volatile SW-IFF probe on an already A100-flashed card (FWSEC locks PLM_E0/F4 and FLR hangs/traps).
    if sim is not None:
        sc_meta = sim.get_card(bdf)
        pci_dev_live = int(sc_meta["pci_device"])
        subsys_live = int(sc_meta["subsys_device"])
    else:
        dev_dir = sysfs_pci_device_dir(bdf)
        dev_p = dev_dir / "device"
        sub_p = dev_dir / "subsystem_device"
        if not dev_p.is_file() or not sub_p.is_file():
            raise HardwareError(
                f"REFUSED volatile SW-IFF probe on {bdf}: cannot read sysfs device/subsystem_device ({dev_dir})"
            )
        try:
            pci_dev_live = int(dev_p.read_text(encoding="utf-8").strip(), 16)
            subsys_live = int(sub_p.read_text(encoding="utf-8").strip(), 16)
        except (OSError, ValueError) as exc:
            raise HardwareError(
                f"REFUSED volatile SW-IFF probe on {bdf}: unreadable PCI device/subsystem IDs ({exc})"
            ) from exc
    if pci_dev_live in (0x20F1, 0x20B5, 0x20F5) or subsys_live in (0x145F, 0x1533):
        raise HardwareError(
            f"REFUSED volatile SW-IFF probe on A100-flashed card {bdf} "
            f"(pci=0x{pci_dev_live:04X}, subsys=0x{subsys_live:04X}); probe must run on stock CMP VBIOS"
        )
    hb = host_binding()
    with hardware_lock():
        bank = bank_cls(bdf, allow_writes=execute)
        try:
            ecid_human, _, _ = read_ecid(bank)
            dsov = bank.rd(C.REG_DSOV) & 1
            fbp_dis = bank.rd(C.OPT_REGS["fbp_disable"]) & 0xFFF
            fbp_def = bank.rd(C.OPT_REGS["fbp_defective"]) & 0xFFF
            fbpa_dis = bank.rd(C.OPT_REGS["fbpa_disable"]) & 0xFFFFFF
            fbpa_def = bank.rd(C.OPT_REGS["fbpa_defective"]) & 0xFFFFFF
            sku_id = bank.rd(C.OPT_REGS["devida"]) & 0xFFFF
            hbm = decode_hbm_topology(fbp_dis, fbp_def, fbpa_dis, fbpa_def, sku_id)
            l2_cp = bank.rd(0x8202E4) & 0xFFFFFF
            gib_per_fbp = int(C.SKU_INFO.get(sku_id, {}).get("gib_per_fbp", 4))

            report: dict[str, Any] = {
                "utc": utc_now(),
                "bdf": bdf,
                "ecid": ecid_human,
                "sku_id": sku_id,
                "dsov": dsov,
                "sweep_mib": max(52, int(sweep_mib)),
                "target_fbp_mask": f"0x{target_fbp_mask:03X}",
                "expected_active_fbps": expected_active_fbps,
                "hbm_before": hbm,
                "l2_cp_before": f"0x{l2_cp:06X}",
                "executed": False,
            }
            if dsov != 0:
                report["status"] = "blocked_dsov_locked"
                report["note"] = "DSOV=1 - open RIR gate (10GB) or VFI glitch hold (8GB) first before running volatile SW-IFF probe"
                return report
            if not execute:
                report["status"] = "dry_run"
                report["note"] = (
                    f"Dry run only. Pass --execute to apply volatile SW-IFF target FBP mask 0x{target_fbp_mask:03X} "
                    f"(zero OTP writes) and run a {max(52, int(sweep_mib))} MiB L2-evicting PRAMIN sweep "
                    "(cold reboot afterwards to clear volatile state)."
                )
                return report

            # Taint this boot_id BEFORE staging any volatile SW-IFF override so same-boot
            # intake/plan is refused until a cold power cycle clears volatile overrides!
            record_volatile_probe_taint(bdf, ecid_human, target_fbp_mask)
            atomic_write_json(
                ws.root / "volatile_probe_taint.json",
                {
                    "utc": utc_now(),
                    "boot_id": hb.get("boot_id", "unknown"),
                    "machine_id": hb.get("machine_id", "unknown"),
                    "bdf": bdf,
                    "ecid": ecid_human,
                    "target_fbp_mask": f"0x{target_fbp_mask:03X}",
                },
            )
            report["host_boot_id"] = hb.get("boot_id", "unknown")
            # Stage volatile SW-IFF overrides (lost on reset/power cycle; zero OTP writes).
            bank.wr(C.REG_EN_SW_OVERRIDE, 1)
            bank.wr(C.REG_IFF_RECORD, 0x01FF01C0)
            bank.wr(C.OPT_REGS["opt_ecc_en"], 0)
            bank.wr(C.OPT_REGS["opt_row_remapper_en"], 0)
            for _name, reg in VOLATILE_48G_CLEAR_REGS:
                val = target_fbp_mask if reg in _FBP_12BIT_REGS else target_24
                bank.wr(reg, val)
            gfw = bank.rd(C.REG_GFW_BOOT)
            status_opt_fbp = bank.rd(C.REG_STATUS_OPT_FBP) & 0xFFF
            fbpa_num_active = bank.rd(C.REG_FBPA_NUM_ACTIVE) & 0xFF
            report["gfw_after_swiff"] = f"0x{gfw:08X}"
            report["status_opt_fbp_after_swiff"] = f"0x{status_opt_fbp:03X}"
            report["fbpa_num_active_after_swiff"] = fbpa_num_active
        finally:
            bank.close()

        # On live hardware, if STATUS_OPT_FBP did not match target_fbp_mask yet, trigger GPU-only FLR
        # so devinit/FWSEC re-trains the unmasked HBM stack(s) before PRAMIN sweeps.
        if sim is None and do_flr and (status_opt_fbp != target_fbp_mask or fbpa_num_active != expected_active_fbps):
            flr_res = trigger_gpu_flr(bdf)
            report["flr"] = flr_res
            gfw = int(flr_res.get("gfw_boot") or 0)
            report["gfw_after_swiff"] = f"0x{gfw:08X}"
            if flr_res.get("status_opt_fbp") is not None:
                status_opt_fbp = int(flr_res["status_opt_fbp"])
                report["status_opt_fbp_after_swiff"] = f"0x{status_opt_fbp:03X}"
            if flr_res.get("fbpa_num_active") is not None:
                fbpa_num_active = int(flr_res["fbpa_num_active"])
                report["fbpa_num_active_after_swiff"] = fbpa_num_active

        # Run compiled PRAMIN C helper (or simulated PRAMIN sweep)
        if sim is not None:
            gfw, total_words, bad_words = sim.run_pramin_sim(bdf, max(52, int(sweep_mib)))
            status_opt_fbp = target_fbp_mask if (gfw & 0xFF) == 0xFF else status_opt_fbp
            fbpa_num_active = expected_active_fbps if (gfw & 0xFF) == 0xFF else fbpa_num_active
            report["simulated"] = True
            report["gfw_after_swiff"] = f"0x{gfw:08X}"
            report["status_opt_fbp_after_swiff"] = f"0x{status_opt_fbp:03X}"
            report["fbpa_num_active_after_swiff"] = fbpa_num_active
            report["executed"] = True
            report["pramin_exit"] = 0 if bad_words == 0 else 1
            report["pramin_metrics"] = {
                "bdf": bdf,
                "sweep_mib": max(52, int(sweep_mib)),
                "total_words": total_words,
                "bad_words": bad_words,
            }
        else:
            total_words = 0
            bad_words = 0
            if (gfw & 0xFF) == 0xFF and status_opt_fbp == target_fbp_mask and fbpa_num_active == expected_active_fbps:
                probe_bin = compile_pramin_probe(ws.root / "bin")
                proc = subprocess.run(
                    [str(probe_bin), bdf, str(max(52, int(sweep_mib)))],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                report["executed"] = True
                report["pramin_exit"] = proc.returncode
                report["pramin_stdout"] = proc.stdout.strip()
                report["pramin_stderr"] = proc.stderr.strip()
                try:
                    parsed = json.loads(proc.stdout)
                    total_words = int(parsed.get("total_words", 0))
                    bad_words = int(parsed.get("bad_words", 0))
                    report["pramin_metrics"] = parsed
                except json.JSONDecodeError:
                    pass
            else:
                report["executed"] = True
                report["pramin_skipped"] = "Skipped PRAMIN sweep because GFW/STATUS_OPT_FBP unmask did not complete"

        report["classification"] = classify_pramin_result(
            gfw_boot=gfw,
            total_words=total_words,
            bad_words=bad_words,
            l2_cp_mask=l2_cp,
            status_opt_fbp=status_opt_fbp,
            expected_fbp_mask=target_fbp_mask,
            fbpa_num_active=fbpa_num_active,
            expected_active_fbps=expected_active_fbps,
            gib_per_fbp=gib_per_fbp,
        )
        report["schema"] = "cimp-10g-probe48g-diagnostic-v3"
        report["diagnostic_only"] = True
        report["unlock_authorization"] = False
        report["host_boot_id"] = hb.get("boot_id", "unknown")
        report["cold_reboot_required"] = bool(execute)
        out_path = ws.card_dir(ecid_human) / f"probe48g_{bdf.replace(':', '_')}.json"
        atomic_write_json(out_path, report)
        report["receipt_path"] = str(out_path)
        return report
