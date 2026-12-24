"""Post-unlock GA100 qualification, SM/BF16 silicon health, idle-leakage, AER, and TPC remediation.

Combines CiMP's standalone per-SM silicon checker (tools/diag/sm_health_check.cu covering
IMC, constant cache, 48 KiB SMEM, 32-reg RegFile across all 4 warp subpartitions, INT32,
FP32, FP64, and FP16/BF16 Tensor Core WMMA) with qualification checks adapted from
mattbelli/cmpctl (MIT License; see LICENSE-cmpctl):
  - %smid -> candidate physical (GPC, TPC) advisory mapping (SW-IFF verification required before burn)
  - Full-VRAM multi-pattern + pinned H2D/D2H CE stress (tools/diag/vram_stress.cu)
  - Per-model, temperature- and P-state-aware idle leakage power gate
  - PCIe AER error check (lspci -vv LnkSta/CESta/UESta, fail-closed if unreadable)
  - nvidia-smi DRAM vs on-die SRAM ECC, Row Remapper, and per-BDF dmesg Xid inspection
"""
from __future__ import annotations

import datetime as dt
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import statistics
import subprocess
import time
from typing import Any

from . import constants as C
from .bar0 import decode_ecid, normalize_bdf, sysfs_pci_device_dir
from .state import (
    FleetWorkspace,
    atomic_write_json,
    get_pass1_cold_verify_receipt,
    _gate_identity_key,
    extract_workspace_pending_gate,
    get_pending_cold_verify,
    is_gate_in_cleared_ledger,
    list_pending_cold_verify_entries,
    safe_ecid_slug,
    utc_now,
)

GA100_PCI_DEVICES = frozenset({0x2082, 0x20C2, 0x20F1, 0x20B5, 0x20F5})
NATIVE_A100_PCI_DEVICES = frozenset({0x20F1, 0x20B5, 0x20F5})

# Per-model idle leakage thresholds (W) at idle P8.
# CMP 170HX cards idle around 22-45 W; leaky blocks draw 75-90+ W.
# Native A100 40GB/80GB PCIe cards idle around 40-65 W (and ~68-72 W hot).
IDLE_LEAKAGE_THRESHOLDS: dict[str, tuple[float, float]] = {
    "cmp_170hx": (48.0, 60.0),
    "a100_40gb": (48.0, 60.0),
    "a100_80gb": (60.0, 75.0),
    "a100": (60.0, 75.0),
    "other": (60.0, 75.0),
}
# Per-model calibrated idle thresholds (W) at idle P0.
# - Native A100 40 GB (10 GB conversions) idle around 32-40 W -> warn 52 W, alarm >= 60 W.
# - Native A100 80 GB (8 GB conversions) settle at P0 ~57-72 W -> warn 68 W, alarm >= 75 W.
# - Stock CMP 170HX (0x2082/0x20C2) always reports P0 under the driver -> reported as P0_CMP_INFO
#   below 55 W, WARN 55-75 W, and ALARM_LEAKY_BLOCK >= 75 W.
IDLE_LEAKAGE_THRESHOLDS_P0: dict[str, tuple[float, float]] = {
    "a100_40gb": (52.0, 60.0),
    "a100_80gb": (68.0, 75.0),
    "a100": (68.0, 75.0),
}
P0_IDLE_ALLOWED_MODELS = frozenset(IDLE_LEAKAGE_THRESHOLDS_P0.keys())
CMP_P0_THRESHOLDS: tuple[float, float] = (55.0, 75.0)
LEAKY_IDLE_WARN_W = 50.0
LEAKY_IDLE_ALARM_W = 75.0
COOL_POWER_SETTLE_MAX_S = 30.0

_REQUIRED_SM_COV_KEYS = (
    "imc_sms",
    "cbank_sms",
    "compute_sms",
    "imc_subps",
    "cbank_subps",
    "compute_subps",
    "expected_subps",
)


def _cuda_pci_env(cuda_visible_devices: str | None = None, *, preserve_caller_visible: bool = False) -> dict[str, str]:
    """Build a clean CUDA subprocess env pinned to PCI_BUS_ID and optional target GPU UUID.

    Strips any inherited caller CUDA_VISIBLE_DEVICES when targeting a specific ordinal so shell
    filters never shift ordinals onto a production card; preserves caller CUDA_VISIBLE_DEVICES
    only when explicitly running --all (preserve_caller_visible=True).
    """
    env = dict(os.environ)
    if not preserve_caller_visible:
        env.pop("CUDA_VISIBLE_DEVICES", None)
    env["CUDA_DEVICE_ORDER"] = "PCI_BUS_ID"
    if cuda_visible_devices is not None:
        tok = str(cuda_visible_devices).strip()
        if not tok:
            raise ValueError("Empty cuda_visible_devices token")
        env["CUDA_VISIBLE_DEVICES"] = tok
    return env


def find_nvcc() -> str:
    for cand in (shutil.which("nvcc"), "/usr/local/cuda/bin/nvcc", "/usr/bin/nvcc"):
        if cand and Path(cand).exists():
            return str(cand)
    raise RuntimeError("nvcc not found (install CUDA toolkit to compile GPU diagnostics)")


def compile_cuda_tool(name: str, build_dir: Path) -> Path:
    """Compile a bundled CUDA diagnostic in tools/diag/<name>.cu into build_dir/<name>."""
    src = C.asset_path("native", "cuda", f"{name}.cu")
    if not src.exists():
        raise FileNotFoundError(f"Missing CUDA source: {src}")
    nvcc = find_nvcc()
    build_dir.mkdir(parents=True, exist_ok=True)
    out = build_dir / name
    if out.exists() and out.stat().st_mtime >= src.stat().st_mtime:
        return out
    res = subprocess.run(
        [nvcc, "-O3", "-arch=sm_80", str(src), "-o", str(out)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"nvcc failed building {name}.cu:\n{res.stderr}")
    return out


def _try_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    s = str(val).strip()
    if not s or s.upper() in ("N/A", "[N/A]", "[NOT SUPPORTED]", "NOT SUPPORTED"):
        return None
    try:
        f = float(s)
    except ValueError:
        return None
    return f if math.isfinite(f) else None


def _try_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s or s.upper() in ("N/A", "[N/A]", "[NOT SUPPORTED]", "NOT SUPPORTED"):
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _safe_int(val: Any, default: int = 0) -> int:
    v = _try_int(val)
    return default if v is None else v


def _parse_int_maybe_hex(val: Any, default: int = 0) -> int:
    v = _try_int(val)
    return default if v is None else v


def _parse_pci_device_id(raw_id: Any, bdf: str = "") -> int | None:
    """Parse nvidia-smi pci.device_id (e.g. 0x20F110DE) or sysfs device hex into 16-bit device ID."""
    if isinstance(raw_id, int) and not isinstance(raw_id, bool):
        return (raw_id >> 16) & 0xFFFF if raw_id > 0xFFFF else (raw_id & 0xFFFF)
    if isinstance(raw_id, str):
        s = raw_id.strip()
        if s and s.upper() not in ("N/A", "[N/A]"):
            try:
                v = int(s, 16)
                return (v >> 16) & 0xFFFF if v > 0xFFFF else (v & 0xFFFF)
            except ValueError:
                pass
    if bdf:
        p = sysfs_pci_device_dir(bdf) / "device"
        if p.is_file():
            try:
                return int(p.read_text(encoding="utf-8").strip(), 16) & 0xFFFF
            except (OSError, ValueError):
                pass
    return None


def _infer_gpu_model_class(name: str = "", pci_device: int | None = None) -> str:
    if pci_device in (0x2082, 0x20C2):
        return "cmp_170hx"
    if pci_device == 0x20F1:
        return "a100_40gb"
    if pci_device in (0x20B5, 0x20F5):
        return "a100_80gb"
    low = (name or "").lower()
    if "170hx" in low or "cmp" in low:
        return "cmp_170hx"
    if "a100" in low and "40gb" in low:
        return "a100_40gb"
    if "a100" in low and "80gb" in low:
        return "a100_80gb"
    if "a100" in low:
        return "a100"
    return "other"


def extract_gpc_tpc_masks_from_snapshot(snap: dict[str, Any]) -> tuple[int, list[int]] | None:
    """Extract (gpc_disable, tpc_disables[0..7]) from either a 10GB intake or 8GB vfi_snap JSON."""
    if not isinstance(snap, dict):
        return None
    # Format A: tools/ten_gb intake JSON
    if "opt_regs" in snap and isinstance(snap["opt_regs"], dict):
        opt = snap["opt_regs"]
        if "gpc_disable" in opt:
            gpc_dis = _parse_int_maybe_hex(opt["gpc_disable"]) & 0xFF
            if isinstance(snap.get("gpc_tpc_map"), list) and len(snap["gpc_tpc_map"]) == 8:
                return gpc_dis, [_parse_int_maybe_hex(row.get("tpc_disable", 0)) & 0xFF for row in snap["gpc_tpc_map"]]
            if isinstance(snap.get("tpc_disables"), list) and len(snap["tpc_disables"]) == 8:
                return gpc_dis, [_parse_int_maybe_hex(x) & 0xFF for x in snap["tpc_disables"]]
            if all(f"tpc_gpc{i}_disable" in opt for i in range(8)):
                return gpc_dis, [_parse_int_maybe_hex(opt[f"tpc_gpc{i}_disable"]) & 0xFF for i in range(8)]
            if all(f"tpc_disable_{i}" in opt for i in range(8)):
                return gpc_dis, [_parse_int_maybe_hex(opt[f"tpc_disable_{i}"]) & 0xFF for i in range(8)]
    # Format B: CiMP 8 GB vfi_snap JSON (real vfi_snap.py emits per_gpc as a dict of 8-element hex lists)
    regs = snap.get("regs") if isinstance(snap.get("regs"), dict) else snap
    gpc_raw = regs.get("GPC_STATUS", regs.get("GPC_DISABLE"))
    if gpc_raw is not None:
        gpc_dis = _parse_int_maybe_hex(gpc_raw) & 0xFF
        per_gpc = snap.get("per_gpc")
        if isinstance(per_gpc, dict):
            tpc_arr = per_gpc.get("tpc_disable")
            if not (isinstance(tpc_arr, list) and len(tpc_arr) == 8):
                tpc_arr = per_gpc.get("tpc_status")
            if isinstance(tpc_arr, list) and len(tpc_arr) == 8:
                return gpc_dis, [_parse_int_maybe_hex(x) & 0xFF for x in tpc_arr]
        if isinstance(per_gpc, list) and len(per_gpc) == 8 and all(isinstance(x, dict) for x in per_gpc):
            tpcs_out: list[int] = []
            for row in per_gpc:
                tv = row.get("tpc_disable", row.get("tpc_status"))
                if tv is None:
                    tpcs_out = []
                    break
                tpcs_out.append(_parse_int_maybe_hex(tv) & 0xFF)
            if len(tpcs_out) == 8:
                return gpc_dis, tpcs_out
        if isinstance(snap.get("tpc_disable"), list) and len(snap["tpc_disable"]) == 8:
            return gpc_dis, [_parse_int_maybe_hex(x) & 0xFF for x in snap["tpc_disable"]]
        if all(f"TPC_DISABLE_{i}" in regs for i in range(8)):
            return gpc_dis, [_parse_int_maybe_hex(regs[f"TPC_DISABLE_{i}"]) & 0xFF for i in range(8)]
        if all(f"TPC_STATUS_{i}" in regs for i in range(8)):
            return gpc_dis, [_parse_int_maybe_hex(regs[f"TPC_STATUS_{i}"]) & 0xFF for i in range(8)]
    return None


def extract_expected_sm_count_from_snapshot(snap: dict[str, Any] | None) -> int | None:
    """Compute expected active SM count from a vfi_snap, 10GB intake, or cold-verify receipt."""
    if not isinstance(snap, dict):
        return None
    masks = extract_gpc_tpc_masks_from_snapshot(snap)
    if masks is not None:
        g_m, t_m = masks
        exp_sms = sum(
            2 * sum(1 for t in range(8) if not ((t_m[g] >> t) & 1))
            for g in range(8)
            if not ((g_m >> g) & 1)
        )
        if exp_sms > 0:
            return exp_sms
    for key in ("sm_status_now", "expected_sm_count", "sms_active"):
        v = _try_int(snap.get(key))
        if v is not None and v > 0:
            return v
    return None


def is_preburn_stock_snapshot(snap: dict[str, Any] | None) -> bool:
    """Return True if snap is a pre-burn stock CMP baseline (<=74 SMs with non-defective disabled GPCs)."""
    if not isinstance(snap, dict):
        return False
    exp_sms = extract_expected_sm_count_from_snapshot(snap)
    if exp_sms is None or exp_sms > 74:
        return False
    regs = snap.get("regs") if isinstance(snap.get("regs"), dict) else {}
    gpc_st = regs.get("GPC_STATUS", regs.get("GPC_DISABLE"))
    gpc_def = regs.get("GPC_DEFECTIVE")
    if gpc_st is not None and gpc_def is not None:
        st_v = _parse_int_maybe_hex(gpc_st) & 0xFF
        def_v = _parse_int_maybe_hex(gpc_def) & 0xFF
        if (st_v & ~def_v) != 0:
            return True
    opt = snap.get("opt_regs") if isinstance(snap.get("opt_regs"), dict) else {}
    if "gpc_disable" in opt and "gpc_defective" in opt:
        st_v = _parse_int_maybe_hex(opt["gpc_disable"]) & 0xFF
        def_v = _parse_int_maybe_hex(opt["gpc_defective"]) & 0xFF
        if (st_v & ~def_v) != 0:
            return True
    return False


def map_smids_to_candidate_tpcs(
    failing_smids: list[int],
    gpc_disable: int,
    tpc_disables: list[int],
) -> list[dict[str, Any]]:
    """Map logical CUDA %smid indices to candidate physical (GPC, TPC) pairs.

    NOTE: On GA100, GSP controls final logical SM ordering; this ascending active
    (gpc, tpc) walk gives an advisory candidate mapping only. Always verify the exact
    physical (GPC, TPC) via volatile SW-IFF + sm_health_check before any permanent burn.
    """
    active_sms: list[tuple[int, int, int]] = []
    for g in range(8):
        if (gpc_disable >> g) & 1:
            continue
        tmask = (tpc_disables[g] if g < len(tpc_disables) else 0) & 0xFF
        for t in range(8):
            if not ((tmask >> t) & 1):
                active_sms.append((g, t, 0))
                active_sms.append((g, t, 1))
    mapped: list[dict[str, Any]] = []
    for smid in sorted(set(int(s) for s in failing_smids)):
        if 0 <= smid < len(active_sms):
            g, t, local_sm = active_sms[smid]
            mapped.append({
                "smid": smid,
                "candidate_gpc": g,
                "candidate_tpc": t,
                "local_sm": local_sm,
                "confidence": "candidate_verify_via_swiff_before_burn",
            })
        else:
            mapped.append({
                "smid": smid,
                "candidate_gpc": None,
                "candidate_tpc": None,
                "confidence": "out_of_range",
            })
    return mapped


def summarize_sm_health_gpu(gpu_rec: dict[str, Any], snap: dict[str, Any] | None = None) -> dict[str, Any]:
    """Normalize one GPU record from real sm_health_check --json output (fail-closed)."""
    if not isinstance(gpu_rec, dict):
        return {"passed": False, "error": "invalid sm_health_check GPU record"}

    raw_faults = gpu_rec.get("faults")
    raw_records = gpu_rec.get("records")
    schema_errors: list[str] = []

    if isinstance(raw_faults, int) and not isinstance(raw_faults, bool) and raw_faults >= 0:
        fault_count = raw_faults
    else:
        fault_count = -1
        schema_errors.append("missing_or_invalid_integer_faults")

    if isinstance(raw_records, list):
        records = [r for r in raw_records if isinstance(r, dict)]
    else:
        records = []
        schema_errors.append("missing_or_invalid_records_list")

    failing_smids = sorted({int(f["sm"]) for f in records if "sm" in f and _try_int(f["sm"]) is not None})
    failing_tests = sorted({str(f["test"]) for f in records if "test" in f})

    sms = _try_int(gpu_rec.get("sms"))
    sms = sms if (sms is not None and sms > 0) else 0
    if sms <= 0:
        schema_errors.append("missing_or_zero_sms")

    cov = gpu_rec.get("coverage")
    full_sm_cov = False
    full_subp_cov = False
    cov_norm: dict[str, int] = {}
    if isinstance(cov, dict) and all(k in cov for k in _REQUIRED_SM_COV_KEYS):
        ok_cov_ints = True
        for k in _REQUIRED_SM_COV_KEYS:
            v = _try_int(cov[k])
            if v is None or v < 0:
                ok_cov_ints = False
                break
            cov_norm[k] = v
        if ok_cov_ints and sms > 0:
            full_sm_cov = (
                cov_norm["imc_sms"] == sms
                and cov_norm["cbank_sms"] == sms
                and cov_norm["compute_sms"] == sms
            )
            exp_subps = cov_norm["expected_subps"]
            full_subp_cov = (
                exp_subps == sms * 4
                and exp_subps > 0
                and cov_norm["imc_subps"] == exp_subps
                and cov_norm["cbank_subps"] == exp_subps
                and cov_norm["compute_subps"] == exp_subps
            )
        else:
            schema_errors.append("invalid_coverage_values")
    else:
        schema_errors.append("missing_nested_coverage")

    full_cov = full_sm_cov and full_subp_cov
    bin_pass = gpu_rec.get("pass")
    if not isinstance(bin_pass, bool):
        schema_errors.append("missing_boolean_pass")

    passed = (
        not schema_errors
        and bin_pass is True
        and fault_count == 0
        and len(records) == 0
        and full_cov
        and not bool(gpu_rec.get("cuda_error"))
    )

    candidates: list[dict[str, Any]] = []
    if failing_smids and snap is not None:
        masks = extract_gpc_tpc_masks_from_snapshot(snap)
        if masks is not None:
            candidates = map_smids_to_candidate_tpcs(failing_smids, masks[0], masks[1])

    bdf_norm = ""
    if gpu_rec.get("bdf"):
        try:
            bdf_norm = normalize_bdf(str(gpu_rec["bdf"]))
        except ValueError:
            bdf_norm = str(gpu_rec["bdf"]).strip().lower()

    return {
        "gpu_index": _safe_int(gpu_rec.get("gpu"), 0),
        "bdf": bdf_norm,
        "name": str(gpu_rec.get("name", "")),
        "sm_count": sms,
        "coverage": cov_norm,
        "full_sm_coverage": full_sm_cov,
        "full_subp_coverage": full_subp_cov,
        "full_coverage": full_cov,
        "binary_pass": bin_pass if isinstance(bin_pass, bool) else False,
        "fault_count": fault_count,
        "failing_smids": failing_smids,
        "failing_tests": failing_tests,
        "records": records,
        "candidate_tpcs": candidates,
        "schema_errors": schema_errors,
        "passed": passed,
    }


def run_sm_health_check(
    build_dir: Path,
    *,
    gpu_index: int | None = None,
    iters: int = 3,
    self_test: bool = False,
    snapshot: dict[str, Any] | None = None,
    cuda_visible_devices: str | None = None,
    expected_bdf: str | None = None,
) -> dict[str, Any]:
    """Build and execute tools/diag/sm_health_check.cu pinned by PCI_BUS_ID and optional GPU UUID."""
    exe = compile_cuda_tool("sm_health_check", build_dir)
    cmd = [str(exe), "--iters", str(max(1, int(iters))), "--json"]
    if gpu_index is not None:
        cmd.extend(["--gpu", str(int(gpu_index))])
    else:
        cmd.append("--all")
    if self_test:
        cmd.append("--self-test")
    proc = subprocess.run(
        cmd,
        env=_cuda_pci_env(cuda_visible_devices=cuda_visible_devices, preserve_caller_visible=(gpu_index is None and cuda_visible_devices is None)),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    raw = proc.stdout.strip()
    if not raw:
        return {
            "tool": "sm_health_check",
            "exit_code": proc.returncode,
            "iters": max(1, int(iters)),
            "self_test": bool(self_test),
            "gpus": [],
            "passed": False,
            "error": f"sm_health_check produced no JSON output (rc={proc.returncode})",
            "stderr": proc.stderr.strip(),
        }
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"sm_health_check produced invalid JSON (rc={proc.returncode}): {exc}\n{raw[:400]}") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("gpus"), list):
        raise RuntimeError(f"sm_health_check returned unexpected JSON shape (rc={proc.returncode})")
    gpus = [summarize_sm_health_gpu(g, snap=snapshot) for g in parsed["gpus"]]
    if proc.returncode != 0:
        for g in gpus:
            g["passed"] = False
            g["exit_code_error"] = f"sm_health_check exited with rc={proc.returncode}"
    bdf_error = ""
    if expected_bdf is not None:
        want_bdf = normalize_bdf(expected_bdf)
        seen_bdfs = [g.get("bdf", "") for g in gpus]
        if len(gpus) != 1 or gpus[0].get("bdf") != want_bdf:
            bdf_error = f"sm_health_check BDF mismatch: expected {want_bdf}, got {seen_bdfs}"
            for g in gpus:
                g["passed"] = False
                g["bdf_mismatch"] = bdf_error
    if self_test:
        all_passed = (not bdf_error) and bool(gpus) and proc.returncode == 0 and any(g["fault_count"] > 0 for g in gpus)
    else:
        all_passed = (not bdf_error) and bool(gpus) and proc.returncode == 0 and all(g["passed"] for g in gpus)
    out = {
        "tool": "sm_health_check",
        "exit_code": proc.returncode,
        "iters": _safe_int(parsed.get("iters"), iters),
        "self_test": bool(parsed.get("self_test", self_test)),
        "gpus": gpus,
        "passed": all_passed,
        "stderr": proc.stderr.strip(),
    }
    if bdf_error:
        out["error"] = bdf_error
    return out


def run_vram_stress(
    build_dir: Path,
    *,
    gpu_index: int = 0,
    fraction: float = 0.94,
    passes: int = 2,
    cuda_visible_devices: str | None = None,
    expected_bdf: str | None = None,
) -> dict[str, Any]:
    """Build and execute tools/diag/vram_stress.cu with exact argv <gpu> <fraction> <passes>."""
    frac = float(fraction)
    if not (0.05 <= frac <= 0.98):
        raise ValueError(f"vram_stress fraction must be between 0.05 and 0.98 (got {frac})")
    n_passes = max(1, int(passes))
    exe = compile_cuda_tool("vram_stress", build_dir)
    proc = subprocess.run(
        [str(exe), str(int(gpu_index)), f"{frac:.2f}", str(n_passes)],
        env=_cuda_pci_env(cuda_visible_devices=cuda_visible_devices),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    out: dict[str, Any] = {
        "tool": "vram_stress",
        "gpu_index": int(gpu_index),
        "fraction": frac,
        "passes": n_passes,
        "exit_code": proc.returncode,
        "stderr": proc.stderr.strip(),
        "passed": False,
    }
    raw = proc.stdout.strip()
    if not raw:
        out["error"] = f"vram_stress produced no output (rc={proc.returncode})"
        return out
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        out["raw_stdout"] = raw
        out["error"] = f"vram_stress produced invalid JSON (rc={proc.returncode})"
        return out
    if not isinstance(parsed, dict):
        out["error"] = "vram_stress JSON root is not an object"
        return out
    out.update(parsed)
    reported_bdf = ""
    if parsed.get("bdf"):
        try:
            reported_bdf = normalize_bdf(str(parsed["bdf"]))
        except ValueError:
            reported_bdf = str(parsed["bdf"]).strip().lower()
        out["bdf"] = reported_bdf
    if expected_bdf is not None:
        want_bdf = normalize_bdf(expected_bdf)
        if not reported_bdf or reported_bdf != want_bdf:
            out["error"] = f"vram_stress BDF mismatch: expected {want_bdf}, got {reported_bdf!r}"
            out["passed"] = False
            return out
    req_ok = (
        isinstance(parsed.get("errors"), int)
        and not isinstance(parsed.get("errors"), bool)
        and isinstance(parsed.get("sm_errors"), int)
        and not isinstance(parsed.get("sm_errors"), bool)
        and isinstance(parsed.get("ce_errors"), int)
        and not isinstance(parsed.get("ce_errors"), bool)
        and isinstance(parsed.get("passed"), bool)
    )
    if not req_ok:
        out["error"] = "vram_stress JSON missing required keys (errors, sm_errors, ce_errors, passed)"
        out["passed"] = False
        return out
    out["passed"] = (
        proc.returncode == 0
        and parsed["passed"] is True
        and parsed["errors"] == 0
        and parsed["sm_errors"] == 0
        and parsed["ce_errors"] == 0
    )
    return out


def query_nvidia_smi_fleet() -> list[dict[str, Any]]:
    """Query live per-GPU identity, PCI device ID, P-state, VRAM, ECC, PCIe, power, and temps."""
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        return sim.query_nvidia_smi_fleet()
    fields = [
        "index",
        "uuid",
        "pci.bus_id",
        "pci.device_id",
        "name",
        "pstate",
        "memory.total",
        "ecc.mode.current",
        "ecc.errors.corrected.volatile.dram",
        "ecc.errors.uncorrected.volatile.dram",
        "ecc.errors.corrected.volatile.sram",
        "ecc.errors.uncorrected.volatile.sram",
        "ecc.errors.corrected.aggregate.dram",
        "ecc.errors.uncorrected.aggregate.dram",
        "pcie.link.gen.current",
        "pcie.link.gen.max",
        "pcie.link.width.current",
        "pcie.link.width.max",
        "power.draw",
        "power.limit",
        "power.min_limit",
        "power.max_limit",
        "temperature.gpu",
        "clocks.current.sm",
        "clocks.current.memory",
    ]
    res = subprocess.run(
        ["nvidia-smi", f"--query-gpu={','.join(fields)}", "--format=csv,noheader,nounits"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"nvidia-smi failed (rc={res.returncode}): {res.stderr.strip()}")
    rows: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < len(fields):
            raise RuntimeError(
                f"Malformed nvidia-smi output row ({len(parts)} < {len(fields)} fields): {line!r}"
            )
        rec = dict(zip(fields, parts))
        rec["bdf"] = normalize_bdf(rec["pci.bus_id"])
        rec["index"] = int(rec["index"])
        dev_id = _parse_pci_device_id(rec.get("pci.device_id"), rec["bdf"])
        rec["pci_device"] = dev_id
        rec["is_ga100"] = dev_id in GA100_PCI_DEVICES if dev_id is not None else bool(re.search(r"(?:170hx|\ba100\b)", rec["name"].lower()))
        rows.append(rec)
    return rows


def query_remapped_rows_status() -> dict[str, Any]:
    """Return remapped rows query status and per-BDF map (fail-closed on query error)."""
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        return {"available": True, "error": "", "rows": sim.query_remapped_rows()}
    fields = [
        "gpu_bus_id",
        "remapped_rows.correctable",
        "remapped_rows.uncorrectable",
        "remapped_rows.pending",
        "remapped_rows.failure",
    ]
    res = subprocess.run(
        ["nvidia-smi", f"--query-remapped-rows={','.join(fields)}", "--format=csv,noheader"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or f"rc={res.returncode}").strip()
        return {"available": False, "error": err, "rows": {}}
    out: dict[str, dict[str, str]] = {}
    for line in res.stdout.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 5:
            try:
                bdf = normalize_bdf(parts[0])
            except ValueError:
                continue
            out[bdf] = {
                "correctable": parts[1],
                "uncorrectable": parts[2],
                "pending": parts[3],
                "failure": parts[4],
            }
    return {"available": True, "error": "", "rows": out}


def query_remapped_rows() -> dict[str, dict[str, str]]:
    """Return per-BDF remapped rows summary from nvidia-smi --query-remapped-rows."""
    return query_remapped_rows_status()["rows"]


def parse_dmesg_xids(dmesg_text: str) -> list[dict[str, Any]]:
    """Parse NVRM Xid entries with kernel monotonic timestamp (when present) and raw line."""
    xids: list[dict[str, Any]] = []
    ts_rx = re.compile(r"^\s*\[\s*([0-9]+\.[0-9]+)\s*\]")
    rx = re.compile(r"NVRM: Xid \(PCI:([0-9a-fA-F:.]+)\):\s*(\d+),\s*(.*)")
    for line in dmesg_text.splitlines():
        m = rx.search(line)
        if m:
            tm = ts_rx.match(line)
            ts = float(tm.group(1)) if tm else None
            xids.append({
                "ts": ts,
                "pci": m.group(1),
                "xid": int(m.group(2)),
                "detail": m.group(3).strip(),
                "raw": line.strip(),
            })
    return xids


def diff_new_dmesg_xids(
    before_xids: list[dict[str, Any]],
    after_xids: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compute newly arrived Xids robustly even across dmesg ring-buffer wrap/rotation.

    When monotonic kernel timestamps ([  123.456789]) are present, selects entries with
    ts > max(before_ts) (plus any surplus entries at exact max_before_ts). When timestamps
    are absent, uses multiset subtraction keyed by (pci, xid, detail) so rotated-out old
    lines NEVER mask newly arrived Xids.
    """
    if not before_xids:
        return list(after_xids)
    if not after_xids:
        return []
    before_ts = [x["ts"] for x in before_xids if x.get("ts") is not None]
    after_ts = [x["ts"] for x in after_xids if x.get("ts") is not None]
    if len(before_ts) == len(before_xids) and len(after_ts) == len(after_xids):
        max_ts = max(before_ts)
        # Count how many entries at exact max_ts existed before (handles sub-us bursts)
        at_max_before: dict[tuple[str, int, str], int] = {}
        for x in before_xids:
            if x["ts"] == max_ts:
                k = (str(x.get("pci", "")).lower(), int(x["xid"]), str(x.get("detail", "")))
                at_max_before[k] = at_max_before.get(k, 0) + 1
        new_out: list[dict[str, Any]] = []
        for x in after_xids:
            t = x["ts"]
            if t > max_ts:
                new_out.append(x)
            elif t == max_ts:
                k = (str(x.get("pci", "")).lower(), int(x["xid"]), str(x.get("detail", "")))
                rem = at_max_before.get(k, 0)
                if rem > 0:
                    at_max_before[k] = rem - 1
                else:
                    new_out.append(x)
        return new_out

    # No timestamps: longest suffix-of-before == prefix-of-after alignment.
    # Preserves order across ring-buffer rotation AND catches repeated identical Xids
    # (which multiset subtraction would silently swallow after earlier lines rotate off).
    b_keys = [(str(x.get("pci", "")).lower(), int(x["xid"]), str(x.get("detail", ""))) for x in before_xids]
    a_keys = [(str(x.get("pci", "")).lower(), int(x["xid"]), str(x.get("detail", ""))) for x in after_xids]
    max_ov = min(len(b_keys), len(a_keys))
    overlap = 0
    for k in range(max_ov, 0, -1):
        if b_keys[-k:] == a_keys[:k]:
            overlap = k
            break
    return list(after_xids[overlap:])


def _xid_pci_matches_bdf(xid_pci: str, target_bdf: str) -> bool:
    """Match NVRM Xid PCI strings (0000:bb:dd, 0000:bb:dd.f, bb:dd.f, bb:dd) against canonical BDF."""
    norm_target = normalize_bdf(target_bdf)
    target_dbd, _target_fn = norm_target.rsplit(".", 1)
    s = str(xid_pci or "").strip().lower()
    if not s:
        return False
    if "." in s:
        try:
            return normalize_bdf(s) == norm_target
        except ValueError:
            return False
    parts = s.split(":")
    if len(parts) == 2:
        try:
            return f"0000:{int(parts[0], 16):02x}:{int(parts[1], 16):02x}" == target_dbd
        except ValueError:
            return False
    if len(parts) == 3:
        try:
            dom_int = int(parts[0], 16)
            dom = f"{dom_int:04x}" if dom_int <= 0xFFFF else f"{dom_int:08x}"
            return f"{dom}:{int(parts[1], 16):02x}:{int(parts[2], 16):02x}" == target_dbd
        except ValueError:
            return False
    return False


def filter_xids_for_bdf(xids: list[dict[str, Any]], bdf: str) -> list[dict[str, Any]]:
    return [x for x in xids if _xid_pci_matches_bdf(str(x.get("pci", "")), bdf)]


def read_dmesg_checked() -> tuple[bool, str, str]:
    """Read kernel dmesg; returns (ok, stdout, error) so permission failures never look clean."""
    try:
        res = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=15, check=False)
    except OSError as exc:
        return False, "", str(exc)
    if res.returncode != 0:
        return False, "", (res.stderr or f"dmesg exited with rc={res.returncode}").strip()
    return True, res.stdout, ""


def read_dmesg() -> str:
    ok, out, _err = read_dmesg_checked()
    return out if ok else ""


def classify_vram_health(
    *,
    vram_errors: int,
    ce_errors: int,
    ecc_dram_dbe: int,
    ecc_sram_dbe: int,
    ecc_dram_sbe: int,
    remapped_failure: bool,
    remapped_pending: bool,
    new_xids: list[dict[str, Any]],
    vram_stress_ran: bool = True,
    vram_stress_passed: bool | None = None,
    vram_coverage_ok: bool = True,
    dmesg_available: bool = True,
    remapped_available: bool = True,
    remapped_card_present: bool = True,
    ecc_mode: str = "",
    expect_ecc: bool = False,
    ecc_counters_readable: bool = True,
    post_refresh_ok: bool = True,
    allow_ecc_disabled: bool = False,
) -> dict[str, Any]:
    """Classify VRAM/ECC/Xid test results into a strict fail-closed verdict.

    ANY new Xid on the target BDF fails qualification (Xid 63 alone returns REBOOT_FOR_ROW_REMAP,
    all other Xids return hard FAIL). Missing or [N/A] remapped rows fail closed. Insufficient
    VRAM coverage against memory.total fails closed. Native A100 with ECC Disabled fails closed
    unless allow_ecc_disabled=True. Failed post-stress telemetry refresh fails closed.
    """
    xid_nums = [int(x["xid"]) for x in new_xids if "xid" in x]
    non_remap_xids = [n for n in xid_nums if n != 63]
    reasons: list[str] = []

    if vram_stress_ran and vram_stress_passed is False:
        reasons.append("vram_stress_failed")
    if vram_stress_ran and not vram_coverage_ok:
        reasons.append("insufficient_vram_coverage")
    if not post_refresh_ok:
        reasons.append("post_stress_telemetry_failed")
    if vram_errors > 0:
        reasons.append(f"vram_errors={vram_errors}")
    if ce_errors > 0:
        reasons.append(f"ce_errors={ce_errors}")
    if ecc_dram_dbe > 0:
        reasons.append(f"dram_dbe={ecc_dram_dbe}")
    if ecc_sram_dbe > 0:
        reasons.append(f"sram_dbe={ecc_sram_dbe}")
    if remapped_failure:
        reasons.append("remapped_rows_failure=1")
    if non_remap_xids:
        reasons.append(f"fatal_xids={non_remap_xids}")
    if not dmesg_available:
        reasons.append("dmesg_unavailable")
    ecc_mode_low = str(ecc_mode or "").strip().lower()
    ecc_disabled_allowed = (ecc_mode_low == "disabled") and bool(allow_ecc_disabled)
    if not remapped_available:
        reasons.append("remapped_rows_query_failed")
    elif not remapped_card_present and not ecc_disabled_allowed:
        reasons.append("remapped_rows_missing_or_na")

    if ecc_mode_low in ("", "n/a", "[n/a]", "[not supported]", "not supported"):
        if expect_ecc:
            reasons.append("ecc_mode_unreadable")
    elif ecc_mode_low == "disabled":
        if expect_ecc and not allow_ecc_disabled:
            reasons.append("a100_ecc_disabled")
    elif ecc_mode_low == "enabled" and not ecc_counters_readable:
        reasons.append("ecc_counters_unreadable")

    if reasons:
        return {
            "status": "FAIL",
            "passed": False,
            "reasons": reasons,
            "note": "Hard memory, ECC, Xid, or telemetry verification fault detected.",
        }
    if remapped_pending or 63 in xid_nums:
        return {
            "status": "REBOOT_FOR_ROW_REMAP",
            "passed": False,
            "reasons": ["remapped_rows_pending"],
            "note": "Row remapper pending retirement - perform one cold reboot and re-run qualification.",
        }
    if ecc_dram_sbe > 0:
        return {
            "status": "PASS_WITH_SBE_NOTE",
            "passed": True,
            "reasons": [f"dram_sbe={ecc_dram_sbe}"],
            "note": f"Passed with {ecc_dram_sbe} corrected DRAM SBE(s); check HBM clock and cooling.",
        }
    if not vram_stress_ran:
        return {
            "status": "SKIPPED",
            "passed": True,
            "reasons": ["vram_stress_skipped"],
            "note": "VRAM stress skipped (--skip-vram); ECC, row-remapper, and Xid checks clean.",
        }
    return {"status": "PASS", "passed": True, "reasons": [], "note": "Clean VRAM, ECC, and Xid status."}


def classify_idle_leakage(
    idle_power_w: float | str | None,
    *,
    name: str = "",
    pci_device: int | None = None,
    pstate: str = "",
    temp_c: float | str | None = None,
) -> dict[str, Any]:
    """Detect leaky re-enabled GPC/TPC blocks with model- and P-state-aware limits (fail-closed).

    Requires a valid idle P-state (P8 or calibrated P0 for freshly flashed A100 cards).
    Unreadable/missing P-states fail closed (UNKNOWN_PSTATE_NA). Active mid P-states
    (P1..P7, P9+) fail closed (NOT_IDLE_PSTATE).
    """
    pw = _try_float(idle_power_w)
    tc = _try_float(temp_c)
    model = _infer_gpu_model_class(name=name, pci_device=pci_device)
    ps = str(pstate or "").strip().upper()
    is_cmp_p0 = (ps == "P0" and model == "cmp_170hx")
    # Never inflate idle leakage limits with GPU temperature: leaky cards run hot because they leak.
    # Let warm cards cool down during idle_settle before measuring, and keep fail limits strictly fixed.
    temp_headroom_w = 0.0
    if ps == "P0" and model in P0_IDLE_ALLOWED_MODELS:
        warn_w, alarm_w = IDLE_LEAKAGE_THRESHOLDS_P0[model]
    elif is_cmp_p0:
        warn_w, alarm_w = CMP_P0_THRESHOLDS
    else:
        warn_w, alarm_w = IDLE_LEAKAGE_THRESHOLDS.get(model, (60.0, 75.0))
    temp_tag = f" at {tc:.0f} C" if tc is not None else ""

    if pw is None or pw <= 0.0:
        return {
            "status": "UNKNOWN_POWER_NA",
            "passed": False,
            "idle_w": None,
            "model": model,
            "pstate": ps or "UNKNOWN",
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": "Idle power draw unavailable ([N/A], NaN, or <= 0 W); cannot verify leakage gate.",
        }

    if not re.fullmatch(r"P\d+", ps):
        return {
            "status": "UNKNOWN_PSTATE_NA",
            "passed": False,
            "idle_w": pw,
            "model": model,
            "pstate": ps or "UNKNOWN",
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": f"GPU P-state unreadable ({ps or 'empty'}); refusing to assume idle state.",
        }

    if ps != "P8" and not (ps == "P0" and (model in P0_IDLE_ALLOWED_MODELS or is_cmp_p0)):
        return {
            "status": "NOT_IDLE_PSTATE",
            "passed": False,
            "idle_w": pw,
            "model": model,
            "pstate": ps,
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": (
                f"GPU is in {ps} (not idle P8; P0 idle allowance is native A100 or CMP info) at {pw:.1f} W; "
                "idle leakage gate inconclusive (FAIL). Stop active GPU workloads and re-run."
            ),
        }

    if pw >= alarm_w:
        return {
            "status": "ALARM_LEAKY_BLOCK",
            "passed": False,
            "idle_w": pw,
            "model": model,
            "pstate": ps or "UNKNOWN",
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": (
                f"Idle power {pw:.1f} W{temp_tag} >= {alarm_w:.1f} W ({model}, {ps}) - "
                "strong signature of a leaky re-enabled GPC/TPC or stuck power state (if measured right after stress, wait for core < 50 C and re-run)."
            ),
        }
    if pw >= warn_w:
        return {
            "status": "WARN_ELEVATED_IDLE",
            "passed": True,
            "idle_w": pw,
            "model": model,
            "pstate": ps or "UNKNOWN",
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": f"Idle power {pw:.1f} W is elevated for {model} ({ps}, warn={warn_w:.1f} W, alarm={alarm_w:.1f} W).",
        }
    if is_cmp_p0:
        return {
            "status": "P0_CMP_INFO",
            "passed": True,
            "idle_w": pw,
            "model": model,
            "pstate": ps,
            "temp_c": tc,
            "temp_headroom_w": temp_headroom_w,
            "warn_w": warn_w,
            "alarm_w": alarm_w,
            "note": f"Stock CMP firmware reports P0 at idle ({pw:.1f} W < {warn_w:.0f} W); informational pass.",
        }
    return {
        "status": "OK",
        "passed": True,
        "idle_w": pw,
        "model": model,
        "pstate": ps or "UNKNOWN",
        "temp_c": tc,
        "temp_headroom_w": temp_headroom_w,
        "warn_w": warn_w,
        "alarm_w": alarm_w,
        "note": f"Healthy idle power ({pw:.1f} W for {model}).",
    }


def _parse_lnksta_gen_width(lnksta: str) -> tuple[int | None, int | None]:
    """Extract live PCIe link gen (1..5) and width from lspci LnkSta line."""
    if not lnksta:
        return None, None
    gen = None
    m_sp = re.search(r"Speed\s+([0-9.]+)\s*GT/s", lnksta, re.I)
    if m_sp:
        gt = float(m_sp.group(1))
        if gt >= 31.0:
            gen = 5
        elif gt >= 15.0:
            gen = 4
        elif gt >= 7.5:
            gen = 3
        elif gt >= 4.5:
            gen = 2
        elif gt > 0:
            gen = 1
    width = None
    m_w = re.search(r"Width\s+x(\d+)", lnksta, re.I)
    if m_w:
        width = int(m_w.group(1))
    return gen, width


def evaluate_expected_card_specs(
    card: dict[str, Any],
    sm_rec: dict[str, Any] | None,
    card_snap: dict[str, Any] | None,
    pci_dev: int | None,
    expected_sm_count: int | None = None,
    *,
    post_card: dict[str, Any] | None = None,
    aer: dict[str, Any] | None = None,
    allow_unverified_sm_count: bool = False,
    min_pcie_gen: int = 3,
    min_pcie_width: int = 4,
) -> dict[str, Any]:
    """Verify expected GA100 SM count, memory size, and observed PCIe link gen/width vs LnkCap.

    Takes the minimum observed pre/post/lspci link speed and width (never hiding Gen4->Gen1 or
    x16->x4 degradation) and compares against LnkCap and min_pcie_gen / min_pcie_width.
    """
    min_gen_req = int(min_pcie_gen)
    if not (1 <= min_gen_req <= 4):
        raise ValueError(f"min_pcie_gen must be 1..4 (got {min_gen_req})")
    min_width_req = int(min_pcie_width)
    if min_width_req not in (1, 4, 8, 16):
        raise ValueError(f"min_pcie_width must be one of 1, 4, 8, 16 (got {min_width_req})")

    issues: list[str] = []
    warnings: list[str] = []
    live_gen = _try_int(card.get("pcie.link.gen.current"))
    post_gen = _try_int((post_card or {}).get("pcie.link.gen.current"))
    aer_gen, aer_width = _parse_lnksta_gen_width(str((aer or {}).get("lnksta") or ""))
    lnkcap_gen_raw = (aer or {}).get("lnkcap_gen")
    lnkcap_width_raw = (aer or {}).get("lnkcap_width")
    if (lnkcap_gen_raw is None or lnkcap_width_raw is None) and (aer or {}).get("lnkcap"):
        cg_p, cw_p = _parse_lnksta_gen_width(str((aer or {}).get("lnkcap") or ""))
        if lnkcap_gen_raw is None:
            lnkcap_gen_raw = cg_p
        if lnkcap_width_raw is None:
            lnkcap_width_raw = cw_p
    lnkcap_gen = _try_int(lnkcap_gen_raw)
    lnkcap_width = _try_int(lnkcap_width_raw)
    max_gen = _try_int((post_card or card).get("pcie.link.gen.max")) or _try_int(card.get("pcie.link.gen.max"))
    eff_cap_gen = lnkcap_gen if lnkcap_gen is not None else max_gen

    live_width = _try_int(card.get("pcie.link.width.current"))
    post_width = _try_int((post_card or {}).get("pcie.link.width.current"))
    max_width = _try_int((post_card or card).get("pcie.link.width.max")) or _try_int(card.get("pcie.link.width.max"))
    eff_cap_width = lnkcap_width if lnkcap_width is not None else max_width
    mem_mib = _try_int((post_card or card).get("memory.total")) or _try_int(card.get("memory.total")) or 0
    sm_count = _try_int((sm_rec or {}).get("sm_count")) if isinstance(sm_rec, dict) else None

    obs_gens = [g for g in (live_gen, post_gen, aer_gen) if g is not None]
    eff_gen: int | None = min(obs_gens) if obs_gens else None
    obs_widths = [w for w in (live_width, post_width, aer_width) if w is not None]
    eff_width: int | None = min(obs_widths) if obs_widths else None

    snapshot_rejected_reason: str | None = None
    snap_sms: int | None = None
    if card_snap is not None:
        if is_preburn_stock_snapshot(card_snap):
            snapshot_rejected_reason = "pre_burn_stock_snapshot"
        else:
            snap_sms = extract_expected_sm_count_from_snapshot(card_snap)
            if snap_sms is None:
                snapshot_rejected_reason = "unparseable_snapshot"
    exp_sms = snap_sms if (snap_sms is not None and snap_sms > 0) else (
        int(expected_sm_count) if (expected_sm_count is not None and int(expected_sm_count) > 0) else None
    )

    sm_count_verified = False
    sm_count_status = "NOT_CHECKED"

    if pci_dev is None:
        issues.append("pci_device_id_unreadable (refusing to skip GA100 card spec checks)")
    elif pci_dev in GA100_PCI_DEVICES:
        # Fail on pre->post link speed or width degradation (never mask Gen4->Gen1 or x16->x4!)
        if live_gen is not None and post_gen is not None and post_gen < live_gen:
            issues.append(f"pcie_link_gen_degraded=Gen{live_gen}->Gen{post_gen}")
        if live_width is not None and post_width is not None and post_width < live_width:
            issues.append(f"pcie_link_width_degraded=x{live_width}->x{post_width}")
        if eff_gen is None or eff_gen < min_gen_req:
            issues.append(
                f"pcie_link_gen_too_low=Gen{eff_gen} (pre={live_gen}, post={post_gen}, aer={aer_gen}, "
                f"lnkcap={eff_cap_gen}, max={max_gen}, expected >= Gen{min_gen_req})"
            )
        if eff_cap_gen is not None and eff_cap_gen < min_gen_req:
            issues.append(f"pcie_lnkcap_gen_too_low=Gen{eff_cap_gen} (expected >= Gen{min_gen_req})")
        if eff_width is None or eff_width < min_width_req:
            issues.append(
                f"pcie_link_width_too_low=x{eff_width} (lnkcap=x{eff_cap_width}, expected >= x{min_width_req})"
            )
        elif eff_cap_width is not None and eff_width < eff_cap_width:
            warnings.append(
                f"pcie_link_width_below_lnkcap=x{eff_width} < LnkCap x{eff_cap_width} "
                f"(expected >= x{min_width_req}; pass --min-pcie-width {eff_cap_width} to enforce full width)"
            )

        # Expected memory floor per SKU
        min_mem_by_sku = {
            0x20B5: 78000,
            0x20F5: 78000,
            0x20F1: 38000,
            0x20C2: 7500,
            0x2082: 9500,
        }
        min_mib = min_mem_by_sku.get(pci_dev, 7500)
        if mem_mib < min_mib:
            issues.append(f"memory_total_mib={mem_mib} < expected minimum {min_mib} MiB for 0x{pci_dev:04X}")

        # Expected SM count: exact match to verified post-burn snapshot or ECID cold-verify record!
        if sm_count is not None:
            if exp_sms is not None and exp_sms > 0:
                if sm_count != exp_sms:
                    sm_count_status = "MISMATCH"
                    issues.append(f"sm_count={sm_count} != expected {exp_sms}")
                else:
                    sm_count_verified = True
                    sm_count_status = "VERIFIED"
            else:
                sm_count_status = "UNVERIFIED_NO_RECORD"
                if not allow_unverified_sm_count:
                    issues.append(
                        "sm_count_unverified_no_record (no post-burn snapshot or ECID cold-verify record; "
                        "pass --snapshot <post-burn-cold.json> or --allow-unverified-sm-count)"
                    )
            if sm_count < 74:
                issues.append(f"sm_count={sm_count} < GA100 minimum 74")

    return {
        "passed": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "live_gen": live_gen,
        "post_gen": post_gen,
        "aer_gen": aer_gen,
        "lnkcap_gen": lnkcap_gen,
        "max_gen": max_gen,
        "min_pcie_gen": min_gen_req,
        "min_pcie_width": min_width_req,
        "effective_gen": eff_gen,
        "live_width": live_width,
        "post_width": post_width,
        "aer_width": aer_width,
        "lnkcap_width": lnkcap_width,
        "effective_width": eff_width,
        "max_width": max_width,
        "width_downgraded": bool(eff_cap_width and eff_width and eff_width < eff_cap_width),
        "memory_total_mib": mem_mib,
        "sm_count": sm_count,
        "expected_sm_count": exp_sms,
        "sm_count_verified": sm_count_verified,
        "sm_count_status": sm_count_status,
        "snapshot_rejected_reason": snapshot_rejected_reason,
    }

def check_pcie_aer(bdf: str) -> dict[str, Any]:
    """Read-only lspci -vv AER and LnkSta summary for one GPU (fail-closed if unreadable)."""
    from .sim import active_sim

    bdf = normalize_bdf(bdf)
    sim = active_sim()
    if sim is not None:
        card = sim.get_card(bdf)
        ue = bool(card["faults"].get("aer_uncorrectable", False))
        return {
            "bdf": bdf,
            "simulated": True,
            "available": True,
            "aer_readable": True,
            "access_denied": False,
            "lnkcap": "LnkCap: Speed 16GT/s, Width x16 (sim)",
            "lnkcap_gen": 4,
            "lnkcap_width": 16,
            "lnksta": "LnkSta: Speed 8GT/s, Width x16 (sim)",
            "cesta": "CESta: RxErr- BadTLP- BadDLLP-",
            "uesta": "UESta: DLP+ PoisonTLP-" if ue else "UESta: DLP- PoisonTLP-",
            "has_uncorrectable_aer": ue,
            "has_correctable_aer": False,
        }
    exe = shutil.which("lspci")
    if not exe:
        return {
            "bdf": bdf,
            "available": False,
            "aer_readable": False,
            "access_denied": False,
            "error": "lspci not installed",
        }
    res = subprocess.run([exe, "-s", bdf, "-vv"], capture_output=True, text=True, timeout=10, check=False)
    text = res.stdout or ""
    access_denied = "<access denied>" in text.lower()
    lnkcap = next((ln.strip() for ln in text.splitlines() if "LnkCap:" in ln), "")
    lnksta = next((ln.strip() for ln in text.splitlines() if "LnkSta:" in ln), "")
    cesta = next((ln.strip() for ln in text.splitlines() if "CESta:" in ln), "")
    uesta = next((ln.strip() for ln in text.splitlines() if "UESta:" in ln), "")
    lnkcap_gen, lnkcap_width = _parse_lnksta_gen_width(lnkcap)
    aer_readable = (res.returncode == 0 and not access_denied and bool(lnksta) and bool(uesta))
    has_ue = any("+" in tok for tok in uesta.split()[1:]) if uesta else False
    has_ce = any("+" in tok for tok in cesta.split()[1:]) if cesta else False
    out: dict[str, Any] = {
        "bdf": bdf,
        "available": res.returncode == 0,
        "aer_readable": aer_readable,
        "access_denied": access_denied,
        "lnkcap": lnkcap,
        "lnkcap_gen": lnkcap_gen,
        "lnkcap_width": lnkcap_width,
        "lnksta": lnksta,
        "cesta": cesta,
        "uesta": uesta,
        "has_uncorrectable_aer": has_ue,
        "has_correctable_aer": has_ce,
    }
    if not aer_readable:
        out["error"] = (
            "lspci -vv returned <access denied> (run as root to read PCIe AER capabilities)"
            if access_denied
            else "lspci -vv did not expose PCIe LnkSta/UESta AER capabilities"
        )
    return out


def _read_live_ecid_for_remediation(bdf: str) -> str | None:
    """Read live ECID from silicon via /dev/gpcprobe (or active sim) so remediation never trusts stale last_bdf."""
    from .bar0 import GpcProbeBank, read_ecid
    from .sim import SimGpcProbeBank, active_sim

    sim = active_sim()
    if sim is not None:
        c = sim.get_card(normalize_bdf(bdf))
        if c.get("ecid"):
            return str(c["ecid"])
        words = c.get("ecid_words")
        if isinstance(words, dict):
            try:
                human, _hex24 = decode_ecid(words)
                return human
            except Exception:
                return None
        return None
    try:
        bank = GpcProbeBank(bdf)
    except Exception:
        return None
    try:
        ecid_h, _hex24, _raw = read_ecid(bank)
        return ecid_h
    except Exception:
        return None
    finally:
        bank.close()


def validate_swiff_remediation_receipt(
    receipt_path: str | Path,
    *,
    expected_ecid: str,
    failing_candidates: list[dict[str, Any]] | None = None,
    expected_bdf: str | None = None,
) -> list[tuple[int, int]]:
    """Strictly validate a SW-IFF isolation receipt before allowing persistent TPC remediation.

    Rejects non-int/bool/float TPC coordinates (e.g. [true, 1.9]), requires ECID match against
    live hardware, and requires every verified (gpc, tpc) to match actual failing candidates
    observed in this qualification run.
    """
    p = Path(receipt_path)
    if not p.is_file():
        raise ValueError(f"SW-IFF verification receipt not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid SW-IFF verification receipt JSON ({p}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("SW-IFF verification receipt must be a JSON object")
    if data.get("swiff_verified") is not True:
        raise ValueError("SW-IFF verification receipt must set swiff_verified=true")
    rec_ecid = str(data.get("ecid") or "").strip().lower()
    if not rec_ecid or rec_ecid != str(expected_ecid).strip().lower():
        raise ValueError(
            f"SW-IFF verification receipt ECID mismatch: receipt={rec_ecid!r} card={expected_ecid!r}"
        )
    if expected_bdf:
        rec_bdf_raw = str(data.get("bdf") or "").strip()
        if not rec_bdf_raw:
            raise ValueError(
                f"SW-IFF verification receipt missing required bdf field (expected {expected_bdf})"
            )
        if normalize_bdf(rec_bdf_raw) != normalize_bdf(expected_bdf):
            raise ValueError(
                f"SW-IFF verification receipt BDF mismatch: receipt={rec_bdf_raw!r} card={expected_bdf!r}"
            )
    if data.get("post_swiff_sm_health_passed") is not True or _try_int(data.get("post_swiff_faults")) != 0:
        raise ValueError(
            "SW-IFF verification receipt must show post_swiff_sm_health_passed=true and post_swiff_faults=0"
        )
    raw_tpcs = data.get("verified_exclude_tpcs")
    if not isinstance(raw_tpcs, list) or not raw_tpcs:
        raise ValueError("SW-IFF verification receipt must include non-empty verified_exclude_tpcs [[gpc, tpc], ...]")
    pairs: list[tuple[int, int]] = []
    for item in raw_tpcs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"Invalid TPC coordinate in SW-IFF receipt: {item!r}")
        g, t = item[0], item[1]
        if isinstance(g, bool) or isinstance(t, bool) or not isinstance(g, int) or not isinstance(t, int):
            raise ValueError(f"Non-integer TPC coordinate in SW-IFF receipt: {item!r}")
        if not (0 <= g <= 7 and 0 <= t <= 7):
            raise ValueError(f"Out-of-range TPC coordinate in SW-IFF receipt: ({g}, {t})")
        pairs.append((g, t))
    uniq_pairs = sorted(set(pairs))
    if failing_candidates is not None:
        cand_set = {
            (int(c["candidate_gpc"]), int(c["candidate_tpc"]))
            for c in failing_candidates
            if c.get("candidate_gpc") is not None and c.get("candidate_tpc") is not None
        }
        unrelated = [pt for pt in uniq_pairs if pt not in cand_set]
        if unrelated:
            raise ValueError(
                f"SW-IFF verification receipt names TPC(s) {unrelated} not among this run's failing candidates {sorted(cand_set)}"
            )
    return uniq_pairs


def generate_remediation_plan_for_failing_tpcs(
    ecid: str,
    failing_candidates: list[dict[str, Any]],
    ws: FleetWorkspace,
    *,
    swiff_verified_receipt: str | Path | None = None,
    bdf: str | None = None,
) -> dict[str, Any] | None:
    """Build a true TPC-only FF remediation plan first, then persist exclusions ONLY on success."""
    from .burn import create_combined_plan
    from .ff_plan import FFPlanOptions

    if not swiff_verified_receipt:
        raise ValueError(
            "REFUSED: --remediate requires --swiff-verified-receipt <path> proving the candidate "
            "(GPC, TPC) was isolated via volatile SW-IFF and re-tested clean before modifying exclusions."
        )
    verified_tpcs = validate_swiff_remediation_receipt(
        swiff_verified_receipt,
        expected_ecid=ecid,
        failing_candidates=failing_candidates,
        expected_bdf=bdf,
    )
    if not verified_tpcs:
        return None

    from .state import effective_manual_exclusions

    rec = ws.load_card(ecid)
    _, eff_tpcs, _ = effective_manual_exclusions(ws, ecid, card_rec=rec)
    merged = sorted(eff_tpcs | set(verified_tpcs))

    intake_path = rec.get("latest_intake")
    if not intake_path or not Path(intake_path).exists():
        raise ValueError(
            f"REFUSED remediation for {ecid}: no latest_intake snapshot found in workspace; "
            "run driverless intake first so a TPC-only remediation plan can be validated before saving exclusions."
        )
    intake = json.loads(Path(intake_path).read_text(encoding="utf-8"))
    if intake.get("ecid") != ecid:
        raise ValueError(
            f"REFUSED remediation: intake ECID {intake.get('ecid')!r} != live ECID {ecid!r}"
        )

    # True TPC-only FF remediation plan: ONLY masks the failing TPC(s) (1-2 FF rows, never touches
    # other GPCs/TPCs, PCIe, SM speed, NVLink, columns, or DEVID). Build BEFORE persisting exclusions!
    plan = create_combined_plan(
        intake,
        ws,
        ff_opts=FFPlanOptions(
            exclude_tpcs=tuple(merged),
            tpc_exclude_only=True,
            include_shaders=False,
            include_pcie=False,
            include_smspeed=False,
            include_nvlink=False,
            allow_unmask_defective_fbp=False,
            rebrand=None,
        ),
        column_targets=(),
        auto_safe_column=False,
        merge_saved_exclusions=False,
    )
    # Persist manual_exclude_tpcs ONLY AFTER the remediation plan built & verified cleanly!
    ws.set_manual_exclusions(ecid, exclude_tpcs=[[g, t] for g, t in merged])
    return {
        "ecid": ecid,
        "verified_exclude_tpcs": [list(x) for x in verified_tpcs],
        "added_exclude_tpcs": [list(x) for x in verified_tpcs],
        "plan_path": plan["plan_path"],
        "ff_records": len(plan["ff"]["records"]),
        "column_ops": len(plan["column"]["ops"]),
    }


def _remapped_row_valid(rm: dict[str, str] | None) -> bool:
    if not rm:
        return False
    for k in ("pending", "failure"):
        v = str(rm.get(k, "")).strip().lower()
        if not v or v in ("n/a", "[n/a]", "[not supported]", "not supported"):
            return False
    return True


def _format_verify_cold_hint(
    gate: dict[str, Any] | None,
    bdf: str,
    *,
    state_dir: Path | str | None = None,
    fallback_to_card_bdf: bool = False,
) -> str:
    import shlex as _shlex
    det = (gate or {}).get("details") if isinstance(gate, dict) else None
    det = det if isinstance(det, dict) else {}
    gate_sd_raw = str(det.get("state_dir") or "").strip()
    eff_sd: Path | str | None = gate_sd_raw if gate_sd_raw else state_dir
    g_bdf = str(det.get("bdf") or (bdf if fallback_to_card_bdf else "") or "BDF").strip()
    g_plan_raw = str(det.get("plan_path") or "").strip()
    if g_plan_raw:
        p_obj = Path(g_plan_raw)
        if not p_obj.is_absolute():
            if eff_sd is not None and (Path(eff_sd) / p_obj).exists():
                p_obj = (Path(eff_sd) / p_obj).resolve()
            else:
                p_obj = p_obj.resolve()
        g_plan = _shlex.quote(str(p_obj))
    else:
        g_plan = "PLAN_JSON"
    sd_flag = f"--state-dir {_shlex.quote(str(Path(eff_sd).resolve()))} " if eff_sd is not None else ""
    return f"cimp 10g {sd_flag}verify-cold --bdf {g_bdf} --plan {g_plan}"


def _find_pending_cold_verify_for_card(
    ecid: str | None,
    bdf: str,
    ecid_to_rec: dict[str, dict[str, Any]],
    bdf_to_ecids: dict[str, list[str]] | None = None,
    *,
    ecid_verified_live: bool = True,
    all_ws_recs: list[dict[str, Any]] | None = None,
    ecid_to_recs: dict[str, list[dict[str, Any]]] | None = None,
    dir_to_rec: dict[str, dict[str, Any]] | None = None,
    ws_corrupt_cards: list[dict[str, Any]] | None = None,
    state_dir: Path | str | None = None,
    rec_paths: dict[int, str] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Check host-global and workspace pending cold-verify gates fail-closed (including unresolved/unverified ECID and corrupt records)."""
    if ecid:
        g_p = get_pending_cold_verify(ecid)
        cand_recs: list[dict[str, Any]] = []
        seen_cands: set[int] = set()
        for r_obj in (ecid_to_recs.get(ecid, []) if ecid_to_recs is not None else [ecid_to_rec.get(ecid)]):
            if isinstance(r_obj, dict) and id(r_obj) not in seen_cands:
                seen_cands.add(id(r_obj))
                cand_recs.append(r_obj)
        if dir_to_rec is not None:
            dir_obj = dir_to_rec.get(safe_ecid_slug(ecid))
            if isinstance(dir_obj, dict) and id(dir_obj) not in seen_cands:
                seen_cands.add(id(dir_obj))
                cand_recs.append(dir_obj)

        active_ws_p: dict[str, Any] | None = None
        active_ws_path = ""
        for r_obj in cand_recs:
            ws_p, ws_corrupt = extract_workspace_pending_gate(r_obj)
            r_path = (rec_paths or {}).get(id(r_obj), "")
            if ws_corrupt:
                p_note = f" ({r_path})" if r_path else ""
                return ws_p, f"corrupt workspace pending cold-boot verification gate for ECID {ecid}{p_note}"
            if ws_p is not None:
                rec_ecid_lbl = str(r_obj.get("ecid") or "").strip()
                if (
                    rec_ecid_lbl
                    and is_gate_in_cleared_ledger(rec_ecid_lbl, ws_p)
                    and (g_p is None or _gate_identity_key(ws_p) != _gate_identity_key(g_p))
                ):
                    continue
                if active_ws_p is None:
                    active_ws_p = ws_p
                    active_ws_path = r_path
        if g_p is not None:
            hint_g = _format_verify_cold_hint(g_p, bdf, state_dir=state_dir, fallback_to_card_bdf=True)
            return g_p, (
                f"pending cold-boot verification owed for ECID {ecid} "
                f"(run `{hint_g}` on a fresh cold boot before qualifying)"
            )
        if active_ws_p is not None:
            hint_w = _format_verify_cold_hint(active_ws_p, bdf, state_dir=state_dir, fallback_to_card_bdf=True)
            src_note = f" in {active_ws_path}" if active_ws_path else ""
            return active_ws_p, (
                f"pending workspace cold-boot verification owed for ECID {ecid}{src_note} "
                f"(run `{hint_w}` on a fresh cold boot before qualifying)"
            )
        if ecid_verified_live:
            if ws_corrupt_cards:
                slug = safe_ecid_slug(ecid)
                relevant_bad = [c for c in ws_corrupt_cards if c.get("dir") in ("cards", slug)]
                if relevant_bad:
                    c0 = sorted(relevant_bad, key=lambda c: (0 if c.get("dir") == "cards" else 1))[0]
                    return (
                        {"corrupt_card_record": True, "corrupt_cards": relevant_bad},
                        f"corrupt workspace card record ({c0.get('path')}: {c0.get('error')}); repair or remove the invalid workspace entry before qualifying",
                    )
            return None, None

    # Unresolved or workspace-guessed ECID (not proven by /dev/gpcprobe): fail closed if ANY host-global
    # pending gate exists, ANY workspace record holds a gate, OR ANY workspace card.json is corrupt/unreadable.
    host_entries = list_pending_cold_verify_entries()
    if host_entries:
        pend_ecids: list[str] = []
        first_gate: dict[str, Any] | None = None
        for he in host_entries:
            hd = he.get("data") if isinstance(he.get("data"), dict) else {}
            if first_gate is None and isinstance(hd, dict):
                first_gate = hd
            he_lbl = str(hd.get("ecid") or "").strip() or Path(str(he.get("path") or "")).name
            if he_lbl and he_lbl not in pend_ecids:
                pend_ecids.append(he_lbl)
        ecids_txt = ", ".join(pend_ecids) if pend_ecids else "(unknown)"
        hint_cmd = _format_verify_cold_hint(
            first_gate if len(host_entries) == 1 else None,
            bdf,
            state_dir=state_dir,
            fallback_to_card_bdf=False,
        )
        return (
            {
                "unresolved_ecid": not bool(ecid),
                "unverified_ecid": True,
                "host_pending_ecids": pend_ecids,
                "host_pending_paths": [e["path"] for e in host_entries],
            },
            f"pending host-global cold-boot verification exists for ECID(s) {ecids_txt} while live ECID for {bdf} "
            "could not be verified from /dev/gpcprobe (load gpcprobe to identify this card's live ECID or complete "
            f"`{hint_cmd}` for the pending ECID(s) first)",
        )
    norm_target = str(bdf or "").strip().lower()
    seen_ids: set[int] = set()
    ordered_recs: list[tuple[str, dict[str, Any], bool]] = []

    def _add_rec(r_ecid: str, r_obj: dict[str, Any] | None, on_bdf: bool) -> None:
        if not isinstance(r_obj, dict):
            return
        oid = id(r_obj)
        if oid in seen_ids:
            return
        seen_ids.add(oid)
        ordered_recs.append((str(r_ecid or r_obj.get("ecid") or "").strip(), r_obj, on_bdf))

    if bdf_to_ecids and bdf in bdf_to_ecids:
        for rec_ecid in bdf_to_ecids[bdf]:
            for r_obj in (ecid_to_recs.get(rec_ecid, []) if ecid_to_recs is not None else [ecid_to_rec.get(rec_ecid)]):
                _add_rec(rec_ecid, r_obj, True)
    pool_recs: list[tuple[str, dict[str, Any]]] = (
        [(str(r.get("ecid") or "").strip(), r) for r in all_ws_recs if isinstance(r, dict)]
        if all_ws_recs is not None
        else [(k, v) for k, v in ecid_to_rec.items() if isinstance(v, dict)]
    )
    for rec_ecid, rec in pool_recs:
        lb = str(rec.get("last_bdf") or "").strip().lower()
        pb = str(rec.get("previous_bdf") or "").strip().lower()
        if norm_target and (lb == norm_target or pb == norm_target):
            _add_rec(rec_ecid, rec, True)
    for rec_ecid, rec in pool_recs:
        _add_rec(rec_ecid, rec, False)

    for rec_ecid, rec, on_bdf in ordered_recs:
        ws_p, ws_corrupt = extract_workspace_pending_gate(rec)
        lbl = rec_ecid or "<empty>"
        loc = f"on BDF {bdf} (ECID {lbl})" if on_bdf else f"for ECID {lbl} (BDF {bdf} live ECID unverified)"
        if ws_corrupt:
            return ws_p, f"corrupt workspace pending cold-boot verification gate {loc}"
        if ws_p is not None:
            if not (rec_ecid and is_gate_in_cleared_ledger(rec_ecid, ws_p)):
                hint_cmd = _format_verify_cold_hint(ws_p, bdf, state_dir=state_dir, fallback_to_card_bdf=False)
                r_path = (rec_paths or {}).get(id(rec), "")
                src_note = f" in {r_path}" if r_path else ""
                return ws_p, (
                    f"pending workspace cold-boot verification exists {loc}{src_note} while live ECID for {bdf} could not be "
                    "verified from /dev/gpcprobe (load gpcprobe to identify this card's live ECID or complete "
                    f"`{hint_cmd}` first)"
                )
    if ws_corrupt_cards:
        c0 = ws_corrupt_cards[0]
        return (
            {"corrupt_card_record": True, "corrupt_cards": list(ws_corrupt_cards)},
            f"corrupt workspace card record ({c0.get('path')}: {c0.get('error')}) while live ECID for {bdf} "
            "could not be verified from /dev/gpcprobe; repair or remove the invalid workspace entry before qualifying",
        )
    return None, None


def _lookup_expected_sm_count_for_ecid(
    ws: FleetWorkspace,
    ecid: str | None,
    pci_dev: int | None,
    ecid_to_rec: dict[str, dict[str, Any]],
    ecid_to_intake: dict[str, dict[str, Any]],
    *,
    bdf: str = "",
    bdf_to_ecids: dict[str, list[str]] | None = None,
    ecid_verified_live: bool = True,
    all_ws_recs: list[dict[str, Any]] | None = None,
    ecid_to_recs: dict[str, list[dict[str, Any]]] | None = None,
    dir_to_rec: dict[str, dict[str, Any]] | None = None,
    ws_corrupt_cards: list[dict[str, Any]] | None = None,
    rec_paths: dict[int, str] | None = None,
) -> int | None:
    if not ecid:
        return None
    pend_g, _pend_msg = _find_pending_cold_verify_for_card(
        ecid,
        bdf,
        ecid_to_rec,
        bdf_to_ecids,
        ecid_verified_live=ecid_verified_live,
        all_ws_recs=all_ws_recs,
        ecid_to_recs=ecid_to_recs,
        dir_to_rec=dir_to_rec,
        ws_corrupt_cards=ws_corrupt_cards,
        state_dir=ws.root,
        rec_paths=rec_paths,
    )
    if pend_g is not None:
        return None
    rec = ecid_to_rec.get(ecid) or {}
    v = _try_int(rec.get("expected_sm_count"))
    if v is not None and v > 0:
        return v
    cv_path = rec.get("last_cold_verify_path")
    if cv_path and Path(cv_path).is_file():
        try:
            cv_d = json.loads(Path(cv_path).read_text(encoding="utf-8"))
            if str(cv_d.get("ecid") or "").strip().lower() == ecid.strip().lower():
                cv_sm = extract_expected_sm_count_from_snapshot(cv_d)
                if cv_sm is not None and cv_sm > 0:
                    return cv_sm
        except Exception:
            pass
    p1 = get_pass1_cold_verify_receipt(ecid)
    if isinstance(p1, dict):
        p1_sm = _try_int(p1.get("expected_sm_count"))
        if p1_sm is not None and p1_sm > 0:
            return p1_sm
    intake = ecid_to_intake.get(ecid)
    if isinstance(intake, dict):
        in_dev = _try_int((intake.get("opt_regs") or {}).get("devida"))
        if in_dev is None or pci_dev is None or (in_dev & 0xFFFF) == (pci_dev & 0xFFFF):
            in_sm = extract_expected_sm_count_from_snapshot(intake)
            if in_sm is not None and in_sm > 0:
                return in_sm
    return None



def resolve_caller_cuda_visible_uuids(
    fleet: list[dict[str, Any]],
    *,
    include_non_ga100: bool = False,
    env: dict[str, str] | None = None,
) -> list[str] | None:
    """Intersect caller CUDA_VISIBLE_DEVICES with nvidia-smi fleet using strict CUDA semantics.

    Returns None when CUDA_VISIBLE_DEVICES is unset.
    When set:
    - Stops at the first empty, None/-1/NoDevFiles, MIG-, or unresolvable token (matches CUDA;
      never widens past an invalid token).
    - Accepts numeric index tokens ONLY when CUDA_DEVICE_ORDER=PCI_BUS_ID (CUDA default
      FASTEST_FIRST does not match nvidia-smi PCI order; refuse numeric indices unless PCI_BUS_ID
      is set and require GPU UUIDs instead).
    - Filters to GA100 GPUs unless include_non_ga100=True, and refuses if the resulting set is empty.
    """
    src_env = os.environ if env is None else env
    caller_vis_raw = src_env.get("CUDA_VISIBLE_DEVICES")
    if caller_vis_raw is None:
        return None
    if not caller_vis_raw.strip():
        raise RuntimeError(
            f"REFUSED: caller CUDA_VISIBLE_DEVICES={caller_vis_raw!r} selects no GPUs"
        )
    device_order = str(src_env.get("CUDA_DEVICE_ORDER") or "")
    raw_tokens = caller_vis_raw.split(",")
    by_idx = {int(c["index"]): c for c in fleet if c.get("index") is not None}
    by_uuid = {
        str(c.get("uuid") or "").strip(): c
        for c in fleet
        if str(c.get("uuid") or "").strip() not in ("", "N/A", "[N/A]")
    }
    matched_uuids: list[str] = []
    seen_tokens: set[str] = set()
    for raw_tok in raw_tokens:
        if not raw_tok:
            break
        if raw_tok != raw_tok.strip() or any(ch.isspace() for ch in raw_tok):
            raise RuntimeError(
                f"REFUSED: whitespace in CUDA_VISIBLE_DEVICES token {raw_tok!r} (value={caller_vis_raw!r})"
            )
        tok = raw_tok
        if tok.lower() in ("none", "-1", "nodevfiles") or tok.upper().startswith("MIG-"):
            break
        if tok in seen_tokens:
            raise RuntimeError(
                f"REFUSED: duplicate token {tok!r} in CUDA_VISIBLE_DEVICES={caller_vis_raw!r}"
            )
        seen_tokens.add(tok)
        card: dict[str, Any] | None = None
        if tok.isascii() and tok.isdigit():
            if device_order != "PCI_BUS_ID":
                raise RuntimeError(
                    f"REFUSED: numeric CUDA_VISIBLE_DEVICES index {tok!r} requires "
                    "CUDA_DEVICE_ORDER=PCI_BUS_ID (or pass GPU UUIDs so FASTEST_FIRST order "
                    "cannot target the wrong GPU)"
                )
            card = by_idx.get(int(tok))
            if card is None:
                break
        else:
            card = by_uuid.get(tok)
            if card is None:
                break
        u = str(card.get("uuid") or "").strip()
        if u in ("", "N/A", "[N/A]"):
            raise RuntimeError(f"Missing GPU UUID for card {card.get('bdf')}; refusing unpinned CUDA execution")
        if u in matched_uuids:
            raise RuntimeError(
                f"REFUSED: duplicate GPU {u!r} in CUDA_VISIBLE_DEVICES={caller_vis_raw!r}"
            )
        if include_non_ga100 or bool(card.get("is_ga100")):
            matched_uuids.append(u)
    if not matched_uuids:
        kind = "allowed" if include_non_ga100 else "GA100"
        raise RuntimeError(
            f"REFUSED: caller CUDA_VISIBLE_DEVICES={caller_vis_raw!r} matches no {kind} GPUs "
            "(pass --all-gpus to include non-GA100 devices)"
        )
    return matched_uuids


def qualify_fleet(
    ws: FleetWorkspace,
    *,
    gpu_index: int | None = None,
    target_bdf: str | None = None,
    sm_iters: int = 3,
    vram_passes: int = 2,
    vram_fraction: float = 0.94,
    skip_vram: bool = False,
    include_all_gpus: bool = False,
    snapshot: dict[str, Any] | None = None,
    remediate: bool = False,
    swiff_verified_receipt: str | Path | None = None,
    idle_settle_s: float = 0.0,
    idle_max_temp_c: float = 50.0,
    cool_power_settle_max_s: float = COOL_POWER_SETTLE_MAX_S,
    allow_ecc_disabled: bool = False,
    allow_partial_vram: bool = False,
    allow_unverified_sm_count: bool = False,
    min_pcie_gen: int = 3,
    min_pcie_width: int = 4,
    on_progress=None,
) -> dict[str, Any]:
    """Run full post-unlock qualification (SM/BF16 health, idle leakage, AER, VRAM/ECC/Xid, specs)."""
    from .sim import active_sim

    def _prog(msg: str, cur: int | None = None, tot: int | None = None) -> None:
        if on_progress is not None:
            on_progress(msg, cur, tot)

    # Validate ALL parameters up front BEFORE running any GPU kernels or sleeps.
    if not (1 <= int(min_pcie_gen) <= 4):
        raise ValueError(f"min_pcie_gen must be 1..4 (got {min_pcie_gen})")
    if int(min_pcie_width) not in (1, 4, 8, 16):
        raise ValueError(f"min_pcie_width must be one of 1, 4, 8, 16 (got {min_pcie_width})")
    settle_s_val = float(idle_settle_s)
    if not math.isfinite(settle_s_val) or settle_s_val < 0.0 or settle_s_val > 3600.0:
        raise ValueError(f"idle_settle_s must be finite and between 0 and 3600 seconds (got {idle_settle_s!r})")
    max_temp_val = float(idle_max_temp_c)
    if not math.isfinite(max_temp_val) or max_temp_val <= 0.0 or max_temp_val > 120.0:
        raise ValueError(f"idle_max_temp_c must be finite and between 1 and 120 C (got {idle_max_temp_c!r})")
    cool_pw_cap_val = float(cool_power_settle_max_s)
    if not math.isfinite(cool_pw_cap_val) or cool_pw_cap_val < 0.0 or cool_pw_cap_val > 3600.0:
        raise ValueError(f"cool_power_settle_max_s must be finite and between 0 and 3600 seconds (got {cool_power_settle_max_s!r})")
    if not skip_vram:
        vf_check = float(vram_fraction)
        if not (0.05 <= vf_check <= 0.98):
            raise ValueError(f"vram_fraction must be between 0.05 and 0.98 (got {vf_check})")

    sim = active_sim()
    smi_cards_all = query_nvidia_smi_fleet()
    if target_bdf is not None:
        want_bdf = normalize_bdf(target_bdf)
        smi_cards = [c for c in smi_cards_all if c["bdf"] == want_bdf]
        if not smi_cards:
            raise RuntimeError(f"Target BDF {want_bdf} not found in nvidia-smi output")
        if not include_all_gpus and not bool(smi_cards[0].get("is_ga100")):
            raise ValueError(
                f"REFUSED: targeted BDF {want_bdf} ({smi_cards[0].get('name')}) is not a GA100 GPU; "
                "pass --all-gpus to qualify non-GA100 devices"
            )
    elif gpu_index is not None:
        smi_cards = [c for c in smi_cards_all if int(c["index"]) == int(gpu_index)]
        if not smi_cards:
            raise RuntimeError(f"GPU index {gpu_index} not found in nvidia-smi output")
        if not include_all_gpus and not bool(smi_cards[0].get("is_ga100")):
            raise ValueError(
                f"REFUSED: targeted GPU {gpu_index} ({smi_cards[0].get('bdf')} | {smi_cards[0].get('name')}) "
                "is not a GA100 GPU; pass --all-gpus to qualify non-GA100 devices"
            )
    else:
        caller_uuids = resolve_caller_cuda_visible_uuids(
            smi_cards_all, include_non_ga100=include_all_gpus
        )
        if caller_uuids is not None:
            by_u = {str(c.get("uuid") or "").strip(): c for c in smi_cards_all}
            smi_cards = [by_u[u] for u in caller_uuids if u in by_u]
        elif include_all_gpus:
            smi_cards = list(smi_cards_all)
        else:
            smi_cards = [c for c in smi_cards_all if bool(c.get("is_ga100"))]
            if not smi_cards:
                raise RuntimeError(
                    "No GA100 GPUs (0x2082/0x20C2/0x20F1/0x20B5/0x20F5) detected in nvidia-smi output "
                    "(pass --all-gpus to qualify non-GA100 devices)."
                )

    def _sample_idle_card(c_obj: dict[str, Any], elapsed_s: float) -> dict[str, Any]:
        lk = classify_idle_leakage(
            c_obj.get("power.draw"),
            name=str(c_obj.get("name", "")),
            pci_device=c_obj.get("pci_device"),
            pstate=str(c_obj.get("pstate", "")),
            temp_c=c_obj.get("temperature.gpu"),
        )
        return {
            "t_s": round(max(0.0, float(elapsed_s)), 2),
            "power_w": lk.get("idle_w"),
            "temp_c": lk.get("temp_c"),
            "pstate": lk.get("pstate"),
            "status": lk.get("status"),
            "warn_w": lk.get("warn_w"),
            "alarm_w": lk.get("alarm_w"),
        }

    # Smart cooldown + post-work power settle BEFORE idle power reading:
    # wait (bounded by idle_settle_s) until every target GPU is cool (< idle_max_temp_c) AND either
    # below its idle warn threshold or stable across 3 consecutive samples 1.5-2 s apart.
    # Cool, already-rested cards below warn_w exit immediately with 0 sleeps.
    idle_settle_waited_s = 0.0
    target_bdfs_order = [c["bdf"] for c in smi_cards]
    target_bdfs_set = set(target_bdfs_order)
    t_start_settle = time.monotonic()
    idle_settle_samples_by_bdf: dict[str, list[dict[str, Any]]] = {
        c["bdf"]: [_sample_idle_card(c, 0.0)] for c in smi_cards
    }
    idle_remeasured_by_bdf: dict[str, bool] = {b: False for b in target_bdfs_order}

    if float(idle_settle_s) > 0.0 and sim is None:
        deadline = t_start_settle + float(idle_settle_s)
        cool_high_hist: dict[str, list[tuple[str, float | None]]] = {b: [] for b in target_bdfs_order}
        saw_cool_high: dict[str, bool] = {b: False for b in target_bdfs_order}
        below_warn_streak: dict[str, int] = {b: 0 for b in target_bdfs_order}
        cool_power_phase_start: float | None = None
        cool_power_polls = 0
        cool_budget_s = min(float(idle_settle_s), cool_pw_cap_val)
        cool_max_polls = max(3, int(math.ceil(cool_budget_s / 2.0)) + 1) if cool_budget_s > 0.0 else 0
        poll_count = 0
        max_polls = max(4, int(math.ceil(float(idle_settle_s) / 1.5)) + 2)
        while True:
            hot = []
            power_settling = []
            for c in smi_cards:
                b = c["bdf"]
                samp = idle_settle_samples_by_bdf[b][-1]
                tc_now = samp["temp_c"]
                pw_now = samp["power_w"]
                warn_w = float(samp["warn_w"])
                st_now = str(samp["status"] or "")
                is_hot = tc_now is None or tc_now >= max_temp_val
                is_power_high = pw_now is None or pw_now >= warn_w
                is_non_idle_ps = st_now in ("NOT_IDLE_PSTATE", "UNKNOWN_PSTATE_NA")
                if is_hot:
                    cool_high_hist[b].clear()
                    below_warn_streak[b] = 0
                    hot.append(c)
                elif is_power_high or is_non_idle_ps:
                    saw_cool_high[b] = True
                    below_warn_streak[b] = 0
                    cool_high_hist[b].append((st_now, pw_now))
                    hist = cool_high_hist[b]
                    is_stable = False
                    if len(hist) >= 3:
                        last3 = hist[-3:]
                        statuses = {x[0] for x in last3}
                        pws = [x[1] for x in last3]
                        if len(statuses) == 1:
                            if all(v is None for v in pws):
                                is_stable = True
                            elif all(v is not None for v in pws):
                                is_stable = (max(pws) - min(pws)) <= 1.5
                    # Non-decaying WARN-band oscillation (e.g. 69.2/70.9/69.4/71.0 W on 0x20B5) settles in 4 samples.
                    if not is_stable and len(hist) >= 4:
                        last4 = hist[-4:]
                        pws4 = [x[1] for x in last4]
                        if all(v is not None for v in pws4):
                            if (max(pws4) - min(pws4)) <= 4.0 and min(pws4[-2:]) >= min(pws4[:2]) - 1.0:
                                is_stable = True
                    if not is_stable:
                        power_settling.append(c)
                else:
                    cool_high_hist[b].clear()
                    below_warn_streak[b] += 1
                    # After any cool >=warn sample, require 2 consecutive <warn samples so a swing crossing warn
                    # (e.g. 70/50 W) cannot exit on a single low dip.
                    if saw_cool_high[b] and below_warn_streak[b] < 2:
                        power_settling.append(c)
            if not hot and not power_settling:
                break
            now_t = time.monotonic()
            rem = deadline - now_t
            if rem <= 0.0 or poll_count >= max_polls:
                break
            if hot:
                cool_power_phase_start = None
                cool_power_polls = 0
                step_s = min(5.0, rem)
                _prog(
                    f"Waiting for warm GPU(s) to cool below {idle_max_temp_c:.0f} C before idle power reading "
                    f"({rem:.0f}s remaining)..."
                )
            else:
                if cool_power_phase_start is None:
                    cool_power_phase_start = now_t
                cool_rem = (cool_power_phase_start + cool_budget_s) - now_t
                eff_rem = min(rem, cool_rem)
                if eff_rem <= 0.0 or cool_power_polls >= cool_max_polls:
                    break
                step_s = min(2.0, eff_rem)
                cool_power_polls += 1
                _prog(
                    f"Waiting for post-work GPU idle power to settle below warn threshold "
                    f"({eff_rem:.0f}s remaining)..."
                )
            time.sleep(step_s)
            poll_count += 1
            refreshed = query_nvidia_smi_fleet()
            ref_by_bdf = {c["bdf"]: c for c in refreshed if c["bdf"] in target_bdfs_set}
            missing_bdfs = [b for b in target_bdfs_order if b not in ref_by_bdf]
            if missing_bdfs:
                raise RuntimeError(
                    "Target GPU(s) disappeared from nvidia-smi during idle settle: " + ", ".join(missing_bdfs)
                )
            smi_cards = [ref_by_bdf[b] for b in target_bdfs_order]
            el_now = time.monotonic() - t_start_settle
            for c in smi_cards:
                idle_settle_samples_by_bdf[c["bdf"]].append(_sample_idle_card(c, el_now))
        idle_settle_waited_s = round(time.monotonic() - t_start_settle, 2)

    # Confirm before declaring ALARM_LEAKY_BLOCK (or clearing a borderline card that saw an ALARM sample
    # while staying >= warn_w): take a re-measure, and if still >= warn_w with < 3 cool samples (e.g.
    # --idle-settle 0 on alternating 64/58 W), take a 3rd sample so the verdict uses a 3-sample median.
    if sim is None:
        def _cool_pws_for(bdf_k: str) -> list[float]:
            out_pws: list[float] = []
            for s_rec in idle_settle_samples_by_bdf.get(bdf_k, []):
                pw_v = s_rec.get("power_w")
                tc_v = s_rec.get("temp_c")
                st_v = str(s_rec.get("status") or "")
                if (
                    pw_v is not None
                    and st_v not in ("NOT_IDLE_PSTATE", "UNKNOWN_PSTATE_NA")
                    and (tc_v is None or tc_v < max_temp_val)
                ):
                    out_pws.append(float(pw_v))
            return out_pws

        def _needs_confirm_bdfs(second_pass: bool) -> list[str]:
            need: list[str] = []
            for c_obj in smi_cards:
                bk = c_obj["bdf"]
                hist_s = idle_settle_samples_by_bdf.get(bk, [])
                if not hist_s:
                    continue
                last_s = hist_s[-1]
                last_pw = last_s.get("power_w")
                warn_w = float(last_s.get("warn_w", 60.0))
                saw_alarm = any(
                    s.get("status") == "ALARM_LEAKY_BLOCK"
                    and (s.get("temp_c") is None or float(s["temp_c"]) < max_temp_val)
                    for s in hist_s
                )
                cool_tail = _cool_pws_for(bk)
                two_below_warn = len(cool_tail) >= 2 and cool_tail[-1] < warn_w and cool_tail[-2] < warn_w
                if not second_pass:
                    if last_s.get("status") == "ALARM_LEAKY_BLOCK" or (
                        saw_alarm and not two_below_warn
                    ):
                        need.append(bk)
                else:
                    if (
                        idle_remeasured_by_bdf.get(bk)
                        and saw_alarm
                        and not two_below_warn
                        and len(cool_tail) < 3
                    ):
                        need.append(bk)
            return need

        for _pass_idx in (0, 1):
            alarm_bdfs = _needs_confirm_bdfs(second_pass=(_pass_idx == 1))
            if not alarm_bdfs:
                break
            _prog(
                "Re-measuring idle power before finalizing leakage verdict on "
                + ", ".join(alarm_bdfs)
                + "..."
            )
            time.sleep(2.0)
            refreshed_chk = query_nvidia_smi_fleet()
            ref_chk_by_bdf = {c["bdf"]: c for c in refreshed_chk if c["bdf"] in target_bdfs_set}
            missing_chk = [b for b in target_bdfs_order if b not in ref_chk_by_bdf]
            if missing_chk:
                raise RuntimeError(
                    "Target GPU(s) disappeared from nvidia-smi during idle alarm re-measure: "
                    + ", ".join(missing_chk)
                )
            el_chk = time.monotonic() - t_start_settle
            updated_cards = []
            for c in smi_cards:
                b = c["bdf"]
                if b in alarm_bdfs:
                    c_new = ref_chk_by_bdf[b]
                    idle_settle_samples_by_bdf[b].append(_sample_idle_card(c_new, el_chk))
                    idle_remeasured_by_bdf[b] = True
                    updated_cards.append(c_new)
                else:
                    updated_cards.append(c)
            smi_cards = updated_cards
            idle_settle_waited_s = round(time.monotonic() - t_start_settle, 2)

    if snapshot is not None and len(smi_cards) > 1:
        raise ValueError(
            "REFUSED: --snapshot applies one card's fuse masks and cannot be used when qualifying "
            f"{len(smi_cards)} GPUs; pass --gpu <idx> or --bdf <bdf> to target the matching card."
        )
    if remediate and len(smi_cards) > 1:
        raise ValueError(
            "REFUSED: --remediate applies one card's SW-IFF verification receipt and cannot run across "
            f"{len(smi_cards)} GPUs; pass --bdf <bdf> or --gpu <idx> to target a single card."
        )

    bdf_to_ecids: dict[str, list[str]] = {}
    ecid_to_rec: dict[str, dict[str, Any]] = {}
    ecid_to_intake: dict[str, dict[str, Any]] = {}
    ws_entries, ws_corrupt_cards = ws.list_cards_with_errors()
    all_ws_recs = [rec for _, rec in ws_entries]
    dir_to_rec: dict[str, dict[str, Any]] = {dname: rec for dname, rec in ws_entries}
    rec_paths: dict[int, str] = {id(rec): str(ws.root / "cards" / dname / "card.json") for dname, rec in ws_entries}
    ecid_to_recs: dict[str, list[dict[str, Any]]] = {}
    for _dname, rec in ws_entries:
        ecid_k = str(rec.get("ecid") or "").strip()
        if ecid_k:
            ecid_to_recs.setdefault(ecid_k, []).append(rec)
            if ecid_k not in ecid_to_rec or rec.get("expected_sm_count") is not None:
                ecid_to_rec[ecid_k] = rec
        if rec.get("last_bdf") and ecid_k:
            lst = bdf_to_ecids.setdefault(rec["last_bdf"], [])
            if ecid_k not in lst:
                lst.append(ecid_k)
        ip = rec.get("latest_intake")
        if ip and Path(ip).exists() and ecid_k:
            try:
                ecid_to_intake[ecid_k] = json.loads(Path(ip).read_text(encoding="utf-8"))
            except Exception:
                pass
    # Only allow workspace last_bdf fallback when a single unambiguous card record owns that BDF.
    bdf_to_ecid: dict[str, str] = {b: lst[0] for b, lst in bdf_to_ecids.items() if len(lst) == 1}

    # Capture dmesg Xid baseline BEFORE running SM health check so Xids triggered by SM check are caught.
    if sim is not None:
        dmesg_ok_before, dmesg_before_all = True, []
    else:
        dmesg_ok_before, dmesg_before_txt, _derr = read_dmesg_checked()
        dmesg_before_all = parse_dmesg_xids(dmesg_before_txt) if dmesg_ok_before else []

    # Run sm_health_check STRICTLY on each targeted GPU pinned via CUDA_VISIBLE_DEVICES=<UUID>
    # and ordinal 0, with mandatory BDF verification so production GPUs are never touched.
    sm_results_by_bdf: dict[str, dict[str, Any]] = {}
    if sim is None:
        _prog("Building and running per-SM silicon health check (IMC/SMEM/RegFile/FP64/FP16/BF16)...")
        for target_card in smi_cards:
            t_bdf = target_card["bdf"]
            t_uuid = str(target_card.get("uuid") or "").strip()
            if not t_uuid or t_uuid.upper() in ("N/A", "[N/A]"):
                sm_results_by_bdf[t_bdf] = {
                    "passed": False,
                    "error": f"GPU {t_bdf} missing nvidia-smi UUID; refusing unpinned CUDA execution",
                }
                continue
            try:
                sm_run = run_sm_health_check(
                    ws.root / "bin",
                    gpu_index=0,
                    iters=sm_iters,
                    cuda_visible_devices=t_uuid,
                    expected_bdf=t_bdf,
                )
            except Exception as exc:
                sm_results_by_bdf[t_bdf] = {
                    "passed": False,
                    "bdf": t_bdf,
                    "error": f"sm_health_check error: {exc}",
                }
                continue
            matched = [g for g in sm_run["gpus"] if g.get("bdf") == t_bdf]
            if matched and not sm_run.get("error"):
                sm_results_by_bdf[t_bdf] = matched[0]
            else:
                sm_results_by_bdf[t_bdf] = {
                    "passed": False,
                    "bdf": t_bdf,
                    "error": sm_run.get("error") or f"GPU {t_bdf} missing from sm_health_check output",
                    "exit_code": sm_run.get("exit_code"),
                }

    def _eval_settled_idle_leakage(
        c_obj: dict[str, Any],
        *,
        pci_dev: int | None,
        samples: list[dict[str, Any]],
        max_temp_val: float,
        sim_active: bool,
    ) -> dict[str, Any]:
        raw_pw = c_obj.get("power.draw")
        eval_pw: float | str | None = raw_pw
        med_pw_used: float | None = None
        if not sim_active and samples:
            last_s = samples[-1]
            last_pw = last_s.get("power_w")
            warn_w = float(last_s.get("warn_w", 60.0))
            cool_pws = [
                float(s["power_w"])
                for s in samples
                if s.get("power_w") is not None
                and str(s.get("status") or "") not in ("NOT_IDLE_PSTATE", "UNKNOWN_PSTATE_NA")
                and (s.get("temp_c") is None or float(s["temp_c"]) < max_temp_val)
            ]
            two_below_warn = len(cool_pws) >= 2 and cool_pws[-1] < warn_w and cool_pws[-2] < warn_w
            straddled_warn = (
                last_pw is not None
                and last_pw < warn_w
                and not two_below_warn
                and any(pw >= warn_w for pw in cool_pws[-4:])
            )
            if last_pw is not None and (last_pw >= warn_w or straddled_warn):
                if len(cool_pws) >= 2:
                    med3 = float(statistics.median(cool_pws[-3:]))
                    if len(cool_pws) >= 4 and not (
                        cool_pws[-4] > cool_pws[-3] > cool_pws[-2] > cool_pws[-1]
                    ):
                        med4 = float(statistics.median(cool_pws[-4:]))
                        med_pw_used = round(max(med3, med4), 2)
                    else:
                        med_pw_used = round(med3, 2)
                    eval_pw = med_pw_used
        res_lk = classify_idle_leakage(
            eval_pw,
            name=str(c_obj.get("name", "")),
            pci_device=pci_dev,
            pstate=str(c_obj.get("pstate", "")),
            temp_c=c_obj.get("temperature.gpu"),
        )
        if med_pw_used is not None:
            res_lk["raw_last_w"] = _try_float(raw_pw)
            res_lk["median_w"] = med_pw_used
        return res_lk

    reports: list[dict[str, Any]] = []
    n_cards = len(smi_cards)
    for c_idx, card in enumerate(smi_cards, 1):
        idx = int(card["index"])
        bdf = card["bdf"]
        t_uuid = str(card.get("uuid") or "").strip()
        pci_dev = card.get("pci_device")
        live_ecid_probe = _read_live_ecid_for_remediation(bdf)
        ws_ecid_cand = bdf_to_ecid.get(bdf)
        # Refuse stale workspace last_bdf fallback if its recorded SKU or GPU UUID disagrees with the live PCI device!
        if ws_ecid_cand and not live_ecid_probe:
            _wrec = ecid_to_rec.get(ws_ecid_cand) or {}
            _wsku = _try_int(_wrec.get("sku_id"))
            if _wsku and pci_dev and (_wsku & 0xFFFF) != (pci_dev & 0xFFFF):
                ws_ecid_cand = None
            _wuuid = str(_wrec.get("last_gpu_uuid") or _wrec.get("gpu_uuid") or "").strip()
            if _wuuid and t_uuid and _wuuid != t_uuid:
                ws_ecid_cand = None
        ecid = live_ecid_probe or ws_ecid_cand
        ecid_verified_live = bool(live_ecid_probe)
        ecid_source = (
            "live_gpcprobe"
            if (live_ecid_probe and sim is None)
            else ("live_sim" if live_ecid_probe else ("workspace_last_bdf" if ecid else "none"))
        )
        card_snap = snapshot or (ecid_to_intake.get(ecid) if ecid else None)
        ecid_expected_sms = _lookup_expected_sm_count_for_ecid(
            ws,
            ecid,
            pci_dev,
            ecid_to_rec,
            ecid_to_intake,
            bdf=bdf,
            bdf_to_ecids=bdf_to_ecids,
            ecid_verified_live=ecid_verified_live,
            all_ws_recs=all_ws_recs,
            ecid_to_recs=ecid_to_recs,
            dir_to_rec=dir_to_rec,
            ws_corrupt_cards=ws_corrupt_cards,
            rec_paths=rec_paths,
        )
        snap_expected_sms = (
            None
            if (snapshot is None or is_preburn_stock_snapshot(snapshot))
            else extract_expected_sm_count_from_snapshot(snapshot)
        )
        expected_sms = snap_expected_sms if (snap_expected_sms is not None and snap_expected_sms > 0) else ecid_expected_sms
        _prog(f"[{c_idx}/{n_cards}] {bdf}: inspecting idle power, PCIe link, and AER...", c_idx - 1, n_cards)

        dmesg_before_xids = filter_xids_for_bdf(dmesg_before_all, bdf) if dmesg_ok_before else []

        rep: dict[str, Any] = {
            "index": idx,
            "bdf": bdf,
            "uuid": t_uuid or None,
            "pci_device": f"0x{pci_dev:04X}" if isinstance(pci_dev, int) else None,
            "ecid": ecid,
            "ecid_source": ecid_source,
            "name": card["name"],
            "pstate": card.get("pstate", ""),
            "temperature_gpu_c": _try_float(card.get("temperature.gpu")),
            "memory_total_mib": _safe_int(card.get("memory.total")),
            "pcie_link": (
                f"Gen{card.get('pcie.link.gen.current', '?')} "
                f"(max Gen{card.get('pcie.link.gen.max', '?')}) "
                f"x{card.get('pcie.link.width.current', '?')}"
            ),
            "idle_leakage": _eval_settled_idle_leakage(
                card,
                pci_dev=pci_dev,
                samples=idle_settle_samples_by_bdf.get(bdf, []),
                max_temp_val=max_temp_val,
                sim_active=(sim is not None),
            ),
            "aer": check_pcie_aer(bdf),
            "sm_health": None,
            "vram_stress": None,
            "card_spec_check": None,
            "remediation_advisory": None,
            "remediation_plan": None,
        }

        if sim is not None:
            sc = sim.sim_sm_census(bdf)
            failing = [int(x) for x in sc.get("failing_smids", [])]
            cands: list[dict[str, Any]] = []
            if failing:
                scard = sim.get_card(bdf)
                lregs = scard.get("latched_regs") or {}
                if f"0x{C.OPT_REGS['gpc_disable']:06X}" in lregs:
                    g_m = int(lregs[f"0x{C.OPT_REGS['gpc_disable']:06X}"]) & 0xFF
                    t_m = [int(lregs[f"0x{C.TPC_DISABLE_REGS[i]:06X}"]) & 0xFF for i in range(8)]
                    cands = map_smids_to_candidate_tpcs(failing, g_m, t_m)
                elif card_snap is not None:
                    masks = extract_gpc_tpc_masks_from_snapshot(card_snap)
                    if masks is not None:
                        cands = map_smids_to_candidate_tpcs(failing, masks[0], masks[1])
            rep["sm_health"] = {
                "gpu_index": idx,
                "bdf": bdf,
                "name": card["name"],
                "sm_count": int(sc.get("sm_count", 0)),
                "full_coverage": True,
                "binary_pass": len(failing) == 0 and not sc.get("missing_smids"),
                "fault_count": len(failing),
                "failing_smids": failing,
                "failing_tests": ["SIM_SM_FAULT"] if failing else [],
                "records": [],
                "candidate_tpcs": cands,
                "passed": len(failing) == 0 and not sc.get("missing_smids"),
            }
        else:
            sm_rec = sm_results_by_bdf.get(bdf)
            if sm_rec is not None:
                if sm_rec.get("failing_smids") and card_snap is not None and not sm_rec.get("candidate_tpcs"):
                    masks = extract_gpc_tpc_masks_from_snapshot(card_snap)
                    if masks is not None:
                        sm_rec["candidate_tpcs"] = map_smids_to_candidate_tpcs(
                            sm_rec["failing_smids"], masks[0], masks[1]
                        )
                rep["sm_health"] = sm_rec
            else:
                rep["sm_health"] = {
                    "passed": False,
                    "error": f"GPU {bdf} missing from sm_health_check output",
                }



        if rep["sm_health"] and rep["sm_health"].get("candidate_tpcs"):
            if remediate and swiff_verified_receipt:
                live_ecid = live_ecid_probe or _read_live_ecid_for_remediation(bdf)
                if not live_ecid:
                    raise RuntimeError(
                        f"REFUSED remediation on {bdf}: cannot read live ECID from hardware (/dev/gpcprobe); "
                        "refusing to trust stale workspace last_bdf mapping."
                    )
                rep["ecid"] = live_ecid
                rep["remediation_plan"] = generate_remediation_plan_for_failing_tpcs(
                    live_ecid,
                    rep["sm_health"]["candidate_tpcs"],
                    ws,
                    swiff_verified_receipt=swiff_verified_receipt,
                    bdf=bdf,
                )
            else:
                rep["remediation_advisory"] = {
                    "status": "SWIFF_VERIFICATION_REQUIRED",
                    "candidate_tpcs": rep["sm_health"]["candidate_tpcs"],
                    "note": (
                        "Advisory %smid -> (GPC, TPC) candidates only; manual_exclude_tpcs was NOT modified. "
                        "Isolate via volatile SW-IFF + sm_health_check, then re-run with "
                        "--remediate --swiff-verified-receipt <path>."
                    ),
                }

        vram_errs = 0
        ce_errs = 0
        vram_stress_passed: bool | None = None
        vram_coverage_ok = True
        sim_xids: list[dict[str, Any]] = []
        if not skip_vram:
            _prog(
                f"[{c_idx}/{n_cards}] {bdf}: running VRAM + CE stress ({vram_passes} pass(es), frac={vram_fraction:.2f})...",
                c_idx - 1,
                n_cards,
            )
            if sim is not None:
                vr, sim_xids = sim.sim_vram_stress(bdf, vram_fraction, vram_passes)
                rep["vram_stress"] = vr
                vram_errs = _safe_int(vr.get("errors", vr.get("sm_errors")), 1)
                ce_errs = _safe_int(vr.get("ce_errors"), 0)
                vram_stress_passed = bool(vr.get("passed"))
            elif not t_uuid or t_uuid.upper() in ("N/A", "[N/A]"):
                vr = {
                    "tool": "vram_stress",
                    "bdf": bdf,
                    "passed": False,
                    "error": f"GPU {bdf} missing nvidia-smi UUID; refusing unpinned VRAM stress",
                }
                rep["vram_stress"] = vr
                vram_errs = 0
                ce_errs = 0
                vram_stress_passed = False
            else:
                vr = run_vram_stress(
                    ws.root / "bin",
                    gpu_index=0,
                    fraction=vram_fraction,
                    passes=vram_passes,
                    cuda_visible_devices=t_uuid,
                    expected_bdf=bdf,
                )
                rep["vram_stress"] = vr
                vram_errs = _safe_int(vr.get("errors", vr.get("sm_errors")), 1)
                ce_errs = _safe_int(vr.get("ce_errors"), 0)
                vram_stress_passed = bool(vr.get("passed"))

            # Verify VRAM coverage against BOTH requested fraction and an absolute >=50% floor
            # (so --vram-fraction 0.05 fails unless --allow-partial-vram is explicitly passed).
            mem_gib = float(rep["memory_total_mib"]) / 1024.0
            tested_gib = _try_float(vr.get("tested_gib"))
            if tested_gib is None and _try_int(vr.get("chunks")) is not None:
                tested_gib = float(_try_int(vr.get("chunks")) or 0) * 0.5
            abs_floor_gib = 0.0 if allow_partial_vram else (mem_gib * 0.50 if mem_gib > 0 else 0.5)
            min_required_gib = max(0.5, mem_gib * float(vram_fraction) * 0.80, abs_floor_gib) if mem_gib > 0 else 0.5
            vram_coverage_ok = (tested_gib is not None) and (tested_gib >= min_required_gib)
            rep["vram_stress"]["min_required_gib"] = round(min_required_gib, 2)
            rep["vram_stress"]["coverage_ok"] = vram_coverage_ok

        # Re-read post-stress ECC counters and remapped rows AFTER SM + VRAM stress;
        # fail closed if nvidia-smi refresh errors or the card drops off the bus.
        post_card = card
        post_refresh_ok = True
        if sim is None:
            try:
                post_cards = query_nvidia_smi_fleet()
                post_hit = next((pc for pc in post_cards if pc["bdf"] == bdf), None)
                if post_hit is not None:
                    post_card = post_hit
                else:
                    post_refresh_ok = False
            except Exception:
                post_refresh_ok = False
        remapped_status = query_remapped_rows_status()
        remapped = remapped_status["rows"]
        remapped_available = bool(remapped_status["available"])

        if sim is not None:
            dmesg_available = True
            new_xids = filter_xids_for_bdf(sim_xids, bdf)
        else:
            dmesg_ok_after, dmesg_after_txt, _derr2 = read_dmesg_checked()
            dmesg_available = dmesg_ok_before and dmesg_ok_after
            if dmesg_available:
                after_xids = filter_xids_for_bdf(parse_dmesg_xids(dmesg_after_txt), bdf)
                new_xids = diff_new_dmesg_xids(dmesg_before_xids, after_xids)
            else:
                new_xids = []

        ecc_mode = str(post_card.get("ecc.mode.current", "N/A"))
        dram_sbe_raw = _try_int(post_card.get("ecc.errors.corrected.volatile.dram"))
        dram_dbe_raw = _try_int(post_card.get("ecc.errors.uncorrected.volatile.dram"))
        sram_sbe_raw = _try_int(post_card.get("ecc.errors.corrected.volatile.sram"))
        sram_dbe_raw = _try_int(post_card.get("ecc.errors.uncorrected.volatile.sram"))
        ecc_counters_readable = all(v is not None for v in (dram_sbe_raw, dram_dbe_raw, sram_sbe_raw, sram_dbe_raw))
        expect_ecc = pci_dev in NATIVE_A100_PCI_DEVICES if isinstance(pci_dev, int) else False

        rm = remapped.get(bdf)
        rm_present = _remapped_row_valid(rm)
        rm_dict = rm or {}
        rep["vram_health"] = classify_vram_health(
            vram_errors=vram_errs,
            ce_errors=ce_errs,
            ecc_dram_dbe=dram_dbe_raw or 0,
            ecc_sram_dbe=sram_dbe_raw or 0,
            ecc_dram_sbe=dram_sbe_raw or 0,
            remapped_failure=str(rm_dict.get("failure", "")).lower() in ("yes", "1", "true"),
            remapped_pending=str(rm_dict.get("pending", "")).lower() in ("yes", "1", "true"),
            new_xids=new_xids,
            vram_stress_ran=(not skip_vram),
            vram_stress_passed=vram_stress_passed,
            vram_coverage_ok=vram_coverage_ok,
            dmesg_available=dmesg_available,
            remapped_available=remapped_available,
            remapped_card_present=rm_present,
            ecc_mode=ecc_mode,
            expect_ecc=expect_ecc,
            ecc_counters_readable=ecc_counters_readable,
            post_refresh_ok=post_refresh_ok,
            allow_ecc_disabled=allow_ecc_disabled,
        )
        rep["ecc"] = {
            "mode": ecc_mode,
            "counters_readable": ecc_counters_readable,
            "dram_sbe_volatile": dram_sbe_raw,
            "dram_dbe_volatile": dram_dbe_raw,
            "sram_sbe_volatile": sram_sbe_raw,
            "sram_dbe_volatile": sram_dbe_raw,
            "remapped_available": remapped_available,
            "remapped_card_present": rm_present,
            "remapped": rm_dict,
            "dmesg_available": dmesg_available,
            "new_xids": new_xids,
        }

        # Refuse VERIFIED whenever a pending or corrupt cold-boot verification gate exists (even if ECID is unresolved or unverified).
        pending_cv_gate, pending_cv_reason = _find_pending_cold_verify_for_card(
            ecid,
            bdf,
            ecid_to_rec,
            bdf_to_ecids,
            ecid_verified_live=ecid_verified_live,
            all_ws_recs=all_ws_recs,
            ecid_to_recs=ecid_to_recs,
            dir_to_rec=dir_to_rec,
            ws_corrupt_cards=ws_corrupt_cards,
            state_dir=ws.root,
            rec_paths=rec_paths,
        )
        rep["pending_cold_verify"] = pending_cv_gate

        # Evaluate expected SM count, memory size, and observed pre/post-stress PCIe link gen/width
        rep["card_spec_check"] = evaluate_expected_card_specs(
            card,
            rep["sm_health"],
            snapshot,
            pci_dev,
            expected_sm_count=expected_sms,
            post_card=post_card,
            aer=rep["aer"],
            allow_unverified_sm_count=(allow_unverified_sm_count or (pending_cv_gate is not None)),
            min_pcie_gen=int(min_pcie_gen),
            min_pcie_width=int(min_pcie_width),
        )
        cold_verify_ok = True
        if pending_cv_gate is not None:
            cold_verify_ok = False
            reason_txt = pending_cv_reason or (
                f"pending cold-boot verification owed for ECID {ecid or bdf} "
                "(run verify-cold on a fresh cold boot before qualifying)"
            )
            rep["card_spec_check"].setdefault("failures", []).append(reason_txt)
            rep["card_spec_check"].setdefault("issues", []).append(reason_txt)
            rep["card_spec_check"]["passed"] = False
        rep["idle_leakage"]["settle_waited_s"] = idle_settle_waited_s
        rep["idle_leakage"]["settle_samples"] = idle_settle_samples_by_bdf.get(bdf, [])
        rep["idle_leakage"]["remeasured"] = bool(idle_remeasured_by_bdf.get(bdf, False))

        sm_ok = bool(rep["sm_health"] and rep["sm_health"].get("passed"))
        vram_ok = bool(rep["vram_health"]["passed"])
        leak_ok = bool(rep["idle_leakage"]["passed"])
        aer_ok = bool(rep["aer"].get("aer_readable")) and not bool(rep["aer"].get("has_uncorrectable_aer", False))
        spec_ok = bool(rep["card_spec_check"]["passed"])
        rep["passed"] = sm_ok and vram_ok and leak_ok and aer_ok and spec_ok and cold_verify_ok
        can_persist_qual = bool(
            ecid
            and ecid in ecid_to_rec
            and (
                ecid_verified_live
                or (len(bdf_to_ecids.get(bdf) or []) == 1 and pending_cv_gate is None)
            )
        )
        if can_persist_qual:
            try:
                _u_rec = ws.load_card(ecid)
                _changed = False
                if ecid_verified_live and t_uuid and _u_rec.get("last_gpu_uuid") != t_uuid:
                    _u_rec["last_gpu_uuid"] = t_uuid
                    _changed = True
                if not skip_vram:
                    _u_rec["last_qualify_utc"] = utc_now()
                    _u_rec["last_qualify_passed"] = bool(rep["passed"])
                    if rep["passed"]:
                        _u_rec["qualified_pass"] = True
                        _u_rec["stage"] = "QUALIFIED_READY"
                    else:
                        _u_rec["qualified_pass"] = False
                    _changed = True
                if _changed:
                    ws.save_card(ecid, _u_rec)
            except Exception:
                pass
        reports.append(rep)

    summary = {
        "utc": utc_now(),
        "idle_settle_waited_s": idle_settle_waited_s,
        "min_pcie_gen": int(min_pcie_gen),
        "min_pcie_width": int(min_pcie_width),
        "allow_ecc_disabled": bool(allow_ecc_disabled),
        "total_cards": len(reports),
        "passed_cards": sum(1 for r in reports if r["passed"]),
        "failed_cards": sum(1 for r in reports if not r["passed"]),
        "all_passed": bool(reports) and all(r["passed"] for r in reports),
        "cards": reports,
    }
    _q_stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    out_path = ws.root / "qualify" / f"qualify_{_q_stamp}_{secrets.token_hex(3)}.json"
    atomic_write_json(out_path, summary)
    summary["report_path"] = str(out_path)
    return summary
