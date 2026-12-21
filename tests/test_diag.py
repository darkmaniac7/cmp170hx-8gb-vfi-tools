"""Comprehensive unit, E2E subprocess, multi-GPU, remediation, and Stage 7 [D] tests for tools/diag & cimp diag."""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock
import zlib

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"
for _p in (str(TOOLS), str(TOOLS / "cimp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ten_gb import bar0 as B  # noqa: E402
from ten_gb import constants as C  # noqa: E402
from ten_gb import inforom as IF  # noqa: E402
from ten_gb import probe48g as P48  # noqa: E402
from ten_gb import qualify as Q  # noqa: E402
from ten_gb import state as ST  # noqa: E402
import cimp_diag  # noqa: E402
import cimp_ui  # noqa: E402
_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)


SMI_FIELDS = [
    "index", "uuid", "pci.bus_id", "pci.device_id", "name", "pstate", "memory.total", "ecc.mode.current",
    "ecc.errors.corrected.volatile.dram", "ecc.errors.uncorrected.volatile.dram",
    "ecc.errors.corrected.volatile.sram", "ecc.errors.uncorrected.volatile.sram",
    "ecc.errors.corrected.aggregate.dram", "ecc.errors.uncorrected.aggregate.dram",
    "pcie.link.gen.current", "pcie.link.gen.max", "pcie.link.width.current", "pcie.link.width.max",
    "power.draw", "power.limit", "power.min_limit", "power.max_limit",
    "temperature.gpu", "clocks.current.sm", "clocks.current.memory",
]


def _smi_row(
    idx: int,
    bus: str,
    name: str = "NVIDIA A100 80GB PCIe",
    mem: int = 81920,
    power: str = "48.0",
    temp: str = "42",
    dev: str = "0x20B510DE",
    pstate: str = "P8",
    ecc: str = "Enabled",
    dsbe: str = "0",
    ddbe: str = "0",
    ssbe: str = "0",
    sdbe: str = "0",
    gen: str = "4",
    width: str = "16",
    uuid: str | None = None,
    gen_max: str | None = None,
    width_max: str | None = None,
) -> str:
    u = uuid if uuid is not None else f"GPU-TEST0000-0000-0000-0000-{idx:012d}"
    vals = {
        "index": str(idx), "uuid": u, "pci.bus_id": bus, "pci.device_id": dev, "name": name, "pstate": pstate,
        "memory.total": str(mem), "ecc.mode.current": ecc,
        "ecc.errors.corrected.volatile.dram": dsbe, "ecc.errors.uncorrected.volatile.dram": ddbe,
        "ecc.errors.corrected.volatile.sram": ssbe, "ecc.errors.uncorrected.volatile.sram": sdbe,
        "ecc.errors.corrected.aggregate.dram": dsbe, "ecc.errors.uncorrected.aggregate.dram": ddbe,
        "pcie.link.gen.current": gen, "pcie.link.gen.max": gen if gen_max is None else gen_max,
        "pcie.link.width.current": width, "pcie.link.width.max": width if width_max is None else width_max,
        "power.draw": power, "power.limit": "300.00", "power.min_limit": "150.00", "power.max_limit": "300.00",
        "temperature.gpu": temp, "clocks.current.sm": "210", "clocks.current.memory": "1512",
    }
    return ", ".join(vals[f] for f in SMI_FIELDS)


def _sm_gpu_obj(
    gpu: int = 0,
    bdf: str = "0000:41:00.0",
    sms: int = 108,
    faults: int = 0,
    records: list | None = None,
    passed: bool = True,
    cov_override: dict | None = None,
    cuda_error: str | None = None,
) -> dict:
    cov = {
        "imc_sms": sms, "cbank_sms": sms, "compute_sms": sms,
        "imc_subps": sms * 4, "cbank_subps": sms * 4, "compute_subps": sms * 4,
        "expected_subps": sms * 4,
    }
    if cov_override:
        cov.update(cov_override)
    obj = {
        "gpu": gpu,
        "bdf": bdf,
        "name": "NVIDIA A100 80GB PCIe",
        "sms": sms,
        "coverage": cov,
        "faults": faults,
        "records": [] if records is None else records,
        "pass": passed,
    }
    if cuda_error is not None:
        obj["cuda_error"] = cuda_error
    return obj


LSPCI_OK = (
    "41:00.0 3D controller: NVIDIA Corporation Device 20b5 (rev a1)\n"
    "\tLnkSta:\tSpeed 16GT/s, Width x16\n"
    "\tUESta:\tDLP- SDES- TLP- FCP- CmpltTO-\n"
    "\tCESta:\tRxErr- BadTLP-\n"
)

LSPCI_UE = (
    "41:00.0 3D controller: NVIDIA Corporation Device 20b5 (rev a1)\n"
    "\tLnkSta:\tSpeed 16GT/s, Width x16\n"
    "\tUESta:\tDLP+ SDES- TLP- FCP- CmpltTO-\n"
    "\tCESta:\tRxErr- BadTLP-\n"
)


class _Proc:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestSmVramAndVerdictGates(unittest.TestCase):
    """Cover every SM, VRAM, Idle, AER, and VRAM-health check in tools/ten_gb/qualify.py."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_summarize_sm_health_gpu_all_fail_modes(self) -> None:
        self.assertTrue(Q.summarize_sm_health_gpu(_sm_gpu_obj())["passed"])
        # Non-zero faults fails even when pass=True and records=[]
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(faults=1, records=[], passed=True))["passed"])
        # Non-empty records fails even when faults=0 and pass=True
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(faults=0, records=[{"sm": 3, "test": "BF16"}], passed=True))["passed"])
        # Binary pass=False fails even when faults=0 and full coverage
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(faults=0, records=[], passed=False))["passed"])
        # Partial SM coverage fails
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(cov_override={"compute_sms": 107}))["passed"])
        # Partial subpartition coverage fails
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(cov_override={"cbank_subps": 431}))["passed"])
        # cuda_error fails
        self.assertFalse(Q.summarize_sm_health_gpu(_sm_gpu_obj(cuda_error="illegal memory access"))["passed"])
        # List-typed faults rejected
        bad_list = _sm_gpu_obj()
        bad_list["faults"] = []
        self.assertFalse(Q.summarize_sm_health_gpu(bad_list)["passed"])

    def test_run_sm_health_check_and_vram_stress_end_to_end_real_exec(self) -> None:
        bdir = self.root / "bin"
        bdir.mkdir()
        sm_bin = bdir / "sm_health_check"
        vs_bin = bdir / "vram_stress"

        # 1. sm_health_check: rc=0 clean passes, env has CUDA_DEVICE_ORDER=PCI_BUS_ID
        good_json = json.dumps({"iters": 3, "self_test": False, "gpus": [_sm_gpu_obj()]})
        sm_bin.write_text(
            f"#!/bin/sh\nif [ \"$CUDA_DEVICE_ORDER\" != \"PCI_BUS_ID\" ]; then exit 99; fi\nprintf '%s\\n' '{good_json}'\nexit 0\n",
            encoding="utf-8",
        )
        sm_bin.chmod(0o755)
        with mock.patch.object(Q, "compile_cuda_tool", return_value=sm_bin):
            res_ok = Q.run_sm_health_check(bdir, gpu_index=0, iters=3)
            self.assertTrue(res_ok["passed"])
            self.assertTrue(res_ok["gpus"][0]["passed"])

            # Crash (rc=2 or rc=139/SIGSEGV) AFTER printing valid passing JSON MUST FAIL!
            for bad_rc in (2, 139):
                sm_bin.write_text(f"#!/bin/sh\nprintf '%s\\n' '{good_json}'\nexit {bad_rc}\n", encoding="utf-8")
                res_crash = Q.run_sm_health_check(bdir, gpu_index=0, iters=3)
                self.assertFalse(res_crash["passed"])
                self.assertFalse(res_crash["gpus"][0]["passed"])

            # Empty stdout fails
            sm_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            self.assertFalse(Q.run_sm_health_check(bdir, gpu_index=0, iters=3)["passed"])

        # 2. vram_stress: exact argv <gpu> <frac> <passes>, rc!=0 / passed=False / ce_errors / sm_errors / missing keys all fail!
        with mock.patch.object(Q, "compile_cuda_tool", return_value=vs_bin):
            # Fraction > 0.98 rejected before exec
            with self.assertRaises(ValueError):
                Q.run_vram_stress(bdir, gpu_index=0, fraction=0.99, passes=2)

            vs_bin.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" != \"1\" ] || [ \"$2\" != \"0.94\" ] || [ \"$3\" != \"2\" ]; then exit 88; fi\n"
                "echo '{\"gpu\":1,\"chunks\":150,\"tested_gib\":75.0,\"errors\":0,\"sm_errors\":0,\"ce_errors\":0,\"passed\":true}'\n"
                "exit 0\n",
                encoding="utf-8",
            )
            vs_bin.chmod(0o755)
            self.assertTrue(Q.run_vram_stress(bdir, gpu_index=1, fraction=0.94, passes=2)["passed"])

            for bad_payload, rc in (
                ('{"chunks":150,"tested_gib":75.0,"errors":0,"sm_errors":0,"ce_errors":0,"passed":true}', 1),
                ('{"chunks":150,"tested_gib":75.0,"errors":0,"sm_errors":0,"ce_errors":0,"passed":false}', 0),
                ('{"chunks":150,"tested_gib":75.0,"errors":0,"sm_errors":0,"ce_errors":2,"passed":true}', 0),
                ('{"chunks":150,"tested_gib":75.0,"errors":0,"sm_errors":4,"ce_errors":0,"passed":true}', 0),
                ('{"chunks":150,"tested_gib":75.0,"passed":true}', 0),
            ):
                vs_bin.write_text(f"#!/bin/sh\necho '{bad_payload}'\nexit {rc}\n", encoding="utf-8")
                self.assertFalse(Q.run_vram_stress(bdir, gpu_index=1, fraction=0.94, passes=2)["passed"])

    def test_classify_vram_health_and_idle_leakage_all_gates(self) -> None:
        base = dict(
            vram_errors=0, ce_errors=0, ecc_dram_dbe=0, ecc_sram_dbe=0, ecc_dram_sbe=0,
            remapped_failure=False, remapped_pending=False, new_xids=[],
            vram_stress_ran=True, vram_stress_passed=True, vram_coverage_ok=True,
            dmesg_available=True, remapped_available=True, remapped_card_present=True,
            ecc_mode="Enabled", expect_ecc=True, ecc_counters_readable=True,
        )
        self.assertEqual(Q.classify_vram_health(**base)["status"], "PASS")
        # Skipped VRAM stress -> SKIPPED (NOT PASS!)
        self.assertEqual(Q.classify_vram_health(**{**base, "vram_stress_ran": False})["status"], "SKIPPED")
        # SBE note is NOT plain PASS
        self.assertEqual(Q.classify_vram_health(**{**base, "ecc_dram_sbe": 5})["status"], "PASS_WITH_SBE_NOTE")
        # Xid 63 alone -> REBOOT_FOR_ROW_REMAP (passed=False)
        r63 = Q.classify_vram_health(**{**base, "new_xids": [{"xid": 63}]})
        self.assertEqual(r63["status"], "REBOOT_FOR_ROW_REMAP")
        self.assertFalse(r63["passed"])
        # Hard failure triggers (every single one must fail!)
        for key, val in (
            ("vram_stress_passed", False),
            ("vram_coverage_ok", False),
            ("vram_errors", 1),
            ("ce_errors", 1),
            ("ecc_dram_dbe", 1),
            ("ecc_sram_dbe", 1),
            ("remapped_failure", True),
            ("dmesg_available", False),
            ("remapped_available", False),
            ("remapped_card_present", False),
            ("ecc_mode", "N/A"),
            ("ecc_counters_readable", False),
            ("new_xids", [{"xid": 48}]),
            ("new_xids", [{"xid": 79}]),
            ("new_xids", [{"xid": 119}]),
            ("new_xids", [{"xid": 13}]),
            ("new_xids", [{"xid": 31}]),
            ("new_xids", [{"xid": 43}]),
        ):
            res = Q.classify_vram_health(**{**base, key: val})
            self.assertFalse(res["passed"], f"{key}={val!r} must FAIL")

        # Idle leakage: P8 clean passes; NOT_IDLE_PSTATE (P0) FAILS; NaN/0/N/A FAILS; >=75W FAILS!
        self.assertTrue(Q.classify_idle_leakage("48.0", pci_device=0x20B5, pstate="P8", temp_c="45")["passed"])
        self.assertEqual(Q.classify_idle_leakage("65.0", pci_device=0x20B5, pstate="P8")["status"], "WARN_ELEVATED_IDLE")
        for bad_pw, ps, dev in (
            ("N/A", "P8", 0x20B5),
            ("nan", "P8", 0x20B5),
            ("inf", "P8", 0x20B5),
            ("0.0", "P8", 0x20B5),
            ("115.0", "P0", 0x20B5),  # freshly flashed A100 idling at P0 MUST FAIL!
            ("200.0", "P0", 0x20F1),
            ("75.0", "P8", 0x2082),
            ("75.0", "P8", 0x20F1),
            ("75.0", "P8", 0x20B5),
        ):
            lk = Q.classify_idle_leakage(bad_pw, pci_device=dev, pstate=ps, temp_c="65")
            self.assertFalse(lk["passed"], f"idle({bad_pw}, {ps}, 0x{dev:04X}) must FAIL")

    def test_dmesg_xid_per_bdf_and_ring_buffer_wrap(self) -> None:
        # Ring-buffer wrap WITH timestamps: 3 old Xid 63 rotate out, 1 new Xid 48 arrives at higher ts -> CAUGHT!
        before_txt = (
            "[   10.100000] NVRM: Xid (PCI:0000:41:00): 63, pid=1, Row remapping\n"
            "[   11.200000] NVRM: Xid (PCI:0000:41:00): 63, pid=1, Row remapping\n"
            "[   12.300000] NVRM: Xid (PCI:0000:41:00): 63, pid=1, Row remapping\n"
        )
        after_txt = (
            "[   15.400000] NVRM: Xid (PCI:0000:41:00): 48, pid=99, DBE\n"
            "[   16.500000] NVRM: Xid (PCI:0000:c1:00): 79, pid=99, Other GPU fell off bus\n"
        )
        b_41 = Q.filter_xids_for_bdf(Q.parse_dmesg_xids(before_txt), "0000:41:00.0")
        a_41 = Q.filter_xids_for_bdf(Q.parse_dmesg_xids(after_txt), "0000:41:00.0")
        new_41 = Q.diff_new_dmesg_xids(b_41, a_41)
        self.assertEqual([x["xid"] for x in new_41], [48])
        # Foreign GPU c1 Xid 79 must NOT contaminate 41:00.0!
        self.assertNotIn(79, [x["xid"] for x in new_41])

        # Ring-buffer wrap WITHOUT timestamps (multiset diff still catches new Xid 48!)
        b_notime = Q.parse_dmesg_xids("NVRM: Xid (PCI:0000:41:00): 63, old\n" * 3)
        a_notime = Q.parse_dmesg_xids("NVRM: Xid (PCI:0000:41:00): 48, new_dbe\n")
        self.assertEqual([x["xid"] for x in Q.diff_new_dmesg_xids(b_notime, a_notime)], [48])


class TestQualifyFleetMultiGpuRemediationAndStage7(unittest.TestCase):
    """Test qualify_fleet E2E, multi-GPU isolation, post-stress ECC, remediation, PRAMIN, Blackbox, and Stage 7 [D]."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def _run_qualify_with_fake_host(
        self,
        *,
        smi_pre: list[str],
        smi_post: list[str] | None = None,
        sm_by_gpu: dict[int, dict],
        vram_json: str | None = None,
        dmesg_seq: list[str] | None = None,
        remapped_out: str = "00000000:41:00.0, 0, 0, No, No\n",
        lspci_out: str = LSPCI_OK,
        qualify_kwargs: dict | None = None,
        smi_post_error: bool = False,
        ws_override: ST.FleetWorkspace | None = None,
        envs_out: list[dict[str, str]] | None = None,
    ) -> tuple[dict, list[list[str]]]:
        ws = ws_override or ST.FleetWorkspace.open(self.root / f"ws_{id(smi_pre)}_{len(sm_by_gpu)}")
        calls: list[list[str]] = []
        smi_calls = [smi_pre] + ([smi_post] if smi_post is not None else [smi_pre])
        smi_idx_called = {"n": 0}
        dm_seq = list(dmesg_seq or ["", ""])

        # Build UUID -> (nvidia-smi idx, normalized bdf) map from smi_pre so UUID-pinned ordinal-0 calls resolve cleanly
        uuid_to_meta: dict[str, tuple[int, str]] = {}
        for row_s in smi_pre:
            parts = [p.strip() for p in row_s.split(",")]
            if len(parts) >= 3:
                try:
                    uuid_to_meta[parts[1]] = (int(parts[0]), B.normalize_bdf(parts[2]))
                except Exception:
                    pass

        def _fake_subproc(argv, **kw):
            calls.append([str(a) for a in argv])
            env_passed = kw.get("env") or {}
            if envs_out is not None:
                envs_out.append(dict(env_passed))
            a0 = os.path.basename(str(argv[0]))
            if a0 == "nvidia-smi":
                if any(str(x).startswith("--query-remapped-rows") for x in argv):
                    return _Proc(remapped_out, "", 0)
                smi_idx_called["n"] += 1
                if smi_post_error and smi_idx_called["n"] >= 2:
                    return _Proc("", "nvidia-smi lost GPU", 1)
                rows = smi_calls.pop(0) if len(smi_calls) > 1 else smi_calls[0]
                return _Proc("\n".join(rows) + "\n", "", 0)
            if a0 == "dmesg":
                txt_d = dm_seq.pop(0) if len(dm_seq) > 1 else dm_seq[0]
                return _Proc(txt_d, "", 0)
            if a0 == "lspci":
                return _Proc(lspci_out, "", 0)
            if a0 == "sm_health_check":
                vis = env_passed.get("CUDA_VISIBLE_DEVICES", "")
                if vis in uuid_to_meta:
                    orig_idx, _b = uuid_to_meta[vis]
                    grec = sm_by_gpu.get(orig_idx)
                    return _Proc(json.dumps({"iters": 3, "self_test": False, "gpus": [grec] if grec else []}), "", 0)
                if "--gpu" in argv:
                    gidx = int(argv[argv.index("--gpu") + 1])
                    grec = sm_by_gpu.get(gidx)
                    return _Proc(json.dumps({"iters": 3, "self_test": False, "gpus": [grec] if grec else []}), "", 0)
                return _Proc(json.dumps({"iters": 3, "self_test": False, "gpus": list(sm_by_gpu.values())}), "", 0)
            if a0 == "vram_stress":
                if vram_json is not None:
                    return _Proc(vram_json, "", 0)
                vis = env_passed.get("CUDA_VISIBLE_DEVICES", "")
                vbdf = uuid_to_meta[vis][1] if vis in uuid_to_meta else "0000:41:00.0"
                return _Proc(
                    json.dumps({"bdf": vbdf, "chunks": 150, "tested_gib": 75.0, "errors": 0, "sm_errors": 0, "ce_errors": 0, "passed": True}),
                    "",
                    0,
                )
            return _Proc("", f"unexpected {argv}", 1)

        with mock.patch.object(Q.subprocess, "run", side_effect=_fake_subproc), \
             mock.patch.object(Q, "compile_cuda_tool", side_effect=lambda name, bdir: bdir / name), \
             mock.patch.object(Q.shutil, "which", return_value="/usr/bin/lspci"):
            res = Q.qualify_fleet(ws, **(qualify_kwargs or {}))
        return res, calls

    def test_qualify_dmesg_before_sm_multigpu_isolation_post_stress_ecc_coverage_and_specs(self) -> None:
        # 1. Xid 79 emitted DURING sm_health_check MUST be caught (dmesg baseline taken BEFORE sm_health_check!)
        res_xid, calls = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            dmesg_seq=[
                "[   10.000000] boot clean\n",
                "[   10.000000] boot clean\n[   20.000000] NVRM: Xid (PCI:0000:41:00): 79, GPU fell off bus\n",
            ],
        )
        self.assertFalse(res_xid["all_passed"])
        # Verify call order: dmesg BEFORE sm_health_check!
        a0s = [os.path.basename(c[0]) for c in calls]
        self.assertLess(a0s.index("dmesg"), a0s.index("sm_health_check"))

        # 2. Multi-GPU isolation: --gpu 2 on [RTX(0), A100(1), A100(2)] runs sm_health_check --gpu 2 ONLY (never --all!)
        res_mg, calls_mg = self._run_qualify_with_fake_host(
            smi_pre=[
                _smi_row(0, "00000000:01:00.0", name="RTX 2000 Ada", dev="0x28B810DE", mem=16384),
                _smi_row(1, "00000000:41:00.0"),
                _smi_row(2, "00000000:c1:00.0"),
            ],
            sm_by_gpu={2: _sm_gpu_obj(2, "0000:c1:00.0")},
            remapped_out="00000000:c1:00.0, 0, 0, No, No\n",
            qualify_kwargs={"gpu_index": 2, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_mg["all_passed"])
        sm_calls = [c for c in calls_mg if os.path.basename(c[0]) == "sm_health_check"]
        self.assertEqual(len(sm_calls), 1)
        self.assertIn("--gpu", sm_calls[0])
        self.assertNotIn("--all", sm_calls[0])

        # 3. Post-stress ECC refresh catches DBE appearing AFTER stress!
        res_dbe, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", ddbe="0")],
            smi_post=[_smi_row(0, "00000000:41:00.0", ddbe="2")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
        )
        self.assertFalse(res_dbe["all_passed"])
        self.assertIn("dram_dbe=2", res_dbe["cards"][0]["vram_health"]["reasons"])

        # 4. Insufficient VRAM coverage (1x 512 MiB chunk on 80 GiB card) FAILS!
        res_cov, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", mem=81920)],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            vram_json='{"bdf":"0000:41:00.0","chunks":1,"tested_gib":0.5,"errors":0,"sm_errors":0,"ce_errors":0,"passed":true}',
        )
        self.assertFalse(res_cov["all_passed"])
        self.assertIn("insufficient_vram_coverage", res_cov["cards"][0]["vram_health"]["reasons"])

        # 5. Missing / [N/A] remapped rows FAILS!
        for bad_rm in ("", "00000000:41:00.0, [N/A], [N/A], [N/A], [N/A]\n"):
            res_rm, _ = self._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0")],
                sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
                remapped_out=bad_rm,
            )
            self.assertFalse(res_rm["all_passed"])
            self.assertIn("remapped_rows_missing_or_na", res_rm["cards"][0]["vram_health"]["reasons"])

        # 6. Gen1 x1 link fails expected-card spec check!
        res_gen1, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", gen="1", width="1")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
        )
        self.assertFalse(res_gen1["all_passed"])
        self.assertFalse(res_gen1["cards"][0]["card_spec_check"]["passed"])

        # 7. Uncorrectable AER fails!
        res_aer, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            lspci_out=LSPCI_UE,
        )
        self.assertFalse(res_aer["all_passed"])

        # 8. Missing SM record fails; swapped CUDA ordinal passes CUDA ordinal (not nvidia-smi idx) to vram_stress!
        res_miss, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={},
        )
        self.assertFalse(res_miss["all_passed"])

        envs_swap: list[dict[str, str]] = []
        with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "0,2"}):
            res_swap, calls_swap = self._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0", uuid="GPU-TARGET-41")],
                sm_by_gpu={0: _sm_gpu_obj(gpu=0, bdf="0000:41:00.0")},
                envs_out=envs_swap,
                qualify_kwargs={"target_bdf": "0000:41:00.0", "allow_unverified_sm_count": True},
            )
        self.assertTrue(res_swap["all_passed"])
        vs_calls = [c for c in calls_swap if os.path.basename(c[0]) == "vram_stress"]
        self.assertEqual(vs_calls[0][1], "0")
        # Caller's CUDA_VISIBLE_DEVICES=0,2 MUST be overwritten with target GPU UUID!
        cuda_envs = [e for e in envs_swap if e.get("CUDA_DEVICE_ORDER") == "PCI_BUS_ID"]
        self.assertGreaterEqual(len(cuda_envs), 2)
        for e in cuda_envs:
            self.assertEqual(e.get("CUDA_VISIBLE_DEVICES"), "GPU-TARGET-41")

    def test_8gb_vfi_snap_per_gpc_extraction_and_strict_tpc_only_remediation(self) -> None:
        # 1. Real 8 GB vfi_snap.py per_gpc dict-of-8-element-lists extracts masks & exact SM count!
        snap_8g_real = {
            "regs": {"GPC_STATUS": "0x00"},
            "per_gpc": {
                "tpc_status": ["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"],
                "tpc_disable": ["0x00"] * 8,
            },
            "sm_status_now": 128,
        }
        self.assertEqual(Q.extract_gpc_tpc_masks_from_snapshot(snap_8g_real), (0, [0] * 8))
        self.assertEqual(Q.extract_expected_sm_count_from_snapshot(snap_8g_real), 128)
        # Legacy list-of-dicts shape also still works
        snap_8g = {
            "regs": {"GPC_STATUS": "0x00"},
            "per_gpc": [{"tpc_status": "0x00"} for _ in range(8)],
        }
        masks = Q.extract_gpc_tpc_masks_from_snapshot(snap_8g)
        self.assertEqual(masks, (0, [0] * 8))

        # 2. Remediation receipt validation rejects bool/float [true, 1.9], unrelated TPCs, bad flags
        cands = [{"smid": 12, "candidate_gpc": 3, "candidate_tpc": 2}]
        def _write_r(name: str, obj: dict) -> Path:
            p = self.root / f"{name}.json"
            p.write_text(json.dumps(obj), encoding="utf-8")
            return p

        good_r = {
            "ecid": "ECID-TEST-1",
            "bdf": "0000:ee:1f.7",
            "swiff_verified": True,
            "post_swiff_sm_health_passed": True,
            "post_swiff_faults": 0,
            "verified_exclude_tpcs": [[3, 2]],
        }
        self.assertEqual(
            Q.validate_swiff_remediation_receipt(_write_r("ok", good_r), expected_ecid="ECID-TEST-1", failing_candidates=cands),
            [(3, 2)],
        )
        for bad_name, patch in (
            ("bool_float", {"verified_exclude_tpcs": [[True, 1.9]]}),
            ("unrelated_tpc", {"verified_exclude_tpcs": [[5, 5]]}),
            ("wrong_ecid", {"ecid": "ECID-OTHER"}),
            ("not_swiff", {"swiff_verified": False}),
            ("post_fail", {"post_swiff_sm_health_passed": False}),
        ):
            with self.assertRaises(ValueError, msg=f"{bad_name} must be rejected"):
                Q.validate_swiff_remediation_receipt(
                    _write_r(bad_name, {**good_r, **patch}),
                    expected_ecid="ECID-TEST-1",
                    failing_candidates=cands,
                )

        # 3. Failed plan does NOT persist manual_exclude_tpcs; valid plan emits ONLY 1-2 TPC-only FF rows!
        from test_ten_gb import FakeHardwareController
        from ten_gb import intake as IN
        hw = FakeHardwareController(devida=0x2082, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_rem")
        snap = IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())
        ecid = snap["ecid"]
        rcpt_p = _write_r("rem_ok", {**good_r, "ecid": ecid})

        with mock.patch("ten_gb.burn.create_combined_plan", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                Q.generate_remediation_plan_for_failing_tpcs(ecid, cands, ws, swiff_verified_receipt=rcpt_p)
        # manual_exclude_tpcs MUST remain empty after failed plan!
        self.assertEqual(ws.load_card(ecid).get("manual_exclude_tpcs"), [])

        # Successful remediation produces a TRUE TPC-only plan (<= 2 FF rows, 0 columns, no PCIe/DEVID!)
        rem = Q.generate_remediation_plan_for_failing_tpcs(ecid, cands, ws, swiff_verified_receipt=rcpt_p)
        self.assertIsNotNone(rem)
        self.assertLessEqual(rem["ff_records"], 2)
        self.assertEqual(rem["column_ops"], 0)
        self.assertEqual(ws.load_card(ecid).get("manual_exclude_tpcs"), [[3, 2]])

    def test_pramin_guards_and_blackbox_synthetic_serial_scrub(self) -> None:
        # 1. PRAMIN refuses out-of-range sweep_mib, bound driver, non-GA100 BOOT0, and non-zero rc
        with self.assertRaises(ValueError):
            P48.run_pramin_standalone("0000:ee:1f.7", sweep_mib=1024)
        with self.assertRaises(SystemExit):
            cimp_diag.main(["pramin", "--bdf", "0000:ee:1f.7", "--sweep-mib", "1024"])

        class _NonGa100Bank:
            def __init__(self, bdf, allow_writes=False):
                pass
            def rd(self, off):
                return 0x160000A1
            def close(self):
                pass

        with mock.patch.object(P48, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(P48, "FuseBank", _NonGa100Bank):
            with self.assertRaises(B.HardwareError):
                P48.run_pramin_standalone("0000:ee:1f.7", sweep_mib=64, build_dir=self.root / "bin")

        # Non-zero rc fails even when stdout JSON reports bad_words=0
        class _OkGa100Bank:
            def __init__(self, bdf, allow_writes=False):
                pass
            def rd(self, off):
                return 0x170000A1
            def close(self):
                pass

        with mock.patch.object(P48, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(P48, "FuseBank", _OkGa100Bank), \
             mock.patch.object(P48, "compile_pramin_probe", return_value=Path("/bin/false")), \
             mock.patch.object(P48.subprocess, "run", return_value=_Proc('{"total_words":100,"bad_words":0}', "", 1)):
            pr = P48.run_pramin_standalone("0000:ee:1f.7", sweep_mib=64, build_dir=self.root / "bin")
            self.assertFalse(pr["passed"])

        # 2. Blackbox: synthetic serial 9990000000001 scrubbed AND 900- part number does NOT absorb adjacent serial!
        blob = bytearray(0x100000)
        bi_payload = b"BBX\x02\x00\x20\x00\x01" + b"\x00" * 24 + b"DEM\x01\x00\x10\x00\x01" + b"\x00" * 8
        zdata = zlib.compress(bi_payload, level=9)
        self.assertTrue(zdata.startswith(b"\x78\xda"))
        bi_off = 0xF2000
        blob[bi_off : bi_off + 10] = IF.BI_MAGIC
        struct.pack_into("<I", blob, bi_off + 10, len(zdata) + 32)
        blob[bi_off + 16 : bi_off + 16 + len(zdata)] = zdata
        # Board part number separated by NUL is extracted; dash-joined and glued serials leak ZERO digits!
        blob[0xC2000:0xC2021] = b"900-21001-0000-000\x009990000000001\x00"
        blob[0xC2040:0xC205D] = b"900-2G133-0000-9990000000001\x00"
        blob[0xC2100:0xC210D] = b"9990000000001"
        dec = IF.decode_blackbox_bytes(bytes(blob))
        self.assertIn("BBX", dec["objects"])
        self.assertIn("900-21001-0000-000", dec["ascii_markers"])
        self.assertNotIn("999", " ".join(dec["ascii_markers"]))

    def test_stage7_diag_bench_default_no_fallback_tar_filter_and_lock(self) -> None:
        # 1. Stage 7 [D] defaults to bench when bench_host is configured, NEVER falls back to local on SSH failure!
        fake_cimp = types.SimpleNamespace(
            bench_env=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ssh broken")),
            ssh_base=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ssh broken")),
        )
        st_bad = types.SimpleNamespace(
            eff={"bench_host": "192.0.2.50", "bdf": "0000:41:00.0"},
            profile="rev",
            cards={},
            cimp=fake_cimp,
            snap_path="",
            info=None,
            session_sshpass="",
        )
        rc_fail, msg_fail = cimp_ui.run_stage7_diag(st_bad)
        self.assertEqual(rc_fail, 1)
        self.assertIn("unable to build SSH", msg_fail)

        # 2. Remote bench run passes --skip-vram, passes --bdf, excludes __pycache__ from tar, holds controller lock,
        #    and prints VRAM=SKIPPED (never VRAM=PASS when vram_stress is None)!
        lock_held = {"acquired": False, "closed": False}
        rfd, wfd = os.pipe()
        os.close(wfd)
        def _acq(prof):
            lock_held["acquired"] = True
            return rfd

        captured: dict = {}
        def _fake_runner(cmd, input=b"", capture_output=True, env=None, check=False):
            captured["cmd"] = cmd
            captured["tar"] = input
            captured["env"] = env
            out_rep = {
                "total_cards": 1, "passed_cards": 1, "failed_cards": 0, "all_passed": True,
                "cards": [{
                    "index": 0, "bdf": "0000:41:00.0", "passed": True,
                    "sm_health": {"passed": True},
                    "idle_leakage": {"idle_w": 45.0, "status": "OK"},
                    "vram_stress": None,
                    "vram_health": {"status": "SKIPPED", "passed": True},
                }],
            }
            return _Proc(json.dumps(out_rep), "", 0)

        fake_cimp_ok = types.SimpleNamespace(
            set_session_ssh_password=lambda prof, pw: captured.setdefault("set_pw", pw),
            bench_env=lambda prof, eff, cards: ({}, {"SSHPASS": "secret_test"}, []),
            acquire_controller_lock=_acq,
        )
        st_ok = types.SimpleNamespace(
            eff={"bench_host": "192.0.2.50", "bdf": "0000:41:00.0"},
            profile="rev",
            cards={},
            cimp=fake_cimp_ok,
            snap_path="",
            info=None,
            session_sshpass="secret_test",
        )
        import io as _io, contextlib as _cl
        stdout_cap = _io.StringIO()
        with _cl.redirect_stdout(stdout_cap):
            rc_ok, _msg_ok = cimp_ui.run_stage7_diag(st_ok, runner=_fake_runner)
        self.assertEqual(rc_ok, 0)
        self.assertTrue(lock_held["acquired"])
        self.assertEqual(captured.get("set_pw"), "secret_test")
        self.assertIn("--skip-vram", captured["cmd"][-1])
        self.assertIn("--bdf 0000:41:00.0", captured["cmd"][-1])
        self.assertIn("VRAM=SKIPPED", stdout_cap.getvalue())
        self.assertNotIn("VRAM=PASS", stdout_cap.getvalue())
        # Verify tar excludes __pycache__ and *.pyc!
        with tarfile.open(fileobj=_io.BytesIO(captured["tar"]), mode="r:gz") as tf:
            names = tf.getnames()
            self.assertFalse(any("__pycache__" in n or n.endswith(".pyc") for n in names))


    def test_diag_all_remaining_verdict_and_isolation_guards(self) -> None:
        # 1. idle: empty/unreadable pstate FAILS CLOSED (UNKNOWN_PSTATE_NA); P0 within calibrated limit PASSES; active P2 FAILS!
        bad_empty_ps = Q.classify_idle_leakage(30.0, pstate="", temp_c=40.0, name="NVIDIA A100-PCIE-40GB")
        self.assertFalse(bad_empty_ps["passed"])
        self.assertEqual(bad_empty_ps["status"], "UNKNOWN_PSTATE_NA")
        bad_na_ps = Q.classify_idle_leakage(30.0, pstate="[N/A]", temp_c=40.0, pci_device=0x20B5)
        self.assertFalse(bad_na_ps["passed"])
        self.assertEqual(bad_na_ps["status"], "UNKNOWN_PSTATE_NA")
        ok_p0_a100 = Q.classify_idle_leakage(65.0, pstate="P0", temp_c=42.0, pci_device=0x20B5)
        self.assertTrue(ok_p0_a100["passed"])
        self.assertEqual(ok_p0_a100["status"], "OK")
        bad_p0_hi = Q.classify_idle_leakage(96.0, pstate="P0", temp_c=60.0, pci_device=0x20B5)
        self.assertFalse(bad_p0_hi["passed"])
        bad_p2 = Q.classify_idle_leakage(45.0, pstate="P2", temp_c=45.0, pci_device=0x20B5)
        self.assertFalse(bad_p2["passed"])
        self.assertEqual(bad_p2["status"], "NOT_IDLE_PSTATE")

        # 2. aer: lspci <access denied> marks aer_readable=False
        fake_lspci_denied = mock.Mock(returncode=0, stdout="LnkSta: Speed 16GT/s, Width x16\nCapabilities: <access denied>\nUESta: DLP-\n", stderr="")
        with mock.patch.object(Q.subprocess, "run", return_value=fake_lspci_denied),              mock.patch.object(Q.shutil, "which", return_value="/usr/bin/lspci"):
            aer_d = Q.check_pcie_aer("0000:02:00.0")
        self.assertFalse(aer_d["aer_readable"])

        # 3. pramin: run_pramin_standalone MUST invoke require_driverless before launching binary
        with mock.patch.object(P48, "require_driverless", side_effect=RuntimeError("driver bound")) as m_drv,              mock.patch.object(P48, "hardware_lock") as m_lock:
            m_lock.return_value.__enter__ = lambda s: None
            m_lock.return_value.__exit__ = lambda s, *a: False
            with self.assertRaises(RuntimeError):
                P48.run_pramin_standalone("0000:02:00.0", sweep_mib=64, build_dir=self.root / "pram_out")
        m_drv.assert_called()

        # 4. q: GA100 filter -> non-GA100 RTX card must be filtered out automatically
        res_filt, _ = self._run_qualify_with_fake_host(
            smi_pre=[
                _smi_row(0, "00000000:41:00.0", name="NVIDIA A100-PCIE-40GB", dev="0x20F110DE"),
                _smi_row(1, "00000000:51:00.0", name="NVIDIA GeForce RTX 4090", dev="0x268410DE", ecc="N/A"),
            ],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            qualify_kwargs={"allow_unverified_sm_count": True},
        )
        self.assertEqual(len(res_filt["cards"]), 1)
        self.assertEqual(res_filt["cards"][0]["bdf"], "0000:41:00.0")
        self.assertTrue(res_filt["cards"][0]["passed"])

        # 5. q: snapshot with >1 GA100 without explicit --bdf/--gpu -> refuses
        with self.assertRaises(ValueError):
            self._run_qualify_with_fake_host(
                smi_pre=[
                    _smi_row(0, "00000000:41:00.0", name="NVIDIA A100-PCIE-40GB", dev="0x20F110DE"),
                    _smi_row(1, "00000000:42:00.0", name="NVIDIA A100-PCIE-40GB", dev="0x20F110DE"),
                ],
                sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0"), 1: _sm_gpu_obj(1, "0000:42:00.0")},
                qualify_kwargs={"snapshot": {"opt_regs": {}}},
            )

        # 6. q: dmesg_ok_before=False (even if after=True) -> dmesg_unavailable FAIL
        with mock.patch.object(Q, "read_dmesg_checked", side_effect=[(False, "", "denied"), (True, "", "")]):
            res_dm, _ = self._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0")],
                sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            )
        self.assertFalse(res_dm["cards"][0]["passed"])
        self.assertIn("dmesg_unavailable", res_dm["cards"][0]["vram_health"]["reasons"])

        # 7. vram: missing errors/sm_errors keys in vram_stress output -> fails closed (vram_errs=1, spec clean!)
        res_vm, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            vram_json=json.dumps({"bdf": "0000:41:00.0", "passed": True, "ce_errors": 0, "tested_gib": 36.0}),
            qualify_kwargs={"allow_unverified_sm_count": True},
        )
        self.assertTrue(res_vm["cards"][0]["card_spec_check"]["passed"])
        self.assertFalse(res_vm["cards"][0]["passed"])
        self.assertIn("vram_errors=1", res_vm["cards"][0]["vram_health"]["reasons"])

        # 8. q: aer_readable=False -> qualify FAILS (with spec/idle/vram clean!)
        res_aer, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            lspci_out="LnkSta: Speed 16GT/s, Width x16\nCapabilities: <access denied>\n",
            qualify_kwargs={"skip_vram": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_aer["cards"][0]["card_spec_check"]["passed"])
        self.assertFalse(res_aer["cards"][0]["passed"])

        # 8b. aer: UESta DLP+ -> qualify FAILS (with spec/idle/vram clean!)
        res_ue, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            lspci_out="LnkSta: Speed 16GT/s, Width x16\nCESta: RxErr-\nUESta: DLP+ PoisonTLP-\n",
            qualify_kwargs={"skip_vram": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_ue["cards"][0]["card_spec_check"]["passed"])
        self.assertTrue(res_ue["cards"][0]["aer"]["has_uncorrectable_aer"])
        self.assertFalse(res_ue["cards"][0]["passed"])

        # 9. q: leak_ok=False (high idle power 85 W at P8) -> qualify FAILS (with spec/aer/vram clean!)
        res_lk, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", power="85.00", pstate="P8")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            qualify_kwargs={"skip_vram": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_lk["cards"][0]["card_spec_check"]["passed"])
        self.assertFalse(res_lk["cards"][0]["idle_leakage"]["passed"])
        self.assertFalse(res_lk["cards"][0]["passed"])

        # 9b. xid: empty baseline + new Xid 79 after stress -> qualify FAILS!
        res_x79, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            dmesg_seq=["", "[  200.000000] NVRM: Xid (PCI:0000:41:00): 79, fell off bus\n"],
            qualify_kwargs={"allow_unverified_sm_count": True},
        )
        self.assertTrue(res_x79["cards"][0]["card_spec_check"]["passed"])
        self.assertFalse(res_x79["cards"][0]["passed"])
        self.assertTrue(any("79" in r for r in res_x79["cards"][0]["vram_health"]["reasons"]))

        # 10. q: expect_ecc=True on native A100 (0x20F1) with ECC Disabled -> qualify FAILS
        res_ec, _ = self._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", dev="0x20F110DE", ecc="[N/A]")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            qualify_kwargs={"skip_vram": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_ec["cards"][0]["card_spec_check"]["passed"])
        self.assertFalse(res_ec["cards"][0]["passed"])


class TestDiagVerdictAndQualifyHardening(unittest.TestCase):
    """Cover diagnostics, UI, and helper edge cases across qualify, SM, and VRAM paths."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_sm_rc1_vram_bounds_bdf_verify_and_cli_explicit_targets(self) -> None:
        bdir = self.root / "bin"
        bdir.mkdir()
        sm_bin = bdir / "sm_health_check"
        vs_bin = bdir / "vram_stress"

        # 1. sm_health_check rc=1 WITH passing JSON MUST FAIL both run-level AND per-GPU!
        good_json = json.dumps({"iters": 3, "self_test": False, "gpus": [_sm_gpu_obj(bdf="0000:41:00.0")]})
        sm_bin.write_text(f"#!/bin/sh\nprintf '%s\\n' '{good_json}'\nexit 1\n", encoding="utf-8")
        sm_bin.chmod(0o755)
        with mock.patch.object(Q, "compile_cuda_tool", return_value=sm_bin):
            r_rc1 = Q.run_sm_health_check(bdir, gpu_index=0, iters=3, expected_bdf="0000:41:00.0")
            self.assertFalse(r_rc1["passed"])
            self.assertFalse(r_rc1["gpus"][0]["passed"])

            # Expected BDF mismatch fails BOTH run-level and per-GPU!
            sm_bin.write_text(f"#!/bin/sh\nprintf '%s\\n' '{good_json}'\nexit 0\n", encoding="utf-8")
            r_bdf = Q.run_sm_health_check(bdir, gpu_index=0, iters=3, expected_bdf="0000:c1:00.0")
            self.assertFalse(r_bdf["passed"])
            self.assertFalse(r_bdf["gpus"][0]["passed"])

            # Inherited CUDA_VISIBLE_DEVICES is stripped unless explicitly passed
            sm_bin.write_text(
                f"#!/bin/sh\nif [ -n \"$CUDA_VISIBLE_DEVICES\" ]; then exit 77; fi\nprintf '%s\\n' '{good_json}'\nexit 0\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "0,2"}):
                self.assertTrue(Q.run_sm_health_check(bdir, gpu_index=0, iters=3)["passed"])

        # 2. vram_stress: lower bound (< 0.05) AND upper bound (> 0.98) rejected; BDF mismatch/missing rejected!
        with mock.patch.object(Q, "compile_cuda_tool", return_value=vs_bin):
            with self.assertRaises(ValueError):
                Q.run_vram_stress(bdir, gpu_index=0, fraction=0.04, passes=1)
            with self.assertRaises(ValueError):
                Q.run_vram_stress(bdir, gpu_index=0, fraction=0.99, passes=1)
            vs_bin.write_text(
                "#!/bin/sh\necho '{\"bdf\":\"0000:41:00.0\",\"chunks\":150,\"tested_gib\":75.0,\"errors\":0,\"sm_errors\":0,\"ce_errors\":0,\"passed\":true}'\nexit 0\n",
                encoding="utf-8",
            )
            vs_bin.chmod(0o755)
            self.assertTrue(Q.run_vram_stress(bdir, gpu_index=0, fraction=0.94, passes=1, expected_bdf="0000:41:00.0")["passed"])
            self.assertFalse(Q.run_vram_stress(bdir, gpu_index=0, fraction=0.94, passes=1, expected_bdf="0000:c1:00.0")["passed"])
            vs_bin.write_text(
                "#!/bin/sh\necho '{\"chunks\":150,\"tested_gib\":75.0,\"errors\":0,\"sm_errors\":0,\"ce_errors\":0,\"passed\":true}'\nexit 0\n",
                encoding="utf-8",
            )
            self.assertFalse(Q.run_vram_stress(bdir, gpu_index=0, fraction=0.94, passes=1, expected_bdf="0000:41:00.0")["passed"])

        # 3. CLI sm-check and vram-stress refuse implicit multi-GPU / GPU-0 targeting!
        with self.assertRaises(SystemExit):
            cimp_diag.main(["sm-check"])
        with self.assertRaises(SystemExit):
            cimp_diag.main(["vram-stress"])

    def test_xid_equal_ts_and_repeated_nots_vmd_bdf_and_card_spec_checks(self) -> None:
        # 1. Equal-timestamp surplus burst caught
        b_eq = Q.parse_dmesg_xids("[  100.500000] NVRM: Xid (PCI:0000:41:00): 48, dbe\n")
        a_eq = Q.parse_dmesg_xids(
            "[  100.500000] NVRM: Xid (PCI:0000:41:00): 48, dbe\n"
            "[  100.500000] NVRM: Xid (PCI:0000:41:00): 48, dbe\n"
        )
        self.assertEqual(len(Q.diff_new_dmesg_xids(b_eq, a_eq)), 1)

        # 2. No-timestamp repeated identical Xid after ring rotation caught (longest suffix/prefix overlap)!
        b_rot = Q.parse_dmesg_xids(
            "NVRM: Xid (PCI:0000:41:00): 48, dbe\n"
            "NVRM: Xid (PCI:0000:41:00): 63, remap\n"
        )
        a_rot = Q.parse_dmesg_xids("NVRM: Xid (PCI:0000:41:00): 48, dbe\n")
        self.assertEqual([x["xid"] for x in Q.diff_new_dmesg_xids(b_rot, a_rot)], [48])

        # 3. 8-digit VMD PCI domain normalization & Xid matching (00010000:01:00.0 and 10000:01:00.0)
        self.assertEqual(B.normalize_bdf("00010000:01:00.0"), "00010000:01:00.0")
        self.assertEqual(B.normalize_bdf("10000:01:00.0"), "00010000:01:00.0")
        vmd_xids = Q.parse_dmesg_xids("[  50.000000] NVRM: Xid (PCI:00010000:01:00): 79, vmd fault\n")
        self.assertEqual(len(Q.filter_xids_for_bdf(vmd_xids, "00010000:01:00.0")), 1)
        self.assertEqual(len(Q.filter_xids_for_bdf(vmd_xids, "0000:01:00.0")), 0)

        # 4. Card spec checks: ASPM Gen1 idle + post-stress Gen4 PASSES; stuck Gen1 (even with gen.max=4!) FAILS;
        #    missing expected SM count fails UNVERIFIED_NO_RECORD unless allow_unverified_sm_count=True;
        #    Gen2 FAILS; x1 width FAILS; low memory FAILS; SM<74 FAILS; SM mismatch vs real vfi_snap OR expected_sm_count FAILS!
        ok_card = {
            "pcie.link.gen.current": "4",
            "pcie.link.gen.max": "4",
            "pcie.link.width.current": "16",
            "memory.total": "81920",
        }
        aspm_pre = {**ok_card, "pcie.link.gen.current": "1"}
        # Stuck Gen1 (pre=1, post=1, max=4) MUST FAIL even when gen.max==4!
        stuck_g1 = Q.evaluate_expected_card_specs(aspm_pre, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108, post_card=aspm_pre)
        self.assertFalse(stuck_g1["passed"])
        # Degradation Gen4->Gen1 and x16->x4 MUST FAIL (min of observed, never max!)
        deg_gen = Q.evaluate_expected_card_specs(ok_card, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108, post_card=aspm_pre)
        self.assertFalse(deg_gen["passed"])
        self.assertTrue(any("pcie_link_gen_degraded" in i for i in deg_gen["issues"]))
        deg_w = Q.evaluate_expected_card_specs(
            ok_card, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108,
            post_card={**ok_card, "pcie.link.width.current": "4"},
        )
        self.assertFalse(deg_w["passed"])
        self.assertTrue(any("pcie_link_width_degraded" in i for i in deg_w["issues"]))
        # Gen2 stuck FAILS default min_pcie_gen=3 (and 5GT/s parses as Gen2, NOT Gen3), but PASSES with --min-pcie-gen 2!
        g2_card = {**ok_card, "pcie.link.gen.current": "2"}
        g2_fail = Q.evaluate_expected_card_specs(
            g2_card, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108,
            post_card=g2_card, aer={"lnksta": "LnkSta: Speed 5GT/s, Width x16"},
        )
        self.assertFalse(g2_fail["passed"])
        self.assertEqual(g2_fail["aer_gen"], 2)
        g2_ov = Q.evaluate_expected_card_specs(
            g2_card, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108,
            post_card=g2_card, min_pcie_gen=2,
        )
        self.assertTrue(g2_ov["passed"])
        self.assertEqual(g2_ov["min_pcie_gen"], 2)
        # Unreadable pci_dev=None FAILS closed instead of skipping all spec checks!
        self.assertFalse(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 108}, None, None, expected_sm_count=108)["passed"])
        # Missing expected SM record FAILS closed as UNVERIFIED_NO_RECORD unless explicitly waived!
        unver = Q.evaluate_expected_card_specs(ok_card, {"sm_count": 108}, None, 0x20B5)
        self.assertFalse(unver["passed"])
        self.assertEqual(unver["sm_count_status"], "UNVERIFIED_NO_RECORD")
        self.assertTrue(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 108}, None, 0x20B5, allow_unverified_sm_count=True)["passed"])
        self.assertFalse(Q.evaluate_expected_card_specs({**ok_card, "pcie.link.gen.current": "2", "pcie.link.gen.max": "2"}, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108)["passed"])
        self.assertFalse(Q.evaluate_expected_card_specs({**ok_card, "pcie.link.width.current": "1"}, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108)["passed"])
        self.assertFalse(Q.evaluate_expected_card_specs({**ok_card, "memory.total": "40960"}, {"sm_count": 108}, None, 0x20B5, expected_sm_count=108)["passed"])
        self.assertFalse(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 70}, None, 0x20B5, allow_unverified_sm_count=True)["passed"])
        self.assertFalse(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 106}, None, 0x20B5, expected_sm_count=108)["passed"])
        real_snap_108 = {
            "regs": {"GPC_STATUS": "0x01"},
            "per_gpc": {"tpc_status": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"]},
        }
        self.assertEqual(Q.extract_expected_sm_count_from_snapshot(real_snap_108), 108)
        self.assertFalse(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 106}, real_snap_108, 0x20B5)["passed"])
        self.assertTrue(Q.evaluate_expected_card_specs(ok_card, {"sm_count": 108}, real_snap_108, 0x20B5)["passed"])

    def test_qualify_early_frac_coverage_ecc_disabled_post_refresh_and_ecid_sm_check(self) -> None:
        helper = TestQualifyFleetMultiGpuRemediationAndStage7()
        helper.root = self.root

        # 1. Invalid vram_fraction=0.99 raises ValueError BEFORE invoking sm_health_check!
        with self.assertRaises(ValueError):
            helper._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0")],
                sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
                qualify_kwargs={"vram_fraction": 0.99},
            )

        # 2. Absolute 50% VRAM floor rejects --vram-fraction 0.05 unless allow_partial_vram=True!
        res_005, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", mem=81920)],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            vram_json='{"bdf":"0000:41:00.0","chunks":8,"tested_gib":4.0,"errors":0,"sm_errors":0,"ce_errors":0,"passed":true}',
            qualify_kwargs={"vram_fraction": 0.05},
        )
        self.assertFalse(res_005["all_passed"])
        self.assertIn("insufficient_vram_coverage", res_005["cards"][0]["vram_health"]["reasons"])

        res_005_ok, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", mem=81920)],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            vram_json='{"bdf":"0000:41:00.0","chunks":8,"tested_gib":4.0,"errors":0,"sm_errors":0,"ce_errors":0,"passed":true}',
            qualify_kwargs={"vram_fraction": 0.05, "allow_partial_vram": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(res_005_ok["all_passed"])

        # 3. 0.80 coverage factor + tested_gib=None both fail!
        for bad_vj in (
            '{"bdf":"0000:41:00.0","tested_gib":50.0,"errors":0,"sm_errors":0,"ce_errors":0,"passed":true}',
            '{"bdf":"0000:41:00.0","errors":0,"sm_errors":0,"ce_errors":0,"passed":true}',
        ):
            r_c, _ = helper._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0", mem=81920)],
                sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
                vram_json=bad_vj,
            )
            self.assertFalse(r_c["all_passed"])
            self.assertIn("insufficient_vram_coverage", r_c["cards"][0]["vram_health"]["reasons"])

        # 4. Native A100 with ECC Disabled FAILS unless allow_ecc_disabled=True!
        r_ed, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", dev="0x20B510DE", ecc="Disabled")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
        )
        self.assertFalse(r_ed["all_passed"])
        self.assertIn("a100_ecc_disabled", r_ed["cards"][0]["vram_health"]["reasons"])
        r_ed_ok, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", dev="0x20B510DE", ecc="Disabled")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            qualify_kwargs={"allow_ecc_disabled": True, "allow_unverified_sm_count": True},
        )
        self.assertTrue(r_ed_ok["all_passed"])

        # 5. Post-stress nvidia-smi failure FAILS CLOSED (never reuses pre-stress counters)!
        r_pr, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            smi_post_error=True,
        )
        self.assertFalse(r_pr["all_passed"])
        self.assertIn("post_stress_telemetry_failed", r_pr["cards"][0]["vram_health"]["reasons"])

        # 6. Missing UUID refuses unpinned CUDA execution!
        r_nu, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0", uuid="[N/A]")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
        )
        self.assertFalse(r_nu["all_passed"])

        # 7. Workspace ECID cold-verify expected_sm_count catches lost SMs (106 != 108) with NO --snapshot!
        ws_ec = ST.FleetWorkspace.open(self.root / "ws_ec_sm")
        ws_ec.save_card("LTEST-W1-X1-Y1", {"ecid": "LTEST-W1-X1-Y1", "last_bdf": "0000:41:00.0", "expected_sm_count": 108})
        r_lost, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0", sms=106)},
            ws_override=ws_ec,
        )
        self.assertFalse(r_lost["all_passed"])
        self.assertFalse(r_lost["cards"][0]["card_spec_check"]["passed"])

    def test_remediation_receipt_bounds_sim_ecid_pramin_recheck_and_stage7_hardening(self) -> None:
        # 1. Remediation receipt mandatory BDF, range check, no-receipt, intake ECID mismatch, unreadable live ECID
        cands = [{"smid": 12, "candidate_gpc": 3, "candidate_tpc": 2}]
        base_r = {
            "ecid": "ECID-A",
            "bdf": "0000:41:00.0",
            "swiff_verified": True,
            "post_swiff_sm_health_passed": True,
            "post_swiff_faults": 0,
            "verified_exclude_tpcs": [[3, 2]],
        }
        for name, patch_d in (
            ("missing_bdf", {"bdf": ""}),
            ("wrong_bdf", {"bdf": "0000:c1:00.0"}),
            ("out_of_range", {"verified_exclude_tpcs": [[8, 0]]}),
            ("bool_coord", {"verified_exclude_tpcs": [[True, 2]]}),
            ("float_coord", {"verified_exclude_tpcs": [[3, 2.0]]}),
        ):
            rp = self.root / f"rcpt_{name}.json"
            rp.write_text(json.dumps({**base_r, **patch_d}), encoding="utf-8")
            with self.assertRaises(ValueError, msg=f"{name} must be rejected") as ctx_r:
                Q.validate_swiff_remediation_receipt(rp, expected_ecid="ECID-A", failing_candidates=cands, expected_bdf="0000:41:00.0")
            if name == "missing_bdf":
                self.assertIn("missing required bdf", str(ctx_r.exception))

        ws_rem = ST.FleetWorkspace.open(self.root / "ws_rem2")
        with self.assertRaises(ValueError):
            Q.generate_remediation_plan_for_failing_tpcs("ECID-A", cands, ws_rem, swiff_verified_receipt=None)
        bad_in = self.root / "bad_intake.json"
        bad_in.write_text(json.dumps({"ecid": "ECID-OTHER"}), encoding="utf-8")
        ws_rem.save_card("ECID-A", {"ecid": "ECID-A", "latest_intake": str(bad_in)})
        rp_ok = self.root / "rcpt_ok.json"
        rp_ok.write_text(json.dumps(base_r), encoding="utf-8")
        with self.assertRaises(ValueError):
            Q.generate_remediation_plan_for_failing_tpcs("ECID-A", cands, ws_rem, swiff_verified_receipt=rp_ok, bdf="0000:41:00.0")

        # Sim _read_live_ecid_for_remediation decodes ecid_words cleanly!
        from ten_gb.sim import SimMachine, sim_session
        ws_s = ST.FleetWorkspace.open(self.root / "ws_sim_ecid")
        SimMachine.init(ws_s, preset="clean", card_count=1, start_driverless=False)
        with sim_session(ws_s) as sim:
            sbdf = sorted(sim.cards)[0]
            self.assertIsNotNone(Q._read_live_ecid_for_remediation(sbdf))

        # 2. PRAMIN pre-exec driverless recheck called TWICE + C/CUDA source invariants + Blackbox dash serial scrub
        class _OkBank:
            def __init__(self, bdf, allow_writes=False):
                pass
            def rd(self, off):
                return 0x170000A1
            def close(self):
                pass

        with mock.patch.object(P48, "require_driverless") as m_drv, \
             mock.patch.object(P48, "FuseBank", _OkBank), \
             mock.patch.object(P48, "compile_pramin_probe", return_value=self.root / "pram"), \
             mock.patch.object(P48.subprocess, "run", return_value=_Proc('{"bad_words":0,"total_words":1024}', "", 0)):
            P48.run_pramin_standalone("0000:ee:1f.7", sweep_mib=64, build_dir=self.root / "bin")
        self.assertGreaterEqual(m_drv.call_count, 2)

        pramin_src = (REPO / "tools" / "diag" / "pramin_probe.c").read_text(encoding="utf-8")
        self.assertIn("errno != ENOENT", pramin_src)
        self.assertGreaterEqual(pramin_src.count("lstat("), 2)
        vram_src = (REPO / "tools" / "diag" / "vram_stress.cu").read_text(encoding="utf-8")
        self.assertIn("cudaDeviceGetPCIBusId", vram_src)
        self.assertIn("0.98", vram_src)

        # Blackbox dash-joined serial leaks ZERO digits of serial!
        blob = b"900-2G133-0000-000-9990000000001\x00"
        dec = IF.decode_blackbox_bytes(blob)
        self.assertFalse(any("999" in s for s in dec["ascii_markers"]))

        # 5. Stage 7 [D]: NEVER passes pre-burn st.snap_path; passes verified post-burn after_snap_path;
        #    cimp_diag._cmd_qualify takes hardware_lock() (returning rc=75 if busy); remote uses sudo -n when non-root,
        #    refuses empty target_bdf, refuses empty/invalid JSON on rc=0, and returns rc=1 when all_passed=False!
        pre_snap_p = self.root / "s7_pre.json"
        pre_snap_p.write_text(json.dumps({
            "bdf": "0000:41:00.0",
            "regs": {"GPC_STATUS": "0x00000023", "GPC_DEFECTIVE": "0x00000000"},
            "per_gpc": {"tpc_status": ["0xff", "0xff", "0x00", "0x00", "0x00", "0xff", "0x03", "0x07"]},
        }), encoding="utf-8")
        after_snap_p = self.root / "s7_after.json"
        after_snap_p.write_text(json.dumps({
            "bdf": "0000:41:00.0",
            "regs": {"DSOV": "0x1", "GPC_STATUS": "0x00000002", "GPC_DEFECTIVE": "0x00000002"},
            "per_gpc": {"tpc_status": ["0x00", "0xff", "0x00", "0x00", "0x00", "0x00", "0x03", "0x00"]},
        }), encoding="utf-8")
        local_argv_seen: list[list[str]] = []

        # With ONLY pre-burn snap_path (no after_snap_path) -> MUST NOT pass --snapshot!
        st_pre_only = types.SimpleNamespace(
            eff={"bench_host": ""},
            profile="rev",
            card_label="c1",
            cards={"c1": {"bdf": "0000:41:00.0"}},
            cimp=None,
            snap_path=str(pre_snap_p),
            after_snap_path="",
            info=None,
            session_sshpass="",
        )
        with mock.patch.object(cimp_diag, "main", side_effect=lambda av: (local_argv_seen.append(list(av)), 0)[1]):
            rc_pre, _ = cimp_ui.run_stage7_diag(st_pre_only, target_mode="local")
        self.assertEqual(rc_pre, 0)
        self.assertIn("--bdf", local_argv_seen[-1])
        self.assertNotIn("--snapshot", local_argv_seen[-1])

        # With verified after_snap_path -> MUST pass after_snap_path as --snapshot!
        st_loc = types.SimpleNamespace(
            eff={"bench_host": ""},
            profile="rev",
            card_label="c1",
            cards={"c1": {"bdf": "0000:41:00.0"}},
            cimp=None,
            snap_path=str(pre_snap_p),
            after_snap_path=str(after_snap_p),
            info=None,
            session_sshpass="",
        )
        with mock.patch.object(cimp_diag, "main", side_effect=lambda av: (local_argv_seen.append(list(av)), 0)[1]):
            rc_l, _ = cimp_ui.run_stage7_diag(st_loc, target_mode="local")
        self.assertEqual(rc_l, 0)
        self.assertIn("--snapshot", local_argv_seen[-1])
        self.assertIn(str(after_snap_p), local_argv_seen[-1])

        # Real lock contention in local Stage 7 [D] via cimp_diag._cmd_qualify -> returns rc=75!
        with B.hardware_lock():
            rc_busy, msg_busy = cimp_ui.run_stage7_diag(st_loc, target_mode="local")
        self.assertEqual(rc_busy, 75)
        self.assertIn("busy", msg_busy.lower())

        # Empty BDF -> REFUSED cleanly (never qualifies every GA100 on host/bench)!
        st_nobdf = types.SimpleNamespace(
            eff={"bench_host": ""},
            profile="rev",
            card_label="",
            cards={},
            cimp=None,
            snap_path="",
            after_snap_path="",
            info=None,
            session_sshpass="",
        )
        rc_nb, msg_nb = cimp_ui.run_stage7_diag(st_nobdf, target_mode="local")
        self.assertEqual(rc_nb, 1)
        self.assertIn("REFUSED", msg_nb)

        # Remote mode: cards[card_label].bdf fallback + after_snap_path tarred & passed + sudo -n for non-root +
        # fail-closed empty/invalid JSON on rc=0 + rc=1 when all_passed=False + busy lock rc=75!
        captured_cmd: list[str] = []
        captured_tar: list[bytes] = []
        def _empty_ok_runner(cmd, input=b"", capture_output=True, env=None, check=False):
            captured_cmd.extend(cmd)
            captured_tar.append(input)
            return _Proc("", "", 0)

        fake_cimp = types.SimpleNamespace(
            bench_env=lambda prof, eff, cards: ({}, {}, []),
        )
        st_rem = types.SimpleNamespace(
            eff={"bench_host": "192.0.2.50"},
            profile="rev",
            card_label="c1",
            cards={"c1": {"bdf": "0000:41:00.0;evil"}},
            cimp=fake_cimp,
            snap_path=str(pre_snap_p),
            after_snap_path=str(after_snap_p),
            info=None,
            session_sshpass="",
        )
        rc_empty, msg_empty = cimp_ui.run_stage7_diag(st_rem, target_mode="bench", runner=_empty_ok_runner)
        self.assertEqual(rc_empty, 1)
        self.assertIn("FAILED", msg_empty)
        self.assertIn("sudo -n", captured_cmd[-1])
        self.assertIn("'0000:41:00.0;evil'", captured_cmd[-1])
        self.assertIn('--snapshot "$d/card_snapshot.json"', captured_cmd[-1])
        # Verify tar payload contains after_snap_path (NOT pre_snap_path!)
        import io as _io, tarfile as _tf
        with _tf.open(fileobj=_io.BytesIO(captured_tar[-1]), mode="r:gz") as tf_chk:
            snap_in_tar = json.loads(tf_chk.extractfile("card_snapshot.json").read().decode("utf-8"))
        self.assertEqual(snap_in_tar["regs"]["GPC_STATUS"], "0x00000002")

        # Invalid JSON stdout with rc=0 MUST also fail closed (rc=1)!
        rc_badj, msg_badj = cimp_ui.run_stage7_diag(
            st_rem, target_mode="bench",
            runner=lambda cmd, input=b"", capture_output=True, env=None, check=False: _Proc("not-json-at-all", "", 0),
        )
        self.assertEqual(rc_badj, 1)
        self.assertIn("FAILED", msg_badj)

        # Remote rc=0 with all_passed=False MUST return rc=1
        fail_rep = json.dumps({"all_passed": False, "passed_cards": 0, "total_cards": 1, "cards": [
            {"index": 0, "bdf": "0000:41:00.0", "passed": False, "sm_health": {"passed": False}, "idle_leakage": {"idle_w": 82.0, "status": "ALARM_LEAKY_BLOCK"}, "vram_stress": None, "vram_health": {"status": "PASS"}}
        ]})
        rc_fp, _ = cimp_ui.run_stage7_diag(
            st_rem, target_mode="bench",
            runner=lambda cmd, input=b"", capture_output=True, env=None, check=False: _Proc(fail_rep, "", 0),
        )
        self.assertEqual(rc_fp, 1)

        # Remote rc=75 with empty stdout -> explicit hardware lock busy error!
        rc_75, msg_75 = cimp_ui.run_stage7_diag(
            st_rem, target_mode="bench",
            runner=lambda cmd, input=b"", capture_output=True, env=None, check=False: _Proc("", "busy", 75),
        )
        self.assertEqual(rc_75, 75)
        self.assertIn("busy", msg_75.lower())

        # Stage 7 help has [D] Diag and Stage 2 help does NOT!
        ui_src = (REPO / "tools" / "cimp" / "cimp_ui.py").read_text(encoding="utf-8")
        s2_idx = ui_src.index("2: [")
        s3_idx = ui_src.index("3: [", s2_idx)
        s7_idx = ui_src.index("7: [", s3_idx)
        s7_end = ui_src.index("typed_words =", s7_idx)
        self.assertNotIn("[D] Diag", ui_src[s2_idx:s3_idx])
        self.assertIn("[D] Diag", ui_src[s7_idx:s7_end])


class TestDiagSnapshotAndSessionGuards(unittest.TestCase):
    """Covers --gpu N UUID pin, P0 leaky band hard-fail, pre-burn snapshot guard,
    Pass-1 receipt fallback, CLI flag defaults, post-missing, Xid partial overlap, multi-card SM JSON resilience,
    and zero-column remediation assertion."""

    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        self._orig_state_ov = ST._TEST_GLOBAL_STATE_OVERRIDE
        self._orig_lock_ov = B._TEST_LOCK_PATH_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = self.root / "global_state"
        B._TEST_LOCK_PATH_OVERRIDE = self.root / "lock" / "vfi-burn.lock"
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)

    def tearDown(self) -> None:
        self._p_nvcc.stop()
        self._p_env.stop()
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._orig_state_ov
        B._TEST_LOCK_PATH_OVERRIDE = self._orig_lock_ov
        self.td.cleanup()

    def test_high3_cli_sm_check_and_vram_stress_uuid_pin_for_both_gpu_index_and_bdf(self) -> None:
        """Verify sm/vram --bdf and --gpu N UUID pinning and BDF validation."""
        fake_fleet = [
            {"index": 0, "bdf": "0000:01:00.0", "uuid": "GPU-RTX-PROD-0000", "name": "RTX 2000 Ada", "pci_device": 0x28B8, "is_ga100": False},
            {"index": 1, "bdf": "0000:41:00.0", "uuid": "GPU-GA100-TARG-1111", "name": "NVIDIA A100 80GB PCIe", "pci_device": 0x20B5, "is_ga100": True},
        ]
        sm_calls: list[dict] = []
        vr_calls: list[dict] = []

        def _cap_sm(bdir, **kw):
            sm_calls.append(dict(kw))
            return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:41:00.0", "name": "A100", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}

        def _cap_vr(bdir, **kw):
            vr_calls.append(dict(kw))
            return {"passed": True, "gpu_index": 0, "bdf": "0000:41:00.0", "fraction": 0.94, "passes": 2, "errors": 0, "sm_errors": 0, "ce_errors": 0}

        with mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=fake_fleet), \
             mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=_cap_sm), \
             mock.patch.object(cimp_diag, "run_vram_stress", side_effect=_cap_vr):
            # Both --gpu 1 AND --bdf 0000:41:00.0 MUST pin UUID=GPU-GA100-TARG-1111, gpu_index=0, expected_bdf=0000:41:00.0!
            self.assertEqual(cimp_diag.main(["sm-check", "--gpu", "1", "--json"]), 0)
            self.assertEqual(cimp_diag.main(["sm-check", "--bdf", "0000:41:00.0", "--json"]), 0)
            self.assertEqual(cimp_diag.main(["vram-stress", "--gpu", "1", "--json"]), 0)
            self.assertEqual(cimp_diag.main(["vram-stress", "--bdf", "0000:41:00.0", "--json"]), 0)

        for label, calls in (("sm-check", sm_calls), ("vram-stress", vr_calls)):
            self.assertEqual(len(calls), 2, label)
            for c in calls:
                self.assertEqual(c["gpu_index"], 0, f"{label} must use pinned ordinal 0, got {c}")
                self.assertEqual(c["cuda_visible_devices"], "GPU-GA100-TARG-1111", f"{label} must pin target UUID")
                self.assertEqual(c["expected_bdf"], "0000:41:00.0", f"{label} must pass expected_bdf")

    def test_p0_strict_leaky_band_and_non_a100_p0_refusal(self) -> None:
        """Verifies Owner Call #2: separate 40 GB (52/60 W) vs 80 GB (68/75 W) P0 limits, thermal headroom, CMP P0 INFO."""
        # Native A100 40 GB (0x20F1) at P0: 40 W OK, 55 W WARN, >=60 W ALARM FAIL!
        self.assertEqual(Q.classify_idle_leakage(40.0, pstate="P0", pci_device=0x20F1)["status"], "OK")
        self.assertEqual(Q.classify_idle_leakage(55.0, pstate="P0", pci_device=0x20F1)["status"], "WARN_ELEVATED_IDLE")
        for leaky_40 in (60.0, 75.0, 85.0):
            lk40 = Q.classify_idle_leakage(leaky_40, pstate="P0", pci_device=0x20F1, temp_c=40.0)
            self.assertFalse(lk40["passed"])
            self.assertEqual(lk40["status"], "ALARM_LEAKY_BLOCK")
        # Native A100 80 GB (0x20B5) at P0: 65 W OK, 72 W WARN, >=75 W cold ALARM FAIL, 87 W @ 69 C hot WARN!
        self.assertEqual(Q.classify_idle_leakage(65.0, pstate="P0", pci_device=0x20B5, temp_c=40.0)["status"], "OK")
        w72 = Q.classify_idle_leakage(72.0, pstate="P0", pci_device=0x20B5, temp_c=45.0)
        self.assertTrue(w72["passed"])
        self.assertEqual(w72["status"], "WARN_ELEVATED_IDLE")
        for leaky_w in (75.0, 82.0, 89.0):
            lk = Q.classify_idle_leakage(leaky_w, pstate="P0", pci_device=0x20B5, temp_c=42.0)
            self.assertFalse(lk["passed"], f"0x20B5 cold at P0 {leaky_w} W must FAIL")
            self.assertEqual(lk["status"], "ALARM_LEAKY_BLOCK")
        # Strict fixed idle fail limits with no thermal allowance (87 W @ 69 C and 89 W @ 75 C must fail)
        hot_87 = Q.classify_idle_leakage(87.0, pstate="P0", pci_device=0x20B5, temp_c=69.0)
        self.assertFalse(hot_87["passed"])
        self.assertEqual(hot_87["status"], "ALARM_LEAKY_BLOCK")
        self.assertEqual(hot_87["temp_c"], 69.0)
        # Stock CMP 170HX (0x2082 / 0x20C2) at P0: <55 W P0_CMP_INFO (passes), >=75 W ALARM FAIL!
        for dev in (0x2082, 0x20C2):
            lk_cmp = Q.classify_idle_leakage(40.0, pstate="P0", pci_device=dev)
            self.assertTrue(lk_cmp["passed"])
            self.assertEqual(lk_cmp["status"], "P0_CMP_INFO")
            lk_cmp_hi = Q.classify_idle_leakage(75.0, pstate="P0", pci_device=dev)
            self.assertFalse(lk_cmp_hi["passed"])
            self.assertEqual(lk_cmp_hi["status"], "ALARM_LEAKY_BLOCK")
        # Non-GA100 other GPU at P0 STILL FAILS as NOT_IDLE_PSTATE!
        lk_oth = Q.classify_idle_leakage(45.0, pstate="P0", name="NVIDIA RTX 4090", pci_device=0x2684)
        self.assertFalse(lk_oth["passed"])
        self.assertEqual(lk_oth["status"], "NOT_IDLE_PSTATE")
        # CMP 170HX at P8 38 W PASSES, 75 W FAILS!
        self.assertTrue(Q.classify_idle_leakage(38.0, pstate="P8", pci_device=0x2082)["passed"])
        self.assertFalse(Q.classify_idle_leakage(75.0, pstate="P8", pci_device=0x2082)["passed"])

    def test_cli_qualify_defaults_lock_vram_frac_error_post_missing_xid_overlap_and_pass1_fallback(self) -> None:
        """Verify CLI flag gating (--allow-ecc-disabled/--allow-partial-vram), post-missing, Xid partial overlap,
        Pass-1 SM fallback, pre-burn/bad snapshot non-override, invalid SM JSON resilience, and rem zero columns!"""
        helper = TestQualifyFleetMultiGpuRemediationAndStage7()
        helper.root = self.root

        # 1. CLI qualify defaults leave allow_ecc_disabled=False and allow_partial_vram=False + catches ValueError cleanly!
        cap_q: dict = {}
        def _fake_qf(ws, **kw):
            cap_q.update(kw)
            return {"passed_cards": 1, "total_cards": 1, "all_passed": True, "cards": [], "report_path": "/tmp/q.json"}
        with mock.patch.object(cimp_diag, "qualify_fleet", side_effect=_fake_qf):
            rc_def = cimp_diag.main(["qualify", "--state-dir", str(self.root / "ws_qdef"), "--json"])
        self.assertEqual(rc_def, 0)
        self.assertFalse(cap_q["allow_ecc_disabled"])
        self.assertFalse(cap_q["allow_partial_vram"])
        self.assertFalse(cap_q["allow_unverified_sm_count"])

        # Holding hardware_lock blocks direct `cimp diag qualify` with rc=75!
        with B.hardware_lock():
            rc_qlk = cimp_diag.main(["qualify", "--state-dir", str(self.root / "ws_qdef"), "--json"])
        self.assertEqual(rc_qlk, 75)

        # --vram-fraction 0.99 returns rc=1 cleanly (no uncaught ValueError traceback!)
        rc_vf = cimp_diag.main(["qualify", "--state-dir", str(self.root / "ws_qdef"), "--vram-fraction", "0.99", "--json"])
        self.assertEqual(rc_vf, 1)

        # 2. Post-stress card missing (smi_post=[]) MUST FAIL with post_stress_telemetry_failed!
        res_pm, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            smi_post=[],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            qualify_kwargs={"allow_unverified_sm_count": True},
        )
        self.assertFalse(res_pm["all_passed"])
        self.assertIn("post_stress_telemetry_failed", res_pm["cards"][0]["vram_health"]["reasons"])

        # 3. No-timestamp Xid partial overlap (before=[X48, X63], after=[X63, X79]) MUST catch [79]!
        res_xov, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0")},
            dmesg_seq=[
                "NVRM: Xid (PCI:0000:41:00): 48, dbe\nNVRM: Xid (PCI:0000:41:00): 63, remap\n",
                "NVRM: Xid (PCI:0000:41:00): 63, remap\nNVRM: Xid (PCI:0000:41:00): 79, fell off bus\n",
            ],
            qualify_kwargs={"allow_unverified_sm_count": True},
        )
        self.assertFalse(res_xov["all_passed"])
        self.assertTrue(any("79" in r for r in res_xov["cards"][0]["vram_health"]["reasons"]))

        # 4. Pass-1 receipt SM fallback (card.json has NO expected_sm_count; ONLY Pass-1 receipt has 108) catches 106!
        #    AND pre-burn stock snapshot OR unparseable snapshot does NOT override the valid Pass-1 ECID record!
        ws_p1f = ST.FleetWorkspace.open(self.root / "ws_q")
        ecid_p1 = "LPASS1FALLBACK-W1-X2-Y3"
        rec_p1 = ws_p1f.load_card(ecid_p1)
        rec_p1["last_bdf"] = "0000:41:00.0"
        rec_p1["sku_id"] = 0x20B5
        ws_p1f.save_card(ecid_p1, rec_p1)
        ST.record_pass1_cold_verify_receipt(ecid_p1, {
            "verified_cold_boot": True, "expected_sm_count": 108,
            "devida": "0x20F1", "devidb": "0x20F1", "ff_burned": 9,
            "pass1_burn_boot_id": "b1", "cold_verify_boot_id": "b2",
        })
        preburn_snap = {
            "regs": {"GPC_STATUS": "0x00000023", "GPC_DEFECTIVE": "0x00000000"},
            "per_gpc": {"tpc_status": ["0xff", "0xff", "0x00", "0x00", "0x00", "0xff", "0x03", "0x07"]},
        }
        for snap_case in (None, preburn_snap, {"corrupt": "no_masks"}):
            with mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_p1):
                res_p1s, _ = helper._run_qualify_with_fake_host(
                    smi_pre=[_smi_row(0, "00000000:41:00.0")],
                    sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0", sms=106)},
                    qualify_kwargs={"snapshot": snap_case},
                )
            self.assertFalse(res_p1s["all_passed"])
            self.assertEqual(res_p1s["cards"][0]["card_spec_check"]["expected_sm_count"], 108)
            self.assertTrue(any("106 != expected 108" in i for i in res_p1s["cards"][0]["card_spec_check"]["issues"]))

        # 5. Invalid SM JSON on GPU 0 in a 2-card run does NOT abort the run (still writes receipt for both cards!)
        orig_run_sm = Q.run_sm_health_check
        def _sm_boom_first(bdir, **kw):
            if kw.get("expected_bdf") == "0000:41:00.0":
                raise RuntimeError("corrupt SM JSON")
            return {"passed": True, "gpus": [Q.summarize_sm_health_gpu(_sm_gpu_obj(0, "0000:c1:00.0"))]}
        with mock.patch.object(Q, "run_sm_health_check", side_effect=_sm_boom_first):
            res_2c, _ = helper._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0"), _smi_row(1, "00000000:c1:00.0")],
                sm_by_gpu={},
                remapped_out="00000000:41:00.0, 0, 0, No, No\n00000000:c1:00.0, 0, 0, No, No\n",
                qualify_kwargs={"skip_vram": True, "allow_unverified_sm_count": True},
            )
        self.assertEqual(len(res_2c["cards"]), 2)
        self.assertFalse(res_2c["cards"][0]["passed"])
        self.assertTrue(res_2c["cards"][1]["passed"])
        self.assertTrue(Path(res_2c["report_path"]).is_file())

        # 6. Multi-card --remediate refused up front (never partially saves card 1 then aborts on card 2!)
        with self.assertRaises(ValueError):
            helper._run_qualify_with_fake_host(
                smi_pre=[_smi_row(0, "00000000:41:00.0"), _smi_row(1, "00000000:c1:00.0")],
                sm_by_gpu={},
                qualify_kwargs={"remediate": True, "skip_vram": True},
            )

        # 7. ORIG SURVIVED rem: columns allowed -> verify remediation plan has ZERO column ops!
        ws_rem = ST.FleetWorkspace.open(self.root / "ws_rem_zcol")
        from ten_gb import sim as SIM_MOD
        SIM_MOD.SimMachine.init(ws_rem, preset="clean", card_count=1, start_driverless=True)
        with SIM_MOD.sim_session(ws_rem) as sim_r:
            sbdf = sorted(sim_r.cards)[0]
            from ten_gb import intake as IN_MOD, rir as RIR_MOD
            RIR_MOD.execute_rir_open(sbdf, ws_rem, yes_burn=True, auto_open_plm=True)
            sim_r.reboot(cold=True)
            ink_r = IN_MOD.intake_card_driverless(sbdf, ws_rem)
            ec_r = ink_r["ecid"]
            # Make saved intake represent a booted 0x20F1 A100-40GB card (where column_targets=None would default to 6 column ops!)
            ink_p = Path(ink_r["dump_path"])
            ink_d = json.loads(ink_p.read_text(encoding="utf-8"))
            ink_d["sku_id"] = 0x20F1
            ink_d["pci_device"] = 0x20F1
            ink_d["opt_regs"]["devida"] = "0x000020F1"
            ink_d["opt_regs"]["gfw_boot"] = "0x000003FF"
            ink_d["pci"] = {"subsys_device": "0x145F"}
            ink_p.write_text(json.dumps(ink_d), encoding="utf-8")
            rcpt_p = self.root / "swiff_ok.json"
            rcpt_p.write_text(json.dumps({
                "bdf": sbdf, "ecid": ec_r, "swiff_verified": True,
                "verified_exclude_tpcs": [[2, 3]], "post_swiff_sm_health_passed": True, "post_swiff_faults": 0,
            }), encoding="utf-8")
            rem_res = Q.generate_remediation_plan_for_failing_tpcs(
                ec_r, [{"candidate_gpc": 2, "candidate_tpc": 3}], ws_rem,
                swiff_verified_receipt=rcpt_p, bdf=sbdf,
            )
            rem_plan_d = json.loads(Path(rem_res["plan_path"]).read_text(encoding="utf-8"))
            self.assertEqual(len(rem_plan_d["column"]["ops"]), 0)
            self.assertEqual(rem_plan_d["column"]["selected_targets"], [])



class TestDiagCvdAndSnapshotFreshnessGuards(unittest.TestCase):
    """Covers H2 (persisted Stage 7 [D] snapshot + failure printing), H3 (driverless bench clean error),
    tpc_disable preference on real cold 10 GB dumps, GA100 CLI guard, --all CUDA_VISIBLE_DEVICES preservation,
    and kills all remaining diag t14n / t09_B mutants."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_tpc_disable_preferred_over_tpc_status_on_cold_10g_snapshots(self) -> None:
        """Verify tpc_status undercounts reconfig TPCs by 4 SMs on cold 10 GB dumps; tpc_disable matches driver."""
        cold_10g_snap = {
            "regs": {"GPC_STATUS": "0x01", "GPC_DISABLE": "0x01", "DSOV": "0x1"},
            "per_gpc": {
                # 7 active GPCs: tpc_disable has 0x00 on 6 GPCs + 0x03 on 1 GPC -> 54 TPCs = 108 SMs
                "tpc_disable": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"],
                # tpc_status shows 2 extra reconfig TPCs masked -> 52 TPCs = 104 SMs (wrong!)
                "tpc_status": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03", "0x03"],
            },
        }
        self.assertEqual(Q.extract_expected_sm_count_from_snapshot(cold_10g_snap), 108)

    def test_h2_stage7_diag_persists_snapshot_across_restart_and_prints_failure_reasons(self) -> None:
        """H2 + t14n: persisted post-burn snapshot survives TUI restart; refused/DSOV=0 snaps ignored;
        Stage 7 remote script does NOT add outer flock; failure reasons (card_spec_check) printed clearly."""
        import cimp_ui

        plans_dir = self.root / "plans"
        plans_dir.mkdir()
        pre_snap = plans_dir / "cardA-cold-pre.json"
        pre_snap.write_text(json.dumps({
            "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"},
            "per_gpc": {"tpc_disable": ["0xff", "0xff", "0x00", "0x00", "0x00", "0xff", "0x00", "0x00"]},
            "sm_status_now": 70,
        }), encoding="utf-8")
        post_snap = plans_dir / "cardA-after-cold.json"
        post_snap.write_text(json.dumps({
            "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x01", "GPC_STATUS": "0x01"},
            "per_gpc": {"tpc_disable": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"]},
        }), encoding="utf-8")
        refused_snap = plans_dir / "cardA-after-refused.json"
        refused_snap.write_text(post_snap.read_text(encoding="utf-8"), encoding="utf-8")
        dsov0_snap = plans_dir / "cardA-after-dsov0.json"
        dsov0_snap.write_text(json.dumps({
            "regs": {"DSOV": "0x0", "GPC_DISABLE": "0x01"},
            "per_gpc": {"tpc_disable": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"]},
        }), encoding="utf-8")

        from types import SimpleNamespace
        st1 = SimpleNamespace(profile="bench1", card_label="cardA", snap_path=str(pre_snap), after_snap_path="", info=None, after_info=None, eff={}, cards={}, cimp=None)
        cimp_ui._persist_verified_post_burn_snapshot(st1, str(post_snap))

        # Simulate brand-new TUI session after restart (after_snap_path is empty!)
        st2 = SimpleNamespace(profile="bench1", card_label="cardA", snap_path=str(pre_snap), after_snap_path="", info=None, after_info=None, eff={}, cards={}, cimp=None)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st2), str(post_snap.resolve()))

        # Refused and DSOV=0 snapshots must NEVER be selected even when set directly
        st3 = SimpleNamespace(profile="bench1", card_label="cardB", snap_path=str(pre_snap), after_snap_path=str(refused_snap), info=None, after_info=None, eff={}, cards={}, cimp=None)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st3), "")
        st3.after_snap_path = str(dsov0_snap)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st3), "")

        # Run Stage 7 [D] on fake bench: verify NO outer flock in remote_sh, snapshot staged, and SPEC FAIL printed!
        st2.eff = {"bench_host": "192.0.2.50", "bdf": "0000:41:00.0"}
        st2.cimp = mock.Mock()
        st2.cimp.ssh_base = lambda _e: ["ssh", "root@192.0.2.50"]
        del st2.cimp.bench_env
        del st2.cimp.acquire_controller_lock
        captured_cmd: list[str] = []
        fail_rep = {
            "all_passed": False,
            "passed_cards": 0,
            "total_cards": 1,
            "cards": [{
                "index": 0,
                "bdf": "0000:41:00.0",
                "passed": False,
                "sm_health": {"passed": True, "sm_count": 106},
                "idle_leakage": {"passed": True, "idle_w": 58.0, "status": "OK"},
                "aer": {"aer_readable": True, "has_uncorrectable_aer": False},
                "vram_health": {"status": "PASS", "reasons": []},
                "vram_stress": None,
                "card_spec_check": {"passed": False, "issues": ["sm_count=106 != expected 108"]},
            }],
        }
        import subprocess
        def _fake_runner(cmd, **kw):
            captured_cmd.extend(cmd)
            return subprocess.CompletedProcess(cmd, 0, json.dumps(fail_rep).encode("utf-8"), b"")

        import io as _io
        from contextlib import redirect_stdout
        buf_out = _io.StringIO()
        with redirect_stdout(buf_out):
            rc, _msg = cimp_ui.run_stage7_diag(st2, target_mode="bench", runner=_fake_runner)
        self.assertEqual(rc, 1)
        remote_script = captured_cmd[-1]
        self.assertNotIn("flock", remote_script, "Outer remote flock causes double-flock self-deadlock!")
        self.assertIn("--snapshot", remote_script)
        self.assertIn("SPEC FAIL: sm_count=106 != expected 108", buf_out.getvalue())

    def test_h3_driverless_bench_clean_error_ga100_guard_and_all_preserve_cuda_visible(self) -> None:
        """H3 + LOWs: driverless nvidia-smi failure returns rc=1 + JSON (no traceback); --gpu refuses RTX;
        --gpu 1 prints GPU 1; sm-check --all preserves caller CUDA_VISIBLE_DEVICES; DSOV=0 snapshot refused."""
        import io as _io
        from contextlib import redirect_stderr, redirect_stdout

        # 1. H3: driverless bench nvidia-smi RuntimeError -> clean JSON + rc=1 (no uncaught traceback!)
        out_s, err_s = _io.StringIO(), _io.StringIO()
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=RuntimeError("nvidia-smi failed: driver not loaded")),              redirect_stdout(out_s), redirect_stderr(err_s):
            rc_drv = cimp_diag.main(["qualify", "--skip-vram", "--json", "--state-dir", str(self.root / "ws_drv")])
        self.assertEqual(rc_drv, 1)
        rep_drv = json.loads(out_s.getvalue())
        self.assertFalse(rep_drv["all_passed"])
        self.assertIn("driverless", rep_drv["error"].lower())

        # 2. qualify_fleet default allow_unverified_sm_count MUST be False!
        helper = TestQualifyFleetMultiGpuRemediationAndStage7()
        helper.root = self.root
        res_unv, _ = helper._run_qualify_with_fake_host(
            smi_pre=[_smi_row(0, "00000000:41:00.0")],
            sm_by_gpu={0: _sm_gpu_obj(0, "0000:41:00.0", sms=106)},
            qualify_kwargs={"skip_vram": True},
        )
        self.assertFalse(res_unv["all_passed"])
        self.assertEqual(res_unv["cards"][0]["card_spec_check"]["sm_count_status"], "UNVERIFIED_NO_RECORD")

        # 3. CLI sm-check --gpu <RTX> refused without --all-gpus; --gpu 1 prints "GPU 1" not "GPU 0"!
        fleet = [
            {"index": 0, "bdf": "0000:01:00.0", "name": "NVIDIA RTX 4090", "uuid": "GPU-RTX-0", "is_ga100": False},
            {"index": 1, "bdf": "0000:41:00.0", "name": "NVIDIA A100-PCIE-40GB", "uuid": "GPU-GA100-1", "is_ga100": True},
        ]
        with mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=fleet):
            rc_rtx = cimp_diag.main(["sm-check", "--gpu", "0"])
            self.assertEqual(rc_rtx, 1)
            out_g1 = _io.StringIO()
            fake_sm = {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:41:00.0", "name": "A100", "passed": True, "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": []}]}
            with mock.patch.object(cimp_diag, "run_sm_health_check", return_value=fake_sm), redirect_stdout(out_g1):
                rc_g1 = cimp_diag.main(["sm-check", "--gpu", "1"])
            self.assertEqual(rc_g1, 0)
            self.assertIn("GPU 1 (0000:41:00.0", out_g1.getvalue())

        # 4. sm-check --all preserves caller CUDA_VISIBLE_DEVICES!
        bdir = self.root / "bin_all"
        bdir.mkdir()
        sm_bin = bdir / "sm_health_check"
        good_j = json.dumps({"iters": 1, "self_test": False, "gpus": [_sm_gpu_obj(bdf="0000:41:00.0")]})
        sm_bin.write_text(f"#!/bin/sh\nif [ \"$CUDA_VISIBLE_DEVICES\" != \"GPU-CALLER-ONLY\" ]; then exit 88; fi\nprintf '%s\\n' '{good_j}'\nexit 0\n", encoding="utf-8")
        sm_bin.chmod(0o755)
        with mock.patch.object(Q, "compile_cuda_tool", return_value=sm_bin),              mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "GPU-CALLER-ONLY"}):
            self.assertTrue(Q.run_sm_health_check(bdir, gpu_index=None, iters=1)["passed"])

        # 5. CLI --snapshot with DSOV=0 refused!
        d0_p = self.root / "dsov0.json"
        d0_p.write_text(json.dumps({"regs": {"DSOV": "0x0"}}), encoding="utf-8")
        self.assertEqual(cimp_diag.main(["qualify", "--snapshot", str(d0_p), "--skip-vram"]), 1)

        # 6. Stage 7 [D] scan & validator skip -refused.json (even DSOV=1) and DSOV=0 post-burn captures!
        import cimp_ui
        from types import SimpleNamespace
        ref_dir = self.root / "scan_refused_only"
        ref_dir.mkdir()
        pre_only = ref_dir / "cardR-pre.json"
        pre_only.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        (ref_dir / "cardR-postburn-x-refused.json").write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        (ref_dir / "cardR-postburn-dsov0.json").write_text(json.dumps({"regs": {"DSOV": "0x0", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        st_ref = SimpleNamespace(profile="default", card_label="cardR", snap_path=str(pre_only), after_snap_path="", info=None)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_ref), "")
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(ref_dir / "cardR-postburn-x-refused.json"), str(pre_only)))
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(ref_dir / "cardR-postburn-dsov0.json"), str(pre_only)))




def _smi_card(
    *,
    index: int = 0,
    bdf: str = "0000:41:00.0",
    name: str = "NVIDIA A100 80GB PCIe",
    uuid: str = "GPU-A100-0",
    is_ga100: bool = True,
    pci_device: int | None = None,
    power_w: str = "58.0",
    pstate: str = "P0",
    temp_c: str = "35",
    gen: str = "4",
    max_gen: str = "4",
    width: str = "16",
    max_width: str = "16",
    mem_mib: str = "81920",
) -> dict:
    dev = pci_device if pci_device is not None else (0x20B5 if is_ga100 else 0x27B8)
    return {
        "index": index,
        "bdf": bdf,
        "name": name,
        "uuid": uuid,
        "is_ga100": is_ga100,
        "pci_device": dev,
        "pci.device_id": f"0x{dev:04X}10DE",
        "power.draw": power_w,
        "pstate": pstate,
        "temperature.gpu": temp_c,
        "pcie.link.gen.current": gen,
        "pcie.link.gen.max": max_gen,
        "pcie.link.width.current": width,
        "pcie.link.width.max": max_width,
        "memory.total": mem_mib,
        "ecc.mode.current": "Enabled",
        "ecc.errors.corrected.volatile.dram": "0",
        "ecc.errors.uncorrected.volatile.dram": "0",
        "ecc.errors.corrected.volatile.sram": "0",
        "ecc.errors.uncorrected.volatile.sram": "0",
    }

class TestDiagPcieIdleLeakageAndTargetingGuards(unittest.TestCase):
    """Covers strict fixed idle limits (P8<=P0, cooldown settle, temp_c), PCIe min/max + LnkCap +
    min_pcie_gen/width default & forwarding + Stage 7 [D], GA100 guard on qualify --gpu/--bdf & sm-check --all,
    and full H2 snapshot persistence/selection chain (exact label boundary, timestamp sort, 64-hex SHA, DSOV==1,
    die-ID required, rc=6/8 not persisted, burn/FAULT invalidation, ambiguous last_bdf)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())
        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if c0.startswith(_test_root_str):
                return _real_sub_run(cmd, *a, **kw)
            raise AssertionError(f"Unit tests must never execute external host command: {cmd!r}")
        self._p_sub = mock.patch.object(Q.subprocess, "run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_high2_idle_fixed_limits_p8_le_p0_and_cooldown_settle_poll(self) -> None:
        """Zero thermal inflation on fail limits, P8 <= P0 per class, cooldown settle waits until < 50 C."""
        # Leaky cards hot or cold MUST FAIL!
        for w, t, dev in (
            (80.0, 45.0, 0x20B5), (80.0, 71.0, 0x20B5), (89.0, 75.0, 0x20B5), (94.9, 90.0, 0x20B5),
            (65.0, 40.0, 0x20F1), (78.0, 75.0, 0x20F1),
        ):
            r = Q.classify_idle_leakage(w, pstate="P0", pci_device=dev, temp_c=t)
            self.assertFalse(r["passed"], (w, t, dev, r))
            self.assertEqual(r["status"], "ALARM_LEAKY_BLOCK")
            self.assertEqual(r["temp_c"], t)
            self.assertEqual(r["temp_headroom_w"], 0.0)
            self.assertIn(f"{t:.0f} C", r["note"])

        # 40 GB P8 limits MUST NOT be looser than P0 limits (65 W and 74 W at P8 MUST FAIL!)
        for w_p8 in (60.0, 65.0, 74.0):
            r_p8 = Q.classify_idle_leakage(w_p8, pstate="P8", pci_device=0x20F1, temp_c=40.0)
            self.assertFalse(r_p8["passed"])
            self.assertEqual(r_p8["status"], "ALARM_LEAKY_BLOCK")
        for cls_k in ("a100_40gb", "a100_80gb", "a100"):
            p8_w, p8_a = Q.IDLE_LEAKAGE_THRESHOLDS[cls_k]
            p0_w, p0_a = Q.IDLE_LEAKAGE_THRESHOLDS_P0[cls_k]
            self.assertLessEqual(p8_w, p0_w)
            self.assertLessEqual(p8_a, p0_a)

        # Cooldown settle poll loop in qualify_fleet: 65 C -> sleeps -> cools to 42 C @ 58 W -> PASSES!
        ws = ST.FleetWorkspace.open(self.root / "ws_cool")
        c_hot = _smi_card(bdf="0000:41:00.0", power_w="85.0", pstate="P0", temp_c="65")
        c_cool = _smi_card(bdf="0000:41:00.0", power_w="58.0", pstate="P0", temp_c="42")
        fleet_seq = [[c_hot], [c_cool], [c_cool]]
        sleeps: list[float] = []
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=fleet_seq),              mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),              mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}),              mock.patch.object(Q, "check_pcie_aer", return_value={"aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}),              mock.patch.object(Q, "run_sm_health_check", return_value={"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}),              mock.patch.object(Q, "_parse_pci_device_id", return_value=0x20B5),              mock.patch.object(Q.time, "sleep", side_effect=lambda s: sleeps.append(s)):
            res = Q.qualify_fleet(ws, target_bdf="0000:41:00.0", skip_vram=True, idle_settle_s=30.0, allow_unverified_sm_count=True)
        self.assertTrue(res["all_passed"], res)
        self.assertTrue(len(sleeps) >= 1, "Cooldown settle must sleep while GPU >= 50 C")
        self.assertEqual(res["cards"][0]["idle_leakage"]["temp_c"], 42.0)

    def test_pcie_min_vs_max_lnkcap_width_ga100_guards_and_cli_forwarding(self) -> None:
        """Kills PCIe min->max, LnkCap compare, --min-pcie-gen default/forwarding/range-before-stress,
        --min-pcie-width 16, Stage 7 [D] --min-pcie-gen forwarding, qualify & sm-check --all GA100 guards,
        and ambiguous last_bdf refusal."""
        # 1. min vs max PCIe gen & width + LnkCap + min_pcie_width
        c_g4 = _smi_card(bdf="0000:41:00.0", gen="4", max_gen="4", width="16", max_width="16")
        c_g1 = _smi_card(bdf="0000:41:00.0", gen="1", max_gen="4", width="4", max_width="16")
        aer_g4_x16 = {"lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}
        aer_g1_x8 = {"lnksta": "LnkSta: Speed 2.5GT/s, Width x8", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}
        aer_cap_g2 = {"lnksta": "LnkSta: Speed 8GT/s, Width x16", "lnkcap": "LnkCap: Speed 5GT/s, Width x16", "lnkcap_gen": 2, "lnkcap_width": 16}
        # post_gen=1 with live_gen=4 -> MUST fail (min, not max!)
        s_deg = Q.evaluate_expected_card_specs(c_g4, {"sm_count": 108}, None, 0x20B5, 108, post_card=c_g1, aer=aer_g4_x16)
        self.assertFalse(s_deg["passed"])
        self.assertEqual(s_deg["effective_gen"], 1)
        self.assertEqual(s_deg["effective_width"], 4)
        # aer_gen=1 with live/post=4 -> MUST fail (min, not max!)
        s_aer1 = Q.evaluate_expected_card_specs(c_g4, {"sm_count": 108}, None, 0x20B5, 108, post_card=c_g4, aer=aer_g1_x8)
        self.assertFalse(s_aer1["passed"])
        self.assertEqual(s_aer1["effective_gen"], 1)
        self.assertEqual(s_aer1["effective_width"], 8)
        # LnkCap Gen2 < min_pcie_gen=3 -> MUST fail!
        s_cap2 = Q.evaluate_expected_card_specs(c_g4, {"sm_count": 108}, None, 0x20B5, 108, post_card=c_g4, aer=aer_cap_g2, min_pcie_gen=3)
        self.assertFalse(s_cap2["passed"])
        # x8 on x16 LnkCap -> width_downgraded=True + warning at default min_pcie_width=4, HARD FAIL at min_pcie_width=16!
        c_x8 = _smi_card(bdf="0000:41:00.0", gen="4", max_gen="4", width="8", max_width="16")
        s_w4 = Q.evaluate_expected_card_specs(c_x8, {"sm_count": 108}, None, 0x20B5, 108, post_card=c_x8, aer={"lnksta": "LnkSta: Speed 16GT/s, Width x8", "lnkcap_gen": 4, "lnkcap_width": 16}, min_pcie_width=4)
        self.assertTrue(s_w4["passed"])
        self.assertTrue(s_w4["width_downgraded"])
        self.assertTrue(bool(s_w4["warnings"]))
        s_w16 = Q.evaluate_expected_card_specs(c_x8, {"sm_count": 108}, None, 0x20B5, 108, post_card=c_x8, aer={"lnksta": "LnkSta: Speed 16GT/s, Width x8", "lnkcap_gen": 4, "lnkcap_width": 16}, min_pcie_width=16)
        self.assertFalse(s_w16["passed"])

        # 2. CLI qualify --min-pcie-gen=0 rejected BEFORE running SM check!
        ws = ST.FleetWorkspace.open(self.root / "ws_p2")
        with mock.patch.object(Q, "run_sm_health_check", side_effect=AssertionError("must fail before SM check!")):
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--min-pcie-gen", "0", "--skip-vram"]), 1)

        # 3. CLI qualify --min-pcie-gen default (3 fails Gen1) vs explicit --min-pcie-gen 1 (passes Gen1)!
        c_r1 = _smi_card(bdf="0000:41:00.0", gen="1", max_gen="2", width="8", max_width="16", power_w="55.0", pstate="P0", temp_c="35")
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[c_r1]),              mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),              mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}),              mock.patch.object(Q, "check_pcie_aer", return_value={"aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 2.5GT/s, Width x8", "lnkcap": "LnkCap: Speed 5GT/s, Width x16", "lnkcap_gen": 2, "lnkcap_width": 16}),              mock.patch.object(Q, "run_sm_health_check", return_value={"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}),              mock.patch.object(Q, "_parse_pci_device_id", return_value=0x20B5):
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--bdf", "0000:41:00.0", "--skip-vram", "--allow-unverified-sm-count"]), 1)
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--bdf", "0000:41:00.0", "--skip-vram", "--allow-unverified-sm-count", "--min-pcie-gen", "1"]), 0)

        # 4. GA100 guard on qualify --gpu <non-GA100>, qualify --bdf <non-GA100>, AND sm-check --all!
        rtx = _smi_card(index=0, bdf="0000:01:00.0", name="NVIDIA L4", uuid="GPU-L4-0", is_ga100=False)
        a100 = _smi_card(index=1, bdf="0000:41:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-1", is_ga100=True)
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[rtx, a100]),              mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a100]),              mock.patch.object(Q, "run_sm_health_check", side_effect=AssertionError("must refuse non-GA100 before SM check!")):
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--gpu", "0", "--skip-vram"]), 1)
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--bdf", "0000:01:00.0", "--skip-vram"]), 1)
        seen_vis: list[str | None] = []
        def _cap_sm(_bdir, **kw):
            seen_vis.append(kw.get("cuda_visible_devices"))
            return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:41:00.0", "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}
        with mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a100]),              mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=_cap_sm):
            self.assertEqual(cimp_diag.main(["sm-check", "--all"]), 0)
        self.assertEqual(seen_vis, ["GPU-A100-1"], "sm-check --all without --all-gpus must pin ONLY GA100 UUIDs!")

        # 5. Ambiguous last_bdf (2 cards owning same BDF) MUST NOT fall back to wrong ECID!
        ws_amb = ST.FleetWorkspace.open(self.root / "ws_amb")
        ws_amb.save_card("ECID-A", {"ecid": "ECID-A", "last_bdf": "0000:41:00.0", "expected_sm_count": 108})
        ws_amb.save_card("ECID-B", {"ecid": "ECID-B", "last_bdf": "0000:41:00.0", "expected_sm_count": 122})
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[a100]),              mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),              mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}),              mock.patch.object(Q, "check_pcie_aer", return_value={"aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}),              mock.patch.object(Q, "run_sm_health_check", return_value={"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}),              mock.patch.object(Q, "_parse_pci_device_id", return_value=0x20B5):
            r_amb = Q.qualify_fleet(ws_amb, target_bdf="0000:41:00.0", skip_vram=True)
        self.assertFalse(r_amb["all_passed"])
        self.assertEqual(r_amb["cards"][0]["card_spec_check"]["sm_count_status"], "UNVERIFIED_NO_RECORD")

        # 6. Stage 7 [D] forwards --min-pcie-gen from st.eff in BOTH local and remote modes + prints snapshot!
        import cimp_ui
        from types import SimpleNamespace
        sdir = self.root / "s7_fwd"
        sdir.mkdir()
        snap_post = sdir / "a1-postburn-20261214T120000.json"
        snap_post.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        st_loc = SimpleNamespace(profile="default", card_label="a1", eff={"bdf": "0000:41:00.0", "diag_min_pcie_gen": 1}, cards={}, snap_path="", after_snap_path=str(snap_post), info=None, after_info=None, cimp=None)
        seen_argv: list[list[str]] = []
        with mock.patch.object(cimp_diag, "main", side_effect=lambda av: (seen_argv.append(list(av)), 0)[1]):
            rc_l, msg_l = cimp_ui.run_stage7_diag(st_loc, target_mode="local")
        self.assertEqual(rc_l, 0)
        self.assertIn("--min-pcie-gen", seen_argv[0])
        self.assertEqual(seen_argv[0][seen_argv[0].index("--min-pcie-gen") + 1], "1")
        self.assertIn("a1-postburn-20261214T120000.json", msg_l)
        # Remote bench mode also forwards --min-pcie-gen 2!
        fake_cimp = mock.MagicMock()
        fake_cimp.ssh_base.return_value = ["ssh", "bench109"]
        del fake_cimp.bench_env
        del fake_cimp.acquire_controller_lock
        st_rem = SimpleNamespace(profile="default", card_label="a1", eff={"bench_host": "192.0.2.109", "bdf": "0000:41:00.0", "diag_min_pcie_gen": 2}, cards={}, snap_path="", after_snap_path=str(snap_post), info=None, after_info=None, cimp=fake_cimp)
        rem_cmds: list[list[str]] = []
        def _fake_rem_run(cmd, **kw):
            rem_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"all_passed": True, "passed_cards": 1, "total_cards": 1, "cards": []}).encode(), b"")
        rc_r, msg_r = cimp_ui.run_stage7_diag(st_rem, target_mode="bench", runner=_fake_rem_run)
        self.assertEqual(rc_r, 0)
        self.assertIn("--min-pcie-gen 2", rem_cmds[0][-1])
        self.assertIn("a1-postburn-20261214T120000.json", msg_r)

    def test_h2_full_chain_label_boundary_timestamp_sort_die_id_sha_and_invalidation(self) -> None:
        """Kills ALL H2 mutants: 'a1' vs 'a10' substring bug, timestamp sort vs mtime, persisted record beating
        newer unverified file, empty/bad SHA rejection, missing DSOV rejection, missing die rows rejection,
        -fault.json skip, and invalidation."""
        import cimp_ui
        from types import SimpleNamespace

        def _mk_snap(p: Path, *, dsov=1, gpc="0x00", die_seed: int | None = 1):
            d = {"regs": {"GPC_DISABLE": gpc, "GPC_STATUS": gpc}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
            if dsov is not None:
                d["regs"]["DSOV"] = f"0x{dsov:x}"
            if die_seed is not None:
                d["rows"] = [f"0x{(die_seed * 0x10000 + r):08x}" if 8 <= r < 16 else "0x00000000" for r in range(512)]
            p.write_text(json.dumps(d), encoding="utf-8")
            return p

        # 1. Exact label boundary: card_label="a1" MUST NEVER pick a10-postburn even with newer timestamp/mtime!
        d_lbl = self.root / "h2_lbl"
        d_lbl.mkdir()
        p_pre_a1 = _mk_snap(d_lbl / "a1-pre.json", dsov=1, gpc="0x23", die_seed=None)
        p_a1_old = _mk_snap(d_lbl / "a1-postburn-20261210T100000.json", dsov=1, gpc="0x00", die_seed=None)
        p_a1_new = _mk_snap(d_lbl / "a1-postburn-20261212T100000.json", dsov=1, gpc="0x00", die_seed=None)
        p_a10 = _mk_snap(d_lbl / "a10-postburn-20261215T100000.json", dsov=1, gpc="0x00", die_seed=None)
        p_a1_fault = _mk_snap(d_lbl / "a1-postburn-20261216T100000-fault.json", dsov=1, gpc="0x00", die_seed=None)
        p_a1_nodsov = _mk_snap(d_lbl / "a1-postburn-20261217T100000.json", dsov=None, gpc="0x00", die_seed=None)
        # Set older file's mtime HIGHER than newer filename timestamp -> timestamp in name MUST still win!
        os.utime(str(p_a1_old), (2000000000, 2000000000))
        os.utime(str(p_a1_new), (1700000000, 1700000000))
        os.utime(str(p_a10), (2100000000, 2100000000))
        st_a1 = SimpleNamespace(profile="default", card_label="a1", snap_path=str(p_pre_a1), after_snap_path="", info=None)
        picked = cimp_ui._select_post_burn_diag_snapshot(st_a1)
        self.assertEqual(os.path.abspath(picked), os.path.abspath(str(p_a1_new)))
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(p_a1_fault), str(p_pre_a1)))
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(p_a1_nodsov), str(p_pre_a1)))

        # 2. Die-ID matching: foreign die & missing-die-rows files MUST be rejected when expected_die_sha is known!
        d_die = self.root / "h2_die"
        d_die.mkdir()
        p_pre_d1 = _mk_snap(d_die / "a12-pre.json", dsov=1, gpc="0x23", die_seed=1)
        p_good_d1 = _mk_snap(d_die / "a12-postburn-20261213T201621.json", dsov=1, gpc="0x00", die_seed=1)
        p_bad_d2 = _mk_snap(d_die / "a12-postburn-29991231T000000.json", dsov=1, gpc="0x00", die_seed=2)
        p_nodie = _mk_snap(d_die / "a12-postburn-29991230T000000.json", dsov=1, gpc="0x00", die_seed=None)
        st_d1 = SimpleNamespace(profile="default", card_label="a12", snap_path=str(p_pre_d1), after_snap_path="", info=None)
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st_d1)), os.path.abspath(str(p_good_d1)))

        # 3. Persisted verified_postburn_<card>.json beats newer unverified file; empty SHA rejected; invalidation removes it!
        p_unverif_d1 = _mk_snap(d_die / "a12-postburn-20261220T000000.json", dsov=1, gpc="0x00", die_seed=1)
        cimp_ui._persist_verified_post_burn_snapshot(st_d1, str(p_good_d1))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st_d1)), os.path.abspath(str(p_good_d1)))
        # Empty sha256 in persisted meta MUST FAIL CLOSED (never fall back to unverified scan files!)
        mp = Path(cimp_ui._diag_verified_snap_meta_path("default", "a12"))
        md = json.loads(mp.read_text(encoding="utf-8"))
        md["sha256"] = ""
        mp.write_text(json.dumps(md), encoding="utf-8")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_d1), "")
        # Re-persist then invalidate -> meta file deleted!
        cimp_ui._persist_verified_post_burn_snapshot(st_d1, str(p_good_d1))
        self.assertTrue(mp.is_file())
        cimp_ui._invalidate_verified_post_burn_snapshot(st_d1)
        self.assertEqual(json.loads(mp.read_text(encoding="utf-8")).get("status"), "invalidated")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_d1), "")



class TestDiagSettingsSettleAndMixedVersionGuards(unittest.TestCase):
    """Covers persisted_boot_blocked burnstate check, sm-check --all CUDA_VISIBLE_DEVICES
    intersection), #7 ([D] rc gate + persisted invalidation blocking fallback scan + symlink/future-ts),
    #8 (cimp.py SETTINGS/CARD_KEYS + --idle-settle 600 forwarding + finite validation + unreadable temp),
    and diagnostic edge cases (is_ga100 RTX A1000, SPEC WARN width_downgraded, conflicting flags)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        (self.root / "empty_sysfs").mkdir(exist_ok=True)
        self._p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG": str(self.root / "cimp_cfg" / "config.json"),
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_nvcc = mock.patch.object(
            Q, "compile_cuda_tool", side_effect=AssertionError("Unit tests must never compile/run real CUDA tools")
        )
        _real_sub_run = subprocess.run
        _test_root_str = str(self.root.resolve())

        def _guarded_sub_run(cmd, *a, **kw):
            c0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if not c0.startswith(_test_root_str):
                raise AssertionError(f"Unmocked external subprocess call blocked in unit test: {cmd!r}")
            return _real_sub_run(cmd, *a, **kw)

        self._p_sub = mock.patch("subprocess.run", side_effect=_guarded_sub_run)
        self._p_sysfs.start()
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self._p_nvcc.start()
        _orig_gpc_ecid = Q._read_live_ecid_for_remediation
        def _sim_only_gpc_ecid(bdf_arg):
            from ten_gb.sim import active_sim as _as
            if _as() is not None:
                return _orig_gpc_ecid(bdf_arg)
            return None
        self._p_gpc = mock.patch.object(Q, "_read_live_ecid_for_remediation", side_effect=_sim_only_gpc_ecid)
        self._p_gpc.start()
        self.addCleanup(self._p_gpc.stop)
        self._p_sub.start()
        self.addCleanup(self._p_sub.stop)
        self.addCleanup(self._p_nvcc.stop)
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self._p_sysfs.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_medium5_persisted_boot_blocked_corrupt_and_cycled_preserve_verified_snap(self) -> None:
        """corrupt burnstate immediately returns _CORRUPT_BURNSTATE_MSG without SSH and invalidates snap;
        normal cycled armed_boot_id NEVER deletes verified_postburn_<card>.json!"""
        import cimp as cimp_mod
        import cimp_ui

        snap_dir = self.root / "m5_snaps"
        snap_dir.mkdir()
        p_pre = snap_dir / "a1-pre.json"
        p_post = snap_dir / "a1-postburn-20261216T120000.json"
        p_pre.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        p_post.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")

        with mock.patch.object(cimp_ui.cb, "_git_head", return_value="0" * 40):
            st = cimp_ui.UIState(cimp_mod, "default", card_label="a1", snap_path=str(p_pre), start_stage=7)
        cimp_ui._persist_verified_post_burn_snapshot(st, str(p_post))
        meta_p = Path(cimp_ui._diag_verified_snap_meta_path("default", "a1"))
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8")).get("status"), "verified")

        # 1. Normal cycled burnstate: armed_boot_id != cycled_boot_id -> NOT blocked AND verified snap stays intact!
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "bid-1", "cycled_boot_id": "bid-2"}),              mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-2"):
            blk, msg = st.persisted_boot_blocked()
        self.assertFalse(blk, msg)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8")).get("status"), "verified",
                         "normal cycled gate check must NEVER delete/invalidate verified_postburn_<card>.json!")
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st)), os.path.abspath(str(p_post)))

        # 2. Corrupt burnstate: returns exact _CORRUPT_BURNSTATE_MSG, sets require_cold_cycle=True, invalidates snap, 0 SSH!
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "__corrupt__", "cycled_boot_id": ""}),              mock.patch.object(cimp_ui, "read_bench_boot_id", side_effect=AssertionError("corrupt burnstate must NOT SSH!")):
            blk_c, msg_c = st.persisted_boot_blocked()
        self.assertTrue(blk_c)
        self.assertTrue(st.require_cold_cycle)
        self.assertEqual(msg_c, cimp_ui._CORRUPT_BURNSTATE_MSG)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8")).get("status"), "invalidated")

    def test_medium6_sm_check_all_intersects_caller_cuda_visible_devices(self) -> None:
        """sm-check --all intersects caller CUDA_VISIBLE_DEVICES with GA100 UUIDs (never widens!)."""
        rtx = _smi_card(index=0, bdf="0000:01:00.0", name="NVIDIA L4", uuid="GPU-L4-0", is_ga100=False)
        a1 = _smi_card(index=1, bdf="0000:41:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-1", is_ga100=True)
        a2 = _smi_card(index=2, bdf="0000:81:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-2", is_ga100=True)
        seen_vis: list[str | None] = []

        def _cap_sm(_bdir, **kw):
            seen_vis.append(kw.get("cuda_visible_devices"))
            return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:41:00.0", "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}

        # Caller pinned to GPU-A100-1 ONLY -> must NOT widen to GPU-A100-2!
        with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "GPU-A100-1"}),              mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a1, a2]),              mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=_cap_sm):
            self.assertEqual(cimp_diag.main(["sm-check", "--all"]), 0)
        self.assertEqual(seen_vis, ["GPU-A100-1"], "sm-check --all must intersect caller CUDA_VISIBLE_DEVICES!")

        # numeric index "2" WITHOUT CUDA_DEVICE_ORDER=PCI_BUS_ID MUST refuse!
        seen_vis.clear()
        env_no_ord = {k: v for k, v in os.environ.items() if k != "CUDA_DEVICE_ORDER"}
        env_no_ord["CUDA_VISIBLE_DEVICES"] = "2"
        with mock.patch.dict(os.environ, env_no_ord, clear=True), \
             mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a1, a2]), \
             mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=AssertionError("must refuse without PCI_BUS_ID!")):
            self.assertNotEqual(cimp_diag.main(["sm-check", "--all"]), 0)
        # WITH CUDA_DEVICE_ORDER=PCI_BUS_ID, index "2" intersects to GPU-A100-2 only!
        with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "2", "CUDA_DEVICE_ORDER": "PCI_BUS_ID"}), \
             mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a1, a2]), \
             mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=_cap_sm):
            self.assertEqual(cimp_diag.main(["sm-check", "--all"]), 0)
        self.assertEqual(seen_vis, ["GPU-A100-2"])

        # Caller pinned ONLY to non-GA100 L4 or empty string -> REFUSED with 0 CUDA calls!
        for bad_vis in ("GPU-L4-0", "", "None"):
            with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": bad_vis}),                  mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=[rtx, a1, a2]),                  mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=AssertionError("must refuse!")):
                self.assertEqual(cimp_diag.main(["sm-check", "--all"]), 1)

    def test_medium7_diag_rc_gate_blocks_fallback_scan_in_session_and_after_restart(self) -> None:
        """failed/partial verify (rc 1/3/6/8) or bad-pair blocks fallback scan BOTH in-session AND after restart;
        symlinks and far-future filename timestamps are rejected."""
        import cimp_ui
        from types import SimpleNamespace

        sdir = self.root / "m7_snaps"
        sdir.mkdir()
        p_pre = sdir / "b1-pre.json"
        p_good = sdir / "b1-postburn-20261215T100000.json"
        p_fail = sdir / "b1-postburn-20261216T120000.json"
        p_future = sdir / "b1-postburn-20991231T235959.json"
        for fp, gpc in ((p_pre, "0x23"), (p_good, "0x00"), (p_fail, "0x00"), (p_future, "0x00")):
            fp.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": gpc, "GPC_STATUS": gpc}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")

        # 1. In-session verify_rc in (1, 3, 6, 8) MUST return "" even when valid postburn files exist on disk!
        for bad_rc in (1, 3, 6, 8):
            st_bad = SimpleNamespace(profile="default", card_label="b1", snap_path=str(p_pre), after_snap_path=str(p_fail), verify_rc=bad_rc, info=None)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_bad), "", f"rc={bad_rc} must return empty!")

        # 2. Fresh card invalidated by failed verify -> post-restart MUST NOT fall back to p_fail!
        st_fresh = SimpleNamespace(profile="default", card_label="b1", snap_path=str(p_pre), after_snap_path="", verify_rc=None, info=None)
        cimp_ui._invalidate_verified_post_burn_snapshot(st_fresh, rejected_path=str(p_fail), reason="verify_rc_6")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_fresh), "", "invalidated meta must stop fallback scan after restart!")

        # 3. Prior passing verify followed by bad-pair invalidation -> post-restart returns ""!
        cimp_ui._persist_verified_post_burn_snapshot(st_fresh, str(p_good))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st_fresh)), os.path.abspath(str(p_good)))
        cimp_ui._invalidate_verified_post_burn_snapshot(st_fresh, rejected_path=str(p_fail), reason="bad_pair_verify_refused")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_fresh), "")

        # 4. Symlinked postburn file rejected & far-future timestamp 2099 loses to real timestamp!
        sdir2 = self.root / "m7_clean"
        sdir2.mkdir()
        p_pre2 = sdir2 / "c9-pre.json"
        p_real = sdir2 / "c9-postburn-20261215T100000.json"
        p_fut2 = sdir2 / "c9-postburn-20991231T235959.json"
        p_sym = sdir2 / "c9-postburn-20261216T100000.json"
        p_pre2.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        p_real.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        p_fut2.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        p_sym.symlink_to(p_real)
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(p_sym), str(p_pre2)))
        st_c9 = SimpleNamespace(profile="default", card_label="c9", snap_path=str(p_pre2), after_snap_path="", verify_rc=None, info=None)
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st_c9)), os.path.abspath(str(p_real)))

        # 5. End-to-end run_cold_verify_capture() rc=6 (RC_PARTIAL) AND bad-pair invalidation!
        # Kills M7_persist_rc_any, M7_invalidate_non_ok_removed, and M7_bad_pair_invalidate_removed!
        import cimp as cimp_mod
        import cimp_burn as cb_mod
        import cimp_plan as cp_mod
        import vfi_burn as vb_mod
        sdir_e2e = self.root / "m7_e2e"
        sdir_e2e.mkdir()
        p_pre_e2e = sdir_e2e / "e1-pre.json"
        p_plan_e2e = sdir_e2e / "e1-plan.json"
        p_good_e2e = sdir_e2e / "e1-postburn-20261215T100000.json"
        snap_pre_obj = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        snap_after_obj = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        p_pre_e2e.write_text(json.dumps(snap_pre_obj), encoding="utf-8")
        p_plan_e2e.write_text(json.dumps({"records": [], "targets": {}}), encoding="utf-8")
        p_good_e2e.write_text(json.dumps(snap_after_obj), encoding="utf-8")
        # Also place an older unrejected <label>-postburn-<ts>.json directly in plans/ so any fallthrough to Step 3 scan is caught!
        p_stale_in_plans = Path(cimp_mod.profile_dir("default")) / "plans" / "e1-postburn-20261215T010101Z.json"
        p_stale_in_plans.parent.mkdir(parents=True, exist_ok=True)
        p_stale_in_plans.write_text(json.dumps(snap_after_obj), encoding="utf-8")
        cimp_mod.main(["config", "--yes", "--set", "bench_host=192.0.2.1", "--set", "bench_mac=00:00:5e:dd:ee:ff"])
        with mock.patch.object(cimp_ui.cb, "_git_head", return_value="0" * 40):
            st_e2e = cimp_ui.UIState(cimp_mod, "default", card_label="e1", snap_path=str(p_pre_e2e), plan_path=str(p_plan_e2e), start_stage=7)
        st_e2e.plan_path = str(p_plan_e2e)
        st_e2e.snap_path = str(p_pre_e2e)
        # Seed a prior passing verified snapshot
        cimp_ui._persist_verified_post_burn_snapshot(st_e2e, str(p_good_e2e))
        st_e2e.cold_cycled = True
        st_e2e.cycle_boot_id = "bid-cyc-m7"
        st_e2e.last_burn_rc_for_verify = vb_mod.RC_ABORTED
        v_called: list[str] = []
        def _fake_verify_rc6(_cm, a):
            v_called.append(str(a.after))
            Path(a.after).parent.mkdir(parents=True, exist_ok=True)
            Path(a.after).write_text(json.dumps(snap_after_obj), encoding="utf-8")
            return vb_mod.RC_PARTIAL
        with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-cyc-m7"), \
             mock.patch.object(st_e2e, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st_e2e.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st_e2e, "_get_verify_required", return_value=None), \
             mock.patch.object(cb_mod, "cmd_verify", side_effect=_fake_verify_rc6):
            st_e2e.run_cold_verify_capture()
        self.assertEqual(len(v_called), 1, f"run_cold_verify_capture must reach cmd_verify: status={st_e2e.status_msg!r}")
        # Simulate TUI restart (verify_rc=None, after_snap_path="") -> MUST return "" (not p_good_e2e and not the rc=6 capture)!
        st_e2e_rest = SimpleNamespace(profile="default", card_label="e1", snap_path=str(p_pre_e2e), after_snap_path="", verify_rc=None, info=None)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_e2e_rest), "", "RC_PARTIAL verify MUST invalidate prior verified snap and block fallback!")

        # Re-seed passing verified snapshot, then trigger bad-pair DSOV=1 capture -> MUST record saved_after in rejected_paths and return "" after restart!
        cimp_ui._persist_verified_post_burn_snapshot(st_e2e, str(p_good_e2e))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st_e2e_rest)), os.path.abspath(str(p_good_e2e)))
        st_e2e.cold_cycled = True
        st_e2e.cycle_boot_id = "bid-cyc-bp"
        vr_badpair = {
            "active": True, "card": "e1", "burn_boot_id": "bid-burn-bp",
            "plan_sha256": "0" * 64, "snapshot_sha256": "1" * 64, "rc": 0,
        }
        bp_saved: list[str] = []
        def _fake_cap_bp(_cm, _prof, _eff, _cards, **kw):
            out_p = Path(kw["out_path"])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(snap_after_obj), encoding="utf-8")
            bp_saved.append(os.path.abspath(str(out_p)))
            return str(out_p)
        with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-cyc-bp"), \
             mock.patch.object(st_e2e, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st_e2e.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st_e2e, "_get_verify_required", return_value=vr_badpair), \
             mock.patch.object(cimp_ui, "_bench_locked", return_value=contextlib.nullcontext()), \
             mock.patch.object(cp_mod, "capture_cold_snapshot", side_effect=_fake_cap_bp), \
             mock.patch.object(cp_mod, "record_verify_attempt"):
            st_e2e.run_cold_verify_capture()
        self.assertEqual(len(bp_saved), 1, f"bad-pair must capture DSOV=1 snap: status={st_e2e.status_msg!r}")
        meta_bp = json.loads(Path(cimp_ui._diag_verified_snap_meta_path("default", "e1")).read_text(encoding="utf-8"))
        self.assertIn(bp_saved[0], meta_bp.get("rejected_paths") or [], "Bad-pair DSOV=1 capture MUST record rejected_path!")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_e2e_rest), "", "Bad-pair DSOV=1 capture MUST invalidate prior verified snap and block fallback!")

    def test_medium8_settings_settle_forwarding_validation_and_diag_lows(self) -> None:
        """cimp config --set diag_min_pcie_gen/width/idle_settle_s, Stage 7 [D] --idle-settle 600
        forwarding, reject negative/NaN/inf settle, unreadable temp waits during settle, is_ga100 rejects RTX A1000,
        SPEC WARN width_downgraded printed, and conflicting CLI flags refused."""
        import cimp as cimp_mod
        import cimp_ui
        import io as _io
        from contextlib import redirect_stdout
        from types import SimpleNamespace

        # 1. cimp config --yes --set diag_min_pcie_gen/width/idle_settle_s (profile + card level) + resolve()!
        rc_cfg = cimp_mod.main([
            "config", "--yes",
            "--set", "diag_min_pcie_gen=1",
            "--set", "diag_min_pcie_width=8",
            "--set", "diag_idle_settle_s=450",
            "--set", "card.a1.diag_min_pcie_gen=2",
        ])
        self.assertEqual(rc_cfg, 0)
        eff, _src, cards = cimp_mod.resolve("default")
        self.assertEqual(eff["diag_min_pcie_gen"], 1)
        self.assertEqual(eff["diag_min_pcie_width"], 8)
        self.assertEqual(eff["diag_idle_settle_s"], 450)
        self.assertEqual(cards["a1"]["diag_min_pcie_gen"], 2)
        # Invalid values refused cleanly!
        for bad_kv in ("diag_min_pcie_gen=5", "diag_min_pcie_width=2", "diag_idle_settle_s=-1", "diag_idle_settle_s=9999"):
            with self.assertRaises(SystemExit):
                cimp_mod.main(["config", "--yes", "--set", bad_kv])

        # 2. Stage 7 [D] forwards --idle-settle (default 600 and custom 450) in BOTH local and remote modes!
        sdir = self.root / "m8_s7"
        sdir.mkdir()
        sp = sdir / "a1-postburn-20261216T120000.json"
        sp.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
        st_def = SimpleNamespace(profile="default", card_label="a1", eff={"bdf": "0000:41:00.0"}, cards={}, snap_path="", after_snap_path=str(sp), info=None, after_info=None, cimp=None)
        seen_av: list[list[str]] = []
        with mock.patch.object(cimp_diag, "main", side_effect=lambda av: (seen_av.append(list(av)), 0)[1]):
            rc_l, _ = cimp_ui.run_stage7_diag(st_def, target_mode="local")
        self.assertEqual(rc_l, 0)
        self.assertIn("--idle-settle", seen_av[0])
        self.assertEqual(seen_av[0][seen_av[0].index("--idle-settle") + 1], "600")
        # Remote bench mode forwards --idle-settle 450!
        fake_cimp = mock.MagicMock()
        fake_cimp.ssh_base.return_value = ["ssh", "bench181"]
        del fake_cimp.bench_env
        del fake_cimp.acquire_controller_lock
        st_rem = SimpleNamespace(profile="default", card_label="a1", eff={"bench_host": "192.0.2.181", "bdf": "0000:41:00.0", "diag_min_pcie_gen": 1, "diag_idle_settle_s": 450}, cards={}, snap_path="", after_snap_path=str(sp), info=None, after_info=None, cimp=fake_cimp)
        rem_cmds: list[list[str]] = []
        def _fake_rem(cmd, **kw):
            rem_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"all_passed": True, "passed_cards": 1, "total_cards": 1, "cards": []}).encode(), b"")
        rc_r, _ = cimp_ui.run_stage7_diag(st_rem, target_mode="bench", runner=_fake_rem)
        self.assertEqual(rc_r, 0)
        self.assertIn("--idle-settle 450", rem_cmds[0][-1])

        # 3. qualify_fleet rejects negative, NaN, inf, and >3600 idle_settle_s BEFORE any GPU work!
        ws = ST.FleetWorkspace.open(self.root / "ws_m8")
        for bad_s in (-1.0, float("nan"), float("inf"), float("-inf"), 3601.0):
            with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=AssertionError("must fail before nvidia-smi!")):
                with self.assertRaises(ValueError):
                    Q.qualify_fleet(ws, idle_settle_s=bad_s, skip_vram=True)

        # 4. Unreadable temp ("[N/A]") waits during settle rather than passing as 0 C cool!
        c_na = _smi_card(bdf="0000:41:00.0", power_w="55.0", pstate="P0", temp_c="[N/A]")
        c_cool = _smi_card(bdf="0000:41:00.0", power_w="55.0", pstate="P0", temp_c="38")
        sleeps_na: list[float] = []
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=[[c_na], [c_cool], [c_cool]]),              mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),              mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}),              mock.patch.object(Q, "check_pcie_aer", return_value={"aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}),              mock.patch.object(Q, "run_sm_health_check", return_value={"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}),              mock.patch.object(Q.time, "sleep", side_effect=lambda s: sleeps_na.append(s)):
            r_na = Q.qualify_fleet(ws, target_bdf="0000:41:00.0", skip_vram=True, idle_settle_s=20.0, allow_unverified_sm_count=True)
        self.assertTrue(r_na["all_passed"])
        self.assertTrue(len(sleeps_na) >= 1, "Unreadable temperature [N/A] must NOT count as 0 C cool!")

        # 5. is_ga100 name fallback rejects "NVIDIA RTX A1000" while matching "NVIDIA A100 80GB PCIe"!
        fake_csv = (
            "0, GPU-A1000, 00000000:01:00.0, N/A, NVIDIA RTX A1000, P8, 8192, Disabled, 0, 0, 0, 0, 0, 0, 4, 4, 16, 16, 10.0, 50.0, 20.0, 50.0, 30, 300, 405\n"
            "1, GPU-A100, 00000000:41:00.0, N/A, NVIDIA A100 80GB PCIe, P0, 81920, Enabled, 0, 0, 0, 0, 0, 0, 4, 4, 16, 16, 55.0, 300.0, 100.0, 300.0, 35, 210, 1593\n"
        )
        with mock.patch.object(Q.subprocess, "run", return_value=subprocess.CompletedProcess(["nvidia-smi"], 0, fake_csv, "")),              mock.patch.object(Q, "_parse_pci_device_id", return_value=None):
            rows_ga = Q.query_nvidia_smi_fleet()
        self.assertFalse(rows_ga[0]["is_ga100"], "RTX A1000 must NOT match is_ga100!")
        self.assertTrue(rows_ga[1]["is_ga100"])

        # 6. SPEC WARN printed on width_downgraded + conflicting CLI target flags refused!
        c_x8 = _smi_card(bdf="0000:41:00.0", gen="4", max_gen="4", width="8", max_width="16", power_w="55.0", pstate="P0", temp_c="35")
        buf_w = _io.StringIO()
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[c_x8]),              mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),              mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}),              mock.patch.object(Q, "check_pcie_aer", return_value={"aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x8", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}),              mock.patch.object(Q, "run_sm_health_check", return_value={"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}),              redirect_stdout(buf_w):
            self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--bdf", "0000:41:00.0", "--skip-vram", "--allow-unverified-sm-count"]), 0)
        self.assertIn("SPEC WARN:", buf_w.getvalue())
        self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--all", "--gpu", "0", "--skip-vram"]), 1)
        self.assertEqual(cimp_diag.main(["qualify", "--state-dir", str(ws.root), "--bdf", "0000:41:00.0", "--gpu", "0", "--skip-vram"]), 1)
        self.assertEqual(cimp_diag.main(["sm-check", "--all", "--gpu", "0"]), 1)


    def test_cvd_stop_invalid_qualify_all_card_width_and_burn_inval(self) -> None:
        """Covers CUDA_DEVICE_ORDER + stop-at-invalid, qualify --all / bare CVD,
        #5 (per-card diag_min_pcie_width), #6 (stale verified snap invalidated on burn start / DSOV!=1 / SystemExit),
        #7 (settle-refresh wrong-GPU filter, GA100 allowlist, vram-stress mutex/guard, real resolve() defaults,
        scan/record/hardlink/future-ts/label checks, CMP idle limits), and P07 (__unsupported_format__)."""
        import cimp as cimp_mod
        import cimp_burn as cb_mod
        import cimp_diag
        import cimp_ui
        from types import SimpleNamespace
        from ten_gb import state as ST

        # 1. stop at first invalid/empty/MIG token (never widen!)
        rtx = _smi_card(index=0, bdf="0000:01:00.0", name="NVIDIA L4", uuid="GPU-L4-0", is_ga100=False)
        a1 = _smi_card(index=1, bdf="0000:41:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-1", is_ga100=True)
        a2 = _smi_card(index=2, bdf="0000:61:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-2", is_ga100=True)
        fleet = [rtx, a1, a2]
        for cvd_stop, extra_env in (
            ("2,bogus,1", {"CUDA_DEVICE_ORDER": "PCI_BUS_ID"}),
            ("2,,1", {"CUDA_DEVICE_ORDER": "PCI_BUS_ID"}),
            ("GPU-A100-2,MIG-abc-0,GPU-A100-1", {}),
        ):
            seen_u: list[str | None] = []
            def _cap_s(_bd, **kw):
                seen_u.append(kw.get("cuda_visible_devices"))
                return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:61:00.0", "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}
            env_t = {"CUDA_VISIBLE_DEVICES": cvd_stop, **extra_env}
            with mock.patch.dict(os.environ, env_t), \
                 mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=fleet), \
                 mock.patch.object(cimp_diag, "run_sm_health_check", side_effect=_cap_s):
                self.assertEqual(cimp_diag.main(["sm-check", "--all"]), 0, f"stop-at-invalid failed for {cvd_stop!r}")
            self.assertEqual(seen_u, ["GPU-A100-2"], f"{cvd_stop!r} must stop at invalid token, got {seen_u}")

        # 2. qualify --all AND bare qualify MUST honor caller CUDA_VISIBLE_DEVICES!
        ws_q = ST.FleetWorkspace.open(self.root / "ws_r7_cvd")
        for inc_all in (False, True):
            seen_bdfs: list[str] = []
            def _cap_q_sm(_bd, **kw):
                seen_bdfs.append(str(kw.get("expected_bdf")))
                return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": kw.get("expected_bdf"), "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}
            with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "GPU-A100-2"}), \
                 mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fleet), \
                 mock.patch.object(Q, "query_remapped_rows_status", return_value={"ok": True, "available": True, "rows": {"0000:61:00.0": {"correctable": 0, "uncorrectable": 0, "pending": False, "failed": False}}}), \
                 mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
                 mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "aer_clean": True, "cur_gen": 4, "cur_width": 16, "lnkcap_gen": 4, "lnkcap_width": 16}), \
                 mock.patch.object(Q, "run_sm_health_check", side_effect=_cap_q_sm):
                res_cvd = Q.qualify_fleet(ws_q, include_all_gpus=inc_all, skip_vram=True, allow_unverified_sm_count=True)
            self.assertEqual(seen_bdfs, ["0000:61:00.0"], f"qualify CVD (include_all={inc_all}): must only stress GPU-A100-2, saw {seen_bdfs}")
            self.assertEqual(res_cvd["total_cards"], 1)

        # 3. settle-refresh filter MUST NOT adopt whole refreshed fleet (exact [D] argv --bdf A100@41 --idle-settle 600)!
        a1_hot = dict(a1)
        a1_hot["temperature.gpu"] = "65"
        a1_cool = dict(a1)
        a1_cool["temperature.gpu"] = "42"
        rtx_cool = dict(rtx)
        rtx_cool["temperature.gpu"] = "38"
        a2_cool = dict(a2)
        a2_cool["temperature.gpu"] = "40"
        smi_seq = [
            [rtx_cool, a1_hot, a2_cool],
            [rtx_cool, a1_cool, a2_cool],
            [rtx_cool, a1_cool, a2_cool],
        ]
        smi_it = iter(smi_seq)
        seen_settle_bdfs: list[str] = []
        def _cap_settle_sm(_bd, **kw):
            seen_settle_bdfs.append(str(kw.get("expected_bdf")))
            return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": kw.get("expected_bdf"), "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=lambda: next(smi_it, smi_seq[-1])), \
             mock.patch.object(Q.time, "sleep", lambda _s: None), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value={"ok": True, "available": True, "rows": {"0000:41:00.0": {"correctable": 0, "uncorrectable": 0, "pending": False, "failed": False}}}), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "aer_clean": True, "cur_gen": 4, "cur_width": 16, "lnkcap_gen": 4, "lnkcap_width": 16}), \
             mock.patch.object(Q, "run_sm_health_check", side_effect=_cap_settle_sm):
            res_st = Q.qualify_fleet(ws_q, target_bdf="0000:41:00.0", idle_settle_s=600.0, skip_vram=True, allow_unverified_sm_count=True)
        self.assertEqual(seen_settle_bdfs, ["0000:41:00.0"], f"settle refresh MUST NOT leak other GPUs: {seen_settle_bdfs}")
        self.assertEqual(res_st["total_cards"], 1)

        # 4. GA100 allowlist excludes L4/RTX/Blackwell; vram-stress refuses --bdf+--gpu AND non-GA100; CMP idle limits strict!
        for non_ga_did in (0x27B8, 0x2684, 0x28B8, 0x2BB1):
            self.assertNotIn(non_ga_did, Q.GA100_PCI_DEVICES)
        with self.assertRaises(ValueError):
            cimp_diag._cmd_vram_stress(cimp_diag.build_parser().parse_args(["vram-stress", "--bdf", "0000:41:00.0", "--gpu", "0"]))
        with mock.patch.object(cimp_diag, "query_nvidia_smi_fleet", return_value=fleet):
            self.assertNotEqual(cimp_diag.main(["vram-stress", "--bdf", "0000:01:00.0"]), 0)
        # CMP idle P8 limits (48/60 W): 61 W MUST fail, 50 W MUST warn!
        r_c61 = Q.classify_idle_leakage(61.0, name="CMP 170HX", pci_device=0x20C2, pstate="P8", temp_c=40.0)
        r_c50 = Q.classify_idle_leakage(50.0, name="CMP 170HX", pci_device=0x20C2, pstate="P8", temp_c=40.0)
        self.assertFalse(r_c61["passed"], f"CMP 61W @ P8 must FAIL: {r_c61}")
        self.assertIn("WARN", str(r_c50.get("status", "")), f"CMP 50W @ P8 must WARN: {r_c50}")

        # 5. Real cimp.resolve() defaults (gen=3, width=4, settle=600) AND per-card diag_min_pcie_width=16!
        eff_def, _src_def, _cards_def = cimp_mod.resolve("default")
        self.assertEqual(eff_def.get("diag_min_pcie_gen"), 3)
        self.assertEqual(eff_def.get("diag_min_pcie_width"), 4)
        self.assertEqual(eff_def.get("diag_idle_settle_s"), 600)
        self.assertEqual(cimp_mod.main(["config", "--yes", "--set", "card.a1.diag_min_pcie_width=16"]), 0)
        eff_c, _sc, cards_c = cimp_mod.resolve("default")
        self.assertEqual(cards_c["a1"].get("diag_min_pcie_width"), 16)
        st_w = SimpleNamespace(
            cimp=cimp_mod, profile="default", card_label="a1",
            eff=dict(eff_c, bench_host=""),
            cards=cards_c,
            info={"bdf": "0000:41:00.0"}, after_info=None, snap_path="", after_snap_path="",
            verify_rc=None, session_sshpass="",
        )
        got_local_argv: list[list[str]] = []
        with mock.patch.object(cimp_diag, "main", side_effect=lambda av: (got_local_argv.append(list(av)), 0)[1]):
            rc_w, _msg_w = cimp_ui.run_stage7_diag(st_w)
        self.assertEqual(rc_w, 0)
        self.assertIn("--min-pcie-width", got_local_argv[0])
        self.assertEqual(got_local_argv[0][got_local_argv[0].index("--min-pcie-width") + 1], "16", "per-card diag_min_pcie_width=16 must be forwarded!")

        # 6. SystemExit/DSOV/burn-start invalidation and edge guards (hardlink, missing card_label, now+20h timestamp, SystemExit/DSOV!=1/burn-start invalidation)!
        p_pre7 = self.root / "r7_pre.json"
        p_plan7 = self.root / "r7_plan.json"
        p_good7 = self.root / "r7_good_postburn.json"
        snap_pre7 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23", "GPC_STATUS": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        snap_post7 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00", "GPC_STATUS": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        p_pre7.write_text(json.dumps(snap_pre7), encoding="utf-8")
        p_plan7.write_text(json.dumps({"records": [], "targets": {}}), encoding="utf-8")
        p_good7.write_text(json.dumps(snap_post7), encoding="utf-8")
        cimp_mod.main(["config", "--yes", "--set", "bench_host=192.0.2.1", "--set", "bench_mac=00:00:5e:dd:ee:ff"])
        with mock.patch.object(cimp_ui.cb, "_git_head", return_value="0" * 40):
            st7 = cimp_ui.UIState(cimp_mod, "default", card_label="r7", snap_path=str(p_pre7), plan_path=str(p_plan7), start_stage=7)
        # P07: __unsupported_format__ MUST block and require cold cycle!
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "__unsupported_format__"}):
            blk_uf, msg_uf = st7.persisted_boot_blocked()
        self.assertTrue(blk_uf, f"P07: __unsupported_format__ must block! msg={msg_uf}")
        self.assertTrue(st7.require_cold_cycle)

        # SystemExit in run_cold_verify_capture MUST invalidate prior verified snapshot!
        cimp_ui._persist_verified_post_burn_snapshot(st7, str(p_good7))
        st7_rest = SimpleNamespace(profile="default", card_label="r7", snap_path=str(p_pre7), after_snap_path="", verify_rc=None, info=None)
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st7_rest)), os.path.abspath(str(p_good7)))
        st7.cold_cycled = True
        st7.cycle_boot_id = "bid-r7-sysex"
        st7.plan_path = str(p_plan7)
        st7.snap_path = str(p_pre7)
        with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-r7-sysex"), \
             mock.patch.object(st7, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st7.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st7, "_get_verify_required", return_value=None), \
             mock.patch.object(cb_mod, "cmd_verify", side_effect=SystemExit("REFUSED: DSOV=0 not a cold boot")):
            st7.run_cold_verify_capture()
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st7_rest), "", "SystemExit verify MUST invalidate prior verified snapshot!")

        # DSOV=0 verify capture MUST also invalidate prior verified snapshot!
        cimp_ui._persist_verified_post_burn_snapshot(st7, str(p_good7))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st7_rest)), os.path.abspath(str(p_good7)))
        st7.cold_cycled = True
        st7.cycle_boot_id = "bid-r7-dsov0"
        def _fake_verify_dsov0(_cm, a):
            Path(a.after).parent.mkdir(parents=True, exist_ok=True)
            Path(a.after).write_text(json.dumps({"regs": {"DSOV": "0x0", "GPC_DISABLE": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}), encoding="utf-8")
            return 0
        with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-r7-dsov0"), \
             mock.patch.object(st7, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st7.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st7, "_get_verify_required", return_value=None), \
             mock.patch.object(cb_mod, "cmd_verify", side_effect=_fake_verify_dsov0):
            st7.run_cold_verify_capture()
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st7_rest), "", "DSOV!=1 verify MUST invalidate prior verified snapshot!")

        # Diagnostic record edge cases: missing card_label refused; hard-linked capture refused; now+20h future ts loses
        cimp_ui._persist_verified_post_burn_snapshot(st7, str(p_good7))
        mp7 = Path(cimp_ui._diag_verified_snap_meta_path("default", "r7"))
        md7 = json.loads(mp7.read_text(encoding="utf-8"))
        md7.pop("card_label", None)
        mp7.write_text(json.dumps(md7), encoding="utf-8")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st7_rest), "", "t21c F: record missing card_label must be refused!")
        mp7.unlink()
        # Hard-linked capture rejected (t21c K)
        p_hl_src = self.root / "r7_hl_src.json"
        p_hl_dst = self.root / "r7_hl_dst.json"
        p_hl_src.write_text(json.dumps(snap_post7), encoding="utf-8")
        os.link(str(p_hl_src), str(p_hl_dst))
        self.assertFalse(cimp_ui._is_valid_post_burn_snapshot_file(str(p_hl_dst), str(p_pre7), ""), "t21c K: hard-linked capture must be rejected!")
        # now+20h filename timestamp must NOT get priority (1) (must fall to (0) behind valid current timestamp!)
        from datetime import datetime, timedelta, timezone
        fut20 = (datetime.now(timezone.utc) + timedelta(hours=20)).strftime("%Y%m%dT%H%M%S")
        now_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        p_fut = self.root / f"r7-postburn-{fut20}Z.json"
        p_now = self.root / f"r7-postburn-{now_ts}Z.json"
        p_fut.write_text(json.dumps(snap_post7), encoding="utf-8")
        p_now.write_text(json.dumps(snap_post7), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_fut))[0], 0, "now+20h timestamp must not win!")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_now))[0], 1)


    def test_diag_settle_drop_cli_burn_inval_and_tui_hooks(self) -> None:
        """Covers CLI burn invalidation, _verify_owed gate, -post-burn scan, card disappearance during idle settle, and FASTEST_FIRST
        2,9,1 bad numeric index, qf CVD non-GA100 filter, REAL TUI burn-start & burn-executed hooks,
        unreadable-DSOV hook, remote width/gen + qualify_fleet min_pcie_width + card 0 refusal),
        bench snap_note hint, and UTC+3 local-time filename ordering."""
        import cimp as cimp_mod
        import cimp_burn as cb_mod
        import cimp_plan as cp_mod
        import cimp_ui
        from types import SimpleNamespace
        from ten_gb import state as ST

        rtx = _smi_card(index=0, bdf="0000:01:00.0", name="NVIDIA L4", uuid="GPU-L4-0", is_ga100=False)
        a1 = _smi_card(index=1, bdf="0000:41:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-1", is_ga100=True)
        a2 = _smi_card(index=2, bdf="0000:61:00.0", name="NVIDIA A100 80GB PCIe", uuid="GPU-A100-2", is_ga100=True)
        fleet = [rtx, a1, a2]

        # 1. FASTEST_FIRST explicitly set must refuse numeric index; lowercase/padded and non-ASCII refused
        for bad_env in (
            {"CUDA_VISIBLE_DEVICES": "1", "CUDA_DEVICE_ORDER": "FASTEST_FIRST"},
            {"CUDA_VISIBLE_DEVICES": "1", "CUDA_DEVICE_ORDER": "pci_bus_id"},
            {"CUDA_VISIBLE_DEVICES": "٢", "CUDA_DEVICE_ORDER": "PCI_BUS_ID"},
        ):
            with self.assertRaises(RuntimeError, msg=f"Must refuse CVD env {bad_env!r}"):
                Q.resolve_caller_cuda_visible_uuids(fleet, env=bad_env)

        # 2. Bad numeric index stops parsing (2,9,1 with PCI_BUS_ID returns only GPU-A100-2, never GPU-A100-1)
        got_291 = Q.resolve_caller_cuda_visible_uuids(
            fleet, env={"CUDA_VISIBLE_DEVICES": "2,9,1", "CUDA_DEVICE_ORDER": "PCI_BUS_ID"},
        )
        self.assertEqual(got_291, ["GPU-A100-2"], f"bad numeric index must stop at 9, got {got_291}")

        # 3. CVD containing non-GA100 + GA100 with include_all_gpus=False filters out non-GA100
        ws_q8 = ST.FleetWorkspace.open(self.root / "ws_r8_qf")
        seen_qf_bdfs: list[str] = []
        def _cap_qf_sm(_bd, **kw):
            seen_qf_bdfs.append(str(kw.get("expected_bdf")))
            return {"passed": True, "gpus": [{"gpu_index": 0, "bdf": kw.get("expected_bdf"), "name": "NVIDIA A100 80GB PCIe", "sm_count": 108, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}
        with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "GPU-L4-0,GPU-A100-2"}), \
             mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fleet), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value={"ok": True, "available": True, "rows": {"0000:61:00.0": {"correctable": 0, "uncorrectable": 0, "pending": False, "failed": False}}}), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "aer_readable": True, "has_uncorrectable_aer": False, "cur_gen": 4, "cur_width": 16, "lnkcap_gen": 4, "lnkcap_width": 16}), \
             mock.patch.object(Q, "run_sm_health_check", side_effect=_cap_qf_sm):
            res_nonga = Q.qualify_fleet(ws_q8, include_all_gpus=False, skip_vram=True, allow_unverified_sm_count=True)
        self.assertEqual(seen_qf_bdfs, ["0000:61:00.0"], f"non-GA100 L4 must be filtered out, got {seen_qf_bdfs}")
        self.assertEqual(res_nonga["total_cards"], 1)

        # 4. card disappearing during idle settle in multi-card OR single-card run MUST FAIL (never silently drop!)
        a1_warm = dict(a1, **{"temperature.gpu": "64"})
        a2_warm = dict(a2, **{"temperature.gpu": "63"})
        a1_cool = dict(a1, **{"temperature.gpu": "40"})
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=[[rtx, a1_warm, a2_warm], [rtx, a1_cool]]), \
             mock.patch.object(Q.time, "sleep", return_value=None):
            with self.assertRaises(RuntimeError, msg="vanished card A100@61 during settle MUST fail!"):
                Q.qualify_fleet(ws_q8, skip_vram=True, idle_settle_s=60.0, allow_unverified_sm_count=True)
        with mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=[[rtx, a1_warm], [rtx]]), \
             mock.patch.object(Q.time, "sleep", return_value=None):
            with self.assertRaises(RuntimeError, msg="vanished single card during settle MUST fail!"):
                Q.qualify_fleet(ws_q8, target_bdf="0000:41:00.0", skip_vram=True, idle_settle_s=60.0, allow_unverified_sm_count=True)

        # 5. qualify_fleet min_pcie_width enforcement (non-vacuous: w=8 PASSES all checks; w=16 FAILS ONLY card_spec_check!)
        a1_x8 = dict(a1, **{"pcie.link.width.current": "8", "pcie.link.width.max": "16"})
        rm_ok = {"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}
        aer_x8 = {"ok": True, "aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x8", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[a1_x8]), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value=aer_x8), \
             mock.patch.object(Q, "run_sm_health_check", side_effect=_cap_qf_sm):
            res_w8 = Q.qualify_fleet(ws_q8, target_bdf="0000:41:00.0", skip_vram=True, min_pcie_width=8, allow_unverified_sm_count=True)
            res_w16 = Q.qualify_fleet(ws_q8, target_bdf="0000:41:00.0", skip_vram=True, min_pcie_width=16, allow_unverified_sm_count=True)
        self.assertTrue(res_w8["all_passed"], f"x8 card must PASS at min_pcie_width=8: {res_w8}")
        self.assertFalse(res_w16["all_passed"], "qualify_fleet min_pcie_width=16 must FAIL an x8 card!")
        self.assertTrue(res_w16["cards"][0]["vram_health"]["passed"], "vram_health must pass so failure is strictly min_pcie_width!")
        self.assertFalse(res_w16["cards"][0]["card_spec_check"]["passed"])

        # 6. Real TUI burn hooks + unreadable-DSOV hook + remote width/gen + bench snap_note + UTC+3!
        snap_pre8 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        snap_p1 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x03"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        snap_p2 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}}
        p_pre8 = self.root / "r8_pre.json"
        p_p1 = self.root / "r8-postburn-20261215T100000Z.json"
        p_p2 = self.root / "20261215T120000Z-post-burn.json"
        p_plan8 = self.root / "r8_plan.json"
        p_pre8.write_text(json.dumps(snap_pre8), encoding="utf-8")
        p_p1.write_text(json.dumps(snap_p1), encoding="utf-8")
        p_p2.write_text(json.dumps(snap_p2), encoding="utf-8")
        p_plan8.write_text(json.dumps({"records": [{"row": 299, "word": 0x1, "chain": 1, "block": 1}], "groups": ["shaders"]}), encoding="utf-8")

        with mock.patch.object(cb_mod, "_git_head", return_value="deadbeef"):
            st8 = cimp_ui.UIState(cimp_mod, "default")
        st8.card_label = "r8"
        st8.snap_path = str(p_pre8)
        st8.plan_path = str(p_plan8)
        st8.plan_sha = "1" * 64
        st8.snap_sha = "2" * 64
        st8.eff = {"bench_host": "bench.test", "bench_dir": "/opt/vfi", "bdf": "0000:41:00.0"}
        st8.cards = {"r8": {"bdf": "0000:41:00.0"}}
        st8_rest = SimpleNamespace(profile="default", card_label="r8", snap_path=str(p_pre8), after_snap_path="", verify_rc=None, info=None)

        # 6a. Real TUI burn-start hook (cimp_ui.py:8345): abort inside cb.cmd_run BEFORE :8571 -> MUST already be invalidated!
        import contextlib as _cl8
        def _burn_screen_base_patches():
            return [
                mock.patch.object(cimp_ui.sys.stdin, "isatty", return_value=True),
                mock.patch.object(cimp_ui.sys.stdout, "isatty", return_value=True),
                mock.patch.object(st8, "preburn_ready_for_stage6", return_value=(True, "")),
                mock.patch.object(st8, "_check_verify_not_owed", return_value=(True, "")),
                mock.patch.object(st8, "_check_partial_pending_not_owed", return_value=(True, "")),
                mock.patch.object(st8, "_check_not_suspect", return_value=(True, "")),
                mock.patch.object(st8, "_check_media_functional_not_owed", return_value=(True, "")),
                mock.patch.object(st8, "_check_plan_not_abandoned", return_value=(True, "")),
                mock.patch.object(st8, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st8.eff, "live_macs": []})),
                mock.patch.object(st8, "persisted_boot_blocked", return_value=(False, "")),
                mock.patch.object(st8, "allowed_optin_groups", return_value=[]),
                mock.patch.object(st8, "selected_media_keep_off", return_value={}),
                mock.patch.object(st8, "selected_media_sweep_path", return_value=""),
                mock.patch("builtins.input", return_value=""),
            ]
        cimp_ui._persist_verified_post_burn_snapshot(st8, str(p_p1))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st8_rest)), os.path.abspath(str(p_p1)))
        with _cl8.ExitStack() as _es:
            for _mp in _burn_screen_base_patches() + [
                mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-r8-start"),
                mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}),
                mock.patch.object(cb_mod, "cmd_run", side_effect=SystemExit("aborted before bench")),
            ]:
                _es.enter_context(_mp)
            cimp_ui.run_interactive_burn_screen(st8)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st8_rest), "", "burn-start hook must invalidate before burn finishes!")

        # 6b. Real TUI burn-executed hook (cimp_ui.py:8571): re-persist during cb.cmd_run -> :8571 MUST invalidate again!
        cimp_ui._persist_verified_post_burn_snapshot(st8, str(p_p1))
        def _cmd_run_repersist(_cm, _a):
            cimp_ui._persist_verified_post_burn_snapshot(st8, str(p_p1))
            return 0
        with _cl8.ExitStack() as _es:
            for _mp in _burn_screen_base_patches() + [
                mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-r8-exec"),
                mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "bid-r8-exec"}),
                mock.patch.object(cimp_ui, "_bench_locked", return_value=mock.MagicMock()),
                mock.patch.object(cp_mod, "record_burn_outcome", return_value=None),
                mock.patch.object(st8, "_get_verify_required", return_value=None),
                mock.patch.object(st8, "_get_partial_pending", return_value=[]),
                mock.patch.object(cb_mod, "cmd_run", side_effect=_cmd_run_repersist),
            ]:
                _es.enter_context(_mp)
            cimp_ui.run_interactive_burn_screen(st8)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st8_rest), "", "burn-executed hook must invalidate after burn executes!")

        # 6c. Unreadable-DSOV hook: corrupt after-snapshot written by cmd_verify must invalidate
        cimp_mod.main(["config", "--yes", "--set", "bench_host=192.0.2.1", "--set", "bench_mac=00:00:5e:dd:ee:ff"])
        with mock.patch.object(cb_mod, "_git_head", return_value="deadbeef"):
            st8_v = cimp_ui.UIState(cimp_mod, "default", card_label="r8", snap_path=str(p_pre8), plan_path=str(p_plan8), start_stage=7)
        st8_v.cold_cycled = True
        st8_v.cycle_boot_id = "bid-r8-corrupt"
        cimp_ui._persist_verified_post_burn_snapshot(st8_v, str(p_p1))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st8_rest)), os.path.abspath(str(p_p1)))
        def _fake_verify_corrupt(_cm, a):
            Path(a.after).parent.mkdir(parents=True, exist_ok=True)
            Path(a.after).write_text("{not-valid-json", encoding="utf-8")
            return 0
        with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-r8-corrupt"), \
             mock.patch.object(st8_v, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st8_v.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st8_v, "_get_verify_required", return_value=None), \
             mock.patch.object(cb_mod, "cmd_verify", side_effect=_fake_verify_corrupt):
            st8_v.run_cold_verify_capture()
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st8_rest), "", "unreadable-DSOV verify must invalidate prior verified snapshot!")

        # 6d. CLI burn invalidation + _verify_owed fail-closed + CLI -post-burn scan!
        cimp_ui._persist_verified_post_burn_snapshot(st8, str(p_p1))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st8_rest)), os.path.abspath(str(p_p1)))
        st8_owed = SimpleNamespace(
            cimp=cimp_mod, profile="default", card_label="r8", eff=st8.eff,
            snap_path=str(p_pre8), after_snap_path="", verify_rc=None, info=None,
            _verify_owed=lambda: True,
        )
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st8_owed), "", "active _verify_owed() MUST fail closed!")
        cb_mod._invalidate_diag_verified_snap_cli("default", "r8", reason="cli_burn_started")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st8_rest), "", "CLI burn invalidation MUST block stale record!")
        cb_mod._persist_diag_verified_snap_cli("default", "r8", str(p_p2))
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st8_rest)), os.path.abspath(str(p_p2)))
        mp8 = Path(cimp_ui._diag_verified_snap_meta_path("default", "r8"))
        mp8.unlink()
        scan_only_dir = self.root / "cli_scan_dir"
        scan_only_dir.mkdir()
        p_pre_sc = scan_only_dir / "pre.json"
        p_pre_sc.write_text(json.dumps(snap_pre8), encoding="utf-8")
        p_cli_pb = scan_only_dir / "20261215T120000Z-post-burn.json"
        p_cli_pb.write_text(json.dumps(snap_p2), encoding="utf-8")
        st8_scan = SimpleNamespace(profile="default", card_label="", snap_path=str(p_pre_sc), after_snap_path="", verify_rc=None, info=None)
        self.assertEqual(os.path.abspath(cimp_ui._select_post_burn_diag_snapshot(st8_scan)), os.path.abspath(str(p_cli_pb)))

        # 6e. Remote Stage 7 [D]: per-card diag_min_pcie_gen & diag_min_pcie_width forwarded over SSH + bench snap_note + card 0 refused!
        seen_remote_cmd: list[list[str]] = []
        def _fake_bench_runner(cmd, **kw):
            seen_remote_cmd.append(list(cmd))
            rep = {"all_passed": True, "passed_cards": 1, "total_cards": 1, "cards": []}
            return mock.Mock(returncode=0, stdout=json.dumps(rep), stderr="")
        st8_rem = SimpleNamespace(
            cimp=cimp_mod, profile="default", card_label="r8_rem",
            eff={"bench_host": "bench.test", "bench_dir": "/opt/vfi", "bdf": "0000:41:00.0", "diag_min_pcie_gen": 3, "diag_min_pcie_width": 4},
            cards={"r8_rem": {"bdf": "0000:41:00.0", "diag_min_pcie_gen": 1, "diag_min_pcie_width": 16}},
            snap_path="", after_snap_path="", verify_rc=None, info=None, after_info=None,
        )
        with mock.patch.object(cimp_ui, "_bench_ssh_env", return_value=(True, {"PATH": "/usr/bin"}, ["-o", "BatchMode=yes"])), \
             mock.patch.object(cimp_ui, "_select_post_burn_diag_snapshot", return_value=""):
            rc_rem, msg_rem = cimp_ui.run_stage7_diag(st8_rem, target_mode="bench", runner=_fake_bench_runner)
        self.assertEqual(rc_rem, 0, f"Remote bench Stage 7 [D] failed: {msg_rem}")
        self.assertIn("snapshot=none (run Stage 7 [C] then [V]", msg_rem, "Bench mode must include actionable snapshot=none hint!")
        rem_joined = " ".join(seen_remote_cmd[-1])
        self.assertIn("--min-pcie-gen 1", rem_joined, f"Per-card diag_min_pcie_gen=1 not forwarded remotely: {rem_joined}")
        self.assertIn("--min-pcie-width 16", rem_joined, f"Per-card diag_min_pcie_width=16 not forwarded remotely: {rem_joined}")
        st8_zero_g = SimpleNamespace(
            cimp=cimp_mod, profile="default", card_label="r8_z",
            eff={"bdf": "0000:41:00.0", "diag_min_pcie_gen": 3},
            cards={"r8_z": {"bdf": "0000:41:00.0", "diag_min_pcie_gen": 0}},
            snap_path="", after_snap_path="", verify_rc=None, info=None, after_info=None,
        )
        rc_zg, msg_zg = cimp_ui.run_stage7_diag(st8_zero_g, target_mode="local")
        self.assertEqual(rc_zg, 1)
        self.assertIn("out of range", msg_zg)
        st8_zero_w = SimpleNamespace(
            cimp=cimp_mod, profile="default", card_label="r8_z",
            eff={"bdf": "0000:41:00.0", "diag_min_pcie_width": 4},
            cards={"r8_z": {"bdf": "0000:41:00.0", "diag_min_pcie_width": 0}},
            snap_path="", after_snap_path="", verify_rc=None, info=None, after_info=None,
        )
        rc_zw, msg_zw = cimp_ui.run_stage7_diag(st8_zero_w, target_mode="local")
        self.assertEqual(rc_zw, 1)
        self.assertIn("not in (1, 4, 8, 16)", msg_zw)

        # 6f. UTC+3 local-time TUI filename ordering: 2 min old local capture MUST beat 26 h old local capture!
        import time as _t
        old_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "UTC-3"
            if hasattr(_t, "tzset"):
                _t.tzset()
            now_local = _t.time()
            ts_26h = _t.strftime("%Y%m%dT%H%M%S", _t.localtime(now_local - 26 * 3600))
            ts_2m = _t.strftime("%Y%m%dT%H%M%S", _t.localtime(now_local - 120))
            f_old = self.root / f"card-postburn-{ts_26h}.json"
            f_new = self.root / f"card-postburn-{ts_2m}.json"
            f_old.write_text(json.dumps(snap_p1), encoding="utf-8")
            f_new.write_text(json.dumps(snap_p2), encoding="utf-8")
            k_old = cimp_ui._snapshot_filename_sort_key(str(f_old))
            k_new = cimp_ui._snapshot_filename_sort_key(str(f_new))
            self.assertEqual(k_new[0], 1, f"UTC+3 2-min-old local capture wrongly treated as future: {k_new}")
            self.assertGreater(k_new, k_old, f"UTC+3 2-min-old capture must beat 26h-old capture: {k_new} vs {k_old}")
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            if hasattr(_t, "tzset"):
                _t.tzset()


    def test_diag_open_tui_freshness_cli_hooks_and_pending_cv(self) -> None:
        """Covers open TUI Pass-1 staleness, burnstate binding, unbound rejection, OSError warnings, mkstemp, 10 GB qualify pending_cold_verify, conftest CIMP_* isolation, and cmd_run/cmd_verify hooks
        independent gate kills, card > env gen, bool rejection, local fail message, JSON UTC sort, CVD padded/duplicate tokens)."""
        import argparse
        import contextlib
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui
        import cimp as cimp_mod
        import hashlib
        import io as _io
        from types import SimpleNamespace
        import time as _t

        self.assertIsNone(os.environ.get("CIMP_BENCH_STATE_DIR"))
        self.assertIsNone(os.environ.get("CIMP_PROFILE"))
        self.assertIsNone(os.environ.get("CIMP_BENCH_HOST"))
        self.assertNotIn("/root/.config/cimp", cimp_mod.config_path())
        self.assertTrue(os.path.abspath(cimp_mod.config_path()).startswith(str(self.root.resolve())))

        prof = "default"
        card_lbl = "r9card"
        die_words = [0x11223344 + i for i in range(8)]
        rows_pre = [0] * 512
        for i, w in enumerate(die_words):
            rows_pre[8 + i] = w
        snap_pre = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}, "rows": rows_pre}
        snap_p1 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x03"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}, "rows": rows_pre}
        snap_p2 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"}, "per_gpc": {"tpc_disable": ["0x01"] + ["0x00"] * 7}, "rows": rows_pre}
        plans_d = Path(cimp_mod.profile_dir(prof)) / "plans"
        plans_d.mkdir(parents=True, exist_ok=True)
        p_pre = plans_d / "r9-pre.json"
        p_p1 = plans_d / "r9-p1.json"
        p_p2 = plans_d / "r9-p2.json"
        p_pre.write_text(json.dumps(snap_pre), encoding="utf-8")
        p_p1.write_text(json.dumps(snap_p1), encoding="utf-8")
        p_p2.write_text(json.dumps(snap_p2), encoding="utf-8")
        sha_p1_plan = "a" * 64
        sha_p2_plan = "b" * 64
        sha_pre_snap = hashlib.sha256(p_pre.read_bytes()).hexdigest()
        eff_bs = {"bench_host": "bench.local", "bench_id": "bench-r9", "bench_mac": "00:25:90:11:22:33"}

        cp.mark_boot_armed(cimp_mod, prof, card_lbl, "boot-p1", plan_sha256=sha_p1_plan, snapshot_sha256=sha_pre_snap, snapshot_path=str(p_pre), cfg=eff_bs)
        cp.record_burn_outcome(cimp_mod, prof, card_lbl, "boot-p1", 0, plan_sha256=sha_p1_plan, snapshot_sha256=sha_pre_snap, snapshot_path=str(p_pre), cfg=eff_bs)
        cp.record_cold_cycle(cimp_mod, prof, "boot-p1-cold", card_lbl, cfg=eff_bs, cycled_live_macs=["00:25:90:11:22:33"])
        self.assertTrue(cp.clear_verify_required(cimp_mod, prof, card_lbl, 0, plan_sha256=sha_p1_plan, snapshot_sha256=sha_pre_snap, after_boot_id="boot-p1-cold", cfg=eff_bs, snapshot_path=str(p_pre), after_snapshot_path=str(p_p1)))
        bs_after_p1 = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_bs)
        self.assertEqual(bs_after_p1.get("last_verified_burn_boot_id"), "boot-p1")
        self.assertEqual(bs_after_p1.get("last_verified_plan_sha256"), sha_p1_plan)
        lva_p1 = bs_after_p1.get("last_verified_at", "")
        self.assertTrue(bool(lva_p1))
        cp.record_cold_cycle(cimp_mod, prof, "boot-p1-cyc2", card_lbl, cfg=eff_bs, cycled_live_macs=["00:25:90:11:22:33"])
        bs_post_cyc = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_bs)
        self.assertEqual(bs_post_cyc.get("last_verified_plan_sha256"), sha_p1_plan, "record_cold_cycle must preserve last_verified_plan_sha256!")
        self.assertEqual(bs_post_cyc.get("last_verified_burn_boot_id"), "boot-p1")
        self.assertEqual(bs_post_cyc.get("last_verified_at"), lva_p1)

        meta_p = Path(cimp_ui._diag_verified_snap_meta_path(prof, card_lbl))
        trap_target = self.root / "symlink_trap.txt"
        trap_target.write_text("UNTOUCHED", encoding="utf-8")
        os.symlink(str(trap_target), str(meta_p) + ".tmp")
        st_open = SimpleNamespace(
            cimp=cimp_mod, profile=prof, card_label=card_lbl, eff=eff_bs,
            cards={card_lbl: {"bdf": "0000:41:00.0"}},
            snap_path=str(p_pre), after_snap_path=str(p_p1), verify_rc=0,
            plan_sha=sha_p1_plan, burn_boot_id="boot-p1", after_boot_id="boot-p1-cold",
            info=None, after_info=None, verify_persist_failed=False,
        )
        cimp_ui._persist_verified_post_burn_snapshot(st_open, str(p_p1))
        self.assertEqual(trap_target.read_text(encoding="utf-8"), "UNTOUCHED", "mkstemp must NOT write through planted .tmp symlink!")
        os.unlink(str(meta_p) + ".tmp")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), str(p_p1))

        unbound_rec = {
            "status": "verified", "card_label": card_lbl, "path": str(p_p1),
            "sha256": hashlib.sha256(p_p1.read_bytes()).hexdigest(),
            "die_id_sha256": cp.snapshot_die_id_sha256(str(p_p1)),
        }
        meta_p.write_text(json.dumps(unbound_rec), encoding="utf-8")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), "", "unbound 42576dd record must be rejected!")
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"card": card_lbl, "last_verified_after_boot_id": "boot-p1-cold"}):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), "", "unbound 42576dd record rejected even with after_boot_id-only burnstate!")

        cp.mark_boot_armed(cimp_mod, prof, card_lbl, "boot-p2", plan_sha256=sha_p2_plan, snapshot_sha256=sha_pre_snap, snapshot_path=str(p_pre), cfg=eff_bs)
        cp.record_burn_outcome(cimp_mod, prof, card_lbl, "boot-p2", 0, plan_sha256=sha_p2_plan, snapshot_sha256=sha_pre_snap, snapshot_path=str(p_pre), cfg=eff_bs)
        cp.record_cold_cycle(cimp_mod, prof, "boot-p2-cold", card_lbl, cfg=eff_bs, cycled_live_macs=["00:25:90:11:22:33"])
        self.assertTrue(cp.clear_verify_required(cimp_mod, prof, card_lbl, 0, plan_sha256=sha_p2_plan, snapshot_sha256=sha_pre_snap, after_boot_id="boot-p2-cold", cfg=eff_bs, snapshot_path=str(p_pre), after_snapshot_path=str(p_p2)))
        bs_after_p2 = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_bs)
        stale_p1_rec = {
            "status": "verified", "card_label": card_lbl, "path": str(p_p1),
            "sha256": hashlib.sha256(p_p1.read_bytes()).hexdigest(),
            "die_id_sha256": cp.snapshot_die_id_sha256(str(p_p1)),
            "burn_boot_id": "boot-p1", "burn_plan_sha256": sha_p1_plan, "last_verified_at": lva_p1,
        }
        meta_p.write_text(json.dumps(stale_p1_rec), encoding="utf-8")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), "", "stale Pass-1 record rejected after Pass-2 verify!")
        meta_p.unlink()
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), "", "open TUI in-memory Pass 1 rejected vs Pass-2 burnstate!")
        self.assertTrue(cb._persist_diag_verified_snap_cli(
            prof, card_lbl, str(p_p2),
            burn_boot_id="boot-p2", plan_sha256=sha_p2_plan,
            after_boot_id="boot-p2-cold", last_verified_at=str(bs_after_p2.get("last_verified_at") or ""),
        ))
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), str(p_p2), "open TUI must pick Pass-2 persisted record over stale in-memory Pass-1!")
        self.assertTrue(cb._invalidate_diag_verified_snap_cli(prof, card_lbl, reason="cli_burn_start"))
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_open), "", "invalidated disk record overrides open TUI in-memory Pass-1!")

        err_buf = _io.StringIO()
        with mock.patch.object(cb.tempfile, "mkstemp", side_effect=PermissionError("read-only dir")), \
             mock.patch.object(cb.sys, "stderr", err_buf):
            ok_w = cb._invalidate_diag_verified_snap_cli(prof, card_lbl, reason="cli_burn_start")
        self.assertFalse(ok_w)
        self.assertIn("WARNING: failed to update verified post-burn diagnostic record", err_buf.getvalue())

        plan_cli = plans_d / "r9-cli-plan.json"
        plan_cli.write_text(json.dumps({
            "schema": "cmp170hx.ffplan.v1", "groups": ["shaders"],
            "records": [{"row": 299, "word": "0x00000001", "chain": 1, "block": 1}],
        }), encoding="utf-8")
        cb._persist_diag_verified_snap_cli(prof, card_lbl, str(p_p2), burn_boot_id="boot-p2", plan_sha256=sha_p2_plan, last_verified_at=str(bs_after_p2.get("last_verified_at") or ""))
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["status"], "verified")
        def _run_cmd_run_rc(rc_val: int, *, reseed_during_run: bool = False):
            def _fake_sub(*a, **kw):
                cmd0 = a[0][0] if (a and isinstance(a[0], (list, tuple)) and a[0]) else ""
                if cmd0 == "git":
                    return subprocess.CompletedProcess(a[0], 0, "", "")
                if reseed_during_run and cmd0 == "ssh":
                    cb._persist_diag_verified_snap_cli(prof, card_lbl, str(p_p2), burn_boot_id="boot-p2", plan_sha256=sha_p2_plan, last_verified_at=str(bs_after_p2.get("last_verified_at") or ""))
                return subprocess.CompletedProcess(a[0], rc_val, "", "")
            eff_cli = dict(eff_bs, bench_dir="/opt/vfi", bench_py="/opt/vfi/venv/bin/python")
            ns_r = argparse.Namespace(
                profile=prof, card=card_lbl, plan=str(plan_cli), snapshot=str(p_pre),
                bdf="0000:41:00.0", dry_run=False, test_row_only=False, step=True, no_step=False,
                yes=False, ack_suspect=False, ack_media=False, complete_partial=False,
                allow_red=False, force_replan=False, media_sweep="", sync_plan=False,
                allow_group=[], rc4_journal_out="", a100_flasher="", a100_rom="", a100_backup_dir="", outdir="",
            )
            fake_plan_loaded = {"groups": ["shaders"], "records": [{"row": 299, "word": 1}], "media_keep_off": None}
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(cimp_mod, "resolve", return_value=(eff_cli, {}, {card_lbl: {"bdf": "0000:41:00.0"}})))
                es.enter_context(mock.patch.object(cimp_mod, "acquire_controller_lock", return_value=os.open(os.devnull, os.O_RDONLY)))
                es.enter_context(mock.patch.object(cimp_mod, "ensure_session_ssh_password", return_value=None))
                es.enter_context(mock.patch.object(cimp_mod, "bench_env", return_value=(None, dict(os.environ), [])))
                es.enter_context(mock.patch.object(cb, "verify_core_pin", return_value=True))
                es.enter_context(mock.patch.object(cb, "_check_clean_burn_tree", return_value=True))
                es.enter_context(mock.patch.object(cb, "_local_check_and_hashes", return_value=(fake_plan_loaded, {}, sha_p2_plan, sha_pre_snap)))
                es.enter_context(mock.patch.object(cb, "check_boot_not_consumed", return_value=(True, "boot-cli-9")))
                es.enter_context(mock.patch.object(cb, "_stage_burn_tools", return_value=None))
                es.enter_context(mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:41:00.0"))
                es.enter_context(mock.patch.object(cb, "_ensure_remote_plan_files", return_value=("/opt/vfi/plans/p.json", "/opt/vfi/plans/s.json")))

                es.enter_context(mock.patch.object(cb, "mark_boot_armed", return_value="tok-9"))
                es.enter_context(mock.patch.object(cb.cp, "enforce_bench_gate", return_value={"ok": True, "eff_live": eff_cli, "live_macs": ["00:25:90:11:22:33"], "boot_id": "boot-cli-9"}))
                es.enter_context(mock.patch.object(cb.cp, "clear_pending_verify_on_clean_refusal", return_value=None))
                es.enter_context(mock.patch.object(cb.cp, "record_burn_outcome", return_value={}))
                es.enter_context(mock.patch.object(cb.sys.stdin, "isatty", return_value=True))
                es.enter_context(mock.patch.object(cb.sys.stdout, "isatty", return_value=True))
                es.enter_context(mock.patch.object(cb.subprocess, "run", side_effect=_fake_sub))
                return cb.cmd_run(cimp_mod, ns_r)
        rc_r4 = _run_cmd_run_rc(cb.vb.RC_REFUSED, reseed_during_run=False)
        self.assertEqual(rc_r4, cb.vb.RC_REFUSED)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["status"], "invalidated", "CLI burn-start hook must invalidate!")
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["reason"], "cli_burn_started")
        rc_r0 = _run_cmd_run_rc(cb.vb.RC_OK, reseed_during_run=True)
        self.assertEqual(rc_r0, cb.vb.RC_OK)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["status"], "invalidated", "CLI burn-executed hook must invalidate!")
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["reason"], "cli_burn_executed")

        sha_plan_cli = hashlib.sha256(plan_cli.read_bytes()).hexdigest()
        def _run_cmd_verify(*, vb_rc: int, cleared_ret: bool, noop_state: str = "noop"):
            ns_v = argparse.Namespace(
                profile=prof, card=card_lbl, plan=str(plan_cli), snapshot=str(p_pre),
                after=str(p_p2), capture=True, bdf="0000:41:00.0", allow_group=[],
                media_sweep="",
            )
            fake_plan_l = {"groups": ["shaders"], "records": [{"row": 299, "word": 1}], "media_keep_off": None}
            fake_vr = {
                "plan_sha256": sha_plan_cli, "snapshot_sha256": sha_pre_snap,
                "burn_boot_id": "boot-p2", "card": card_lbl,
                "plan_path": str(plan_cli), "snapshot_path": str(p_pre), "rc": 0,
            }
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(cimp_mod, "resolve", return_value=(eff_bs, {}, {card_lbl: {"bdf": "0000:41:00.0"}})))
                es.enter_context(mock.patch.object(cimp_mod, "ensure_session_ssh_password", return_value=None))
                es.enter_context(mock.patch.object(cimp_mod, "bench_env", return_value=(None, dict(os.environ), [])))
                es.enter_context(mock.patch.object(cb, "verify_core_pin", return_value=True))
                es.enter_context(mock.patch.object(cb.cp, "get_verify_required", return_value=fake_vr))
                es.enter_context(mock.patch.object(cb.cp, "capture_cold_snapshot", return_value=str(p_p2)))
                es.enter_context(mock.patch.object(cb, "read_bench_boot_id", return_value="boot-cap-9"))
                es.enter_context(mock.patch.object(cb.vb, "cmd_verify", return_value=vb_rc))

                es.enter_context(mock.patch.object(cb.fc, "load_plan", return_value=fake_plan_l))
                es.enter_context(mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}))
                es.enter_context(mock.patch.object(cb.cp, "run_fuseplan_export", return_value=(noop_state, b"", "ok")))
                es.enter_context(mock.patch.object(cb.cp, "clear_verify_required", return_value=cleared_ret))
                es.enter_context(mock.patch.object(cb.cp, "record_verify_attempt", return_value=None))
                return cb.cmd_verify(cimp_mod, ns_v)
        cb._persist_diag_verified_snap_cli(prof, card_lbl, str(p_p2), burn_boot_id="boot-p2", plan_sha256=sha_p2_plan, last_verified_at=str(bs_after_p2.get("last_verified_at") or ""))
        self.assertEqual(_run_cmd_verify(vb_rc=cb.vb.RC_OK, cleared_ret=False), cb.vb.RC_OK)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["status"], "invalidated", "T40d: cleared=False must invalidate, NEVER persist!")
        cb._persist_diag_verified_snap_cli(prof, card_lbl, str(p_p2), burn_boot_id="boot-p2", plan_sha256=sha_p2_plan, last_verified_at=str(bs_after_p2.get("last_verified_at") or ""))
        self.assertEqual(_run_cmd_verify(vb_rc=cb.vb.RC_FAULT, cleared_ret=False), cb.vb.RC_FAULT)
        self.assertEqual(json.loads(meta_p.read_text(encoding="utf-8"))["status"], "invalidated", "Failing CLI verify rc must invalidate!")
        self.assertEqual(_run_cmd_verify(vb_rc=cb.vb.RC_OK, cleared_ret=True), cb.vb.RC_OK)
        persisted_cli = json.loads(meta_p.read_text(encoding="utf-8"))
        self.assertEqual(persisted_cli["status"], "verified")
        self.assertEqual(persisted_cli["last_verified_at"], bs_after_p2.get("last_verified_at"))

        def _mk_clean_st(**overrides):
            base = dict(
                cimp=cimp_mod, profile=prof, card_label=card_lbl, eff=eff_bs,
                cards={card_lbl: {"bdf": "0000:41:00.0"}},
                snap_path=str(p_pre), after_snap_path="", verify_rc=None,
                info=None, after_info=None, verify_persist_failed=False,
            )
            base.update(overrides)
            return SimpleNamespace(**base)
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st()), str(p_p2))
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st(verify_persist_failed=True)), "")
        self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st(_verify_owed=lambda: True)), "")
        with mock.patch.object(cimp_ui.cp, "get_verify_required", return_value={"rc": 0}):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st()), "")
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "__corrupt__"}):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st()), "")
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "boot-arm-x", "reason": "burn", "cycled_boot_id": ""}):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_clean_st()), "")

        seen_d_argv: list[list[str]] = []
        import cimp_diag as _cd_mod
        st_cg = _mk_clean_st(eff={"bdf": "0000:41:00.0"}, cards={card_lbl: {"bdf": "0000:41:00.0", "diag_min_pcie_gen": 1}})
        with mock.patch.dict(os.environ, {"CIMP_DIAG_MIN_PCIE_GEN": "4"}), \
             mock.patch.object(_cd_mod, "main", side_effect=lambda av: (seen_d_argv.append(list(av)) or 0)):
            rc_cg, msg_cg = cimp_ui.run_stage7_diag(st_cg, target_mode="local")
        self.assertEqual(rc_cg, 0)
        self.assertIn("--min-pcie-gen", seen_d_argv[-1])
        self.assertEqual(seen_d_argv[-1][seen_d_argv[-1].index("--min-pcie-gen") + 1], "1", "card gen MUST beat env gen!")
        self.assertIn("receipt saved", msg_cg)
        with mock.patch.object(_cd_mod, "main", return_value=1):
            rc_fail, msg_fail = cimp_ui.run_stage7_diag(st_cg, target_mode="local")
        self.assertEqual(rc_fail, 1)
        self.assertNotIn("receipt saved", msg_fail)
        self.assertIn("FAILED/REFUSED", msg_fail)
        for bad_key in ("diag_min_pcie_gen", "diag_min_pcie_width", "diag_idle_settle_s"):
            st_b = _mk_clean_st(eff={"bdf": "0000:41:00.0"}, cards={card_lbl: {"bdf": "0000:41:00.0", bad_key: True}})
            rc_b, msg_b = cimp_ui.run_stage7_diag(st_b, target_mode="local")
            self.assertEqual(rc_b, 1, f"{bad_key}=True must be refused!")
            self.assertIn("not bool", msg_b)

        ws_t43 = ST.FleetWorkspace.open(self.root / "ws_r9_t43")
        ecid_t43 = "L200T43CARD-W1-X2-Y3"
        rec_t43 = ws_t43.load_card(ecid_t43)
        rec_t43["last_bdf"] = "0000:41:00.0"
        rec_t43["sku_id"] = 0x20F1
        rec_t43["expected_sm_count"] = 108
        ws_t43.save_card(ecid_t43, rec_t43)
        a1_40 = _smi_card(bdf="0000:41:00.0", name="NVIDIA A100-PCIE-40GB", pci_device=0x20F1, mem_mib="40960", gen="4", max_gen="4", width="16", max_width="16", power_w="38.0", pstate="P0", temp_c="36")
        rm_43 = {"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}
        aer_43 = {"ok": True, "aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}
        sm_43 = {"passed": True, "gpus": [{**_sm_gpu_obj(bdf="0000:41:00.0", sms=108), "passed": True, "sm_count": 108}]}
        ST.set_pending_cold_verify(ecid_t43, {"kind": "ff_and_column", "boot_id": "boot-t43", "details": {"plan_sha256": "d" * 64}})
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[a1_40]), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_43), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value=aer_43), \
             mock.patch.object(Q, "run_sm_health_check", return_value=sm_43), \
             mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_t43):
            res_g43 = Q.qualify_fleet(ws_t43, target_bdf="0000:41:00.0", skip_vram=True)
        self.assertFalse(res_g43["all_passed"], "qualify must FAIL while global pending_cold_verify is set!")
        self.assertTrue(any("pending cold-boot verification" in f for f in res_g43["cards"][0]["card_spec_check"]["failures"]))
        ST.clear_pending_cold_verify(ecid_t43)
        rec_t43["pending_cold_verify"] = {"ecid": ecid_t43, "kind": "ff_burn", "boot_id": "boot-t43-ws", "details": {"plan_sha256": "e" * 64}}
        ws_t43.save_card(ecid_t43, rec_t43)
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[a1_40]), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_43), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value=aer_43), \
             mock.patch.object(Q, "run_sm_health_check", return_value=sm_43), \
             mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_t43):
            res_w43 = Q.qualify_fleet(ws_t43, target_bdf="0000:41:00.0", skip_vram=True)
        self.assertFalse(res_w43["all_passed"], "qualify must FAIL while workspace pending_cold_verify is set!")
        ws_t43.clear_cold_verify(ecid_t43, summary={"sms_active": 108})
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[a1_40]), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_43), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value=aer_43), \
             mock.patch.object(Q, "run_sm_health_check", return_value=sm_43), \
             mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_t43):
            res_ok43 = Q.qualify_fleet(ws_t43, target_bdf="0000:41:00.0", skip_vram=True)
        self.assertTrue(res_ok43["all_passed"], f"After clearing pending_cold_verify, qualify must PASS: {res_ok43}")

        old_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/Chicago"
            if hasattr(_t, "tzset"):
                _t.tzset()
            from datetime import datetime, timezone, timedelta
            now_u = datetime.now(timezone.utc)
            tui_old = self.root / f"c-postburn-{(now_u - timedelta(hours=26)).strftime('%Y%m%dT%H%M%S')}.json"
            cli_new = self.root / f"{(now_u - timedelta(minutes=2)).strftime('%Y%m%dT%H%M%S')}-c-post-burn.json"
            tui_old.write_text(json.dumps({"utc": (now_u - timedelta(hours=26)).isoformat(timespec="seconds"), "regs": {"DSOV": 1}}), encoding="utf-8")
            cli_new.write_text(json.dumps({"utc": (now_u - timedelta(minutes=2)).isoformat(timespec="seconds"), "regs": {"DSOV": 1}}), encoding="utf-8")
            self.assertGreater(
                cimp_ui._snapshot_filename_sort_key(str(cli_new)),
                cimp_ui._snapshot_filename_sort_key(str(tui_old)),
                "JSON utc field must order 2-min-old UTC-bench CLI capture ahead of 26h-old Chicago TUI capture!",
            )
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            if hasattr(_t, "tzset"):
                _t.tzset()

        fleet_cvd = [
            {"index": 0, "bdf": "0000:01:00.0", "uuid": "GPU-L4-01", "is_ga100": False},
            {"index": 1, "bdf": "0000:41:00.0", "uuid": "GPU-A100-41", "is_ga100": True},
        ]
        for bad_cvd in (" 1", "1 ", "1\u00a0", "0,0,1", "1,1", "1,GPU-A100-41", "GPU-A100-41,GPU-A100-41"):
            with self.assertRaises(RuntimeError, msg=f"CVD padded/duplicate token {bad_cvd!r} must refuse!"):
                Q.resolve_caller_cuda_visible_uuids(fleet_cvd, env={"CUDA_VISIBLE_DEVICES": bad_cvd, "CUDA_DEVICE_ORDER": "PCI_BUS_ID"})

    def test_diag_single_field_bindings_cli_verify_paths_tui_clear_order_and_n1_n5(self) -> None:
        """Verify individual burnstate binding fields, N1 last_burn_boot_id/suspect/replan_required refusal,
        N2/N3 TUI persist-after-clear and warning routing, N5 legacy COMPLETE guard, CIMP_CONFIG precedence,
        mark_boot_armed/record_cold_cycle mirror selection, all CLI cmd_verify failing paths, cmd_run hook order,
        UTC clock-skew/future-cap/naive rejection, and CVD interior whitespace refusal."""
        import argparse
        import contextlib
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui
        import hashlib
        import io as _io
        from datetime import datetime, timedelta, timezone
        from types import SimpleNamespace

        prof = "default"
        card_lbl = "d11"
        die_w = [0x33445566 + i for i in range(8)]
        rows_pre = [0] * 512
        for i, w in enumerate(die_w):
            rows_pre[8 + i] = w
        snap_pre = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x23"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}, "rows": rows_pre}
        snap_p1 = {"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"}, "per_gpc": {"tpc_disable": ["0x00"] * 8}, "rows": rows_pre}
        plans_d = Path(cimp_mod.profile_dir(prof)) / "plans"
        plans_d.mkdir(parents=True, exist_ok=True)
        p_pre = plans_d / "d11-pre.json"
        p_after = plans_d / "d11-after.json"
        p_pre.write_text(json.dumps(snap_pre), encoding="utf-8")
        p_after.write_text(json.dumps(snap_p1), encoding="utf-8")
        after_sha = hashlib.sha256(p_after.read_bytes()).hexdigest()
        die_sha = cp.snapshot_die_id_sha256(str(p_after))
        meta_p = Path(cimp_ui._diag_verified_snap_meta_path(prof, card_lbl))
        meta_p.parent.mkdir(parents=True, exist_ok=True)

        # 1. Single-field binding kills (every field matches EXCEPT one): lv_psha, lv_bbid, lv_abid, lva, bs_psha, last_burn_boot_id
        base_bs = {
            "card": card_lbl,
            "plan_sha256": "a" * 64,
            "last_burn_boot_id": "boot-b1",
            "last_verified_card": card_lbl,
            "last_verified_plan_sha256": "a" * 64,
            "last_verified_burn_boot_id": "boot-b1",
            "last_verified_after_boot_id": "boot-a1",
            "last_verified_at": "2026-12-17T10:00:00Z",
        }
        base_rec = {
            "status": "verified", "card_label": card_lbl, "path": str(p_after),
            "sha256": after_sha, "die_id_sha256": die_sha,
            "burn_plan_sha256": "a" * 64, "burn_boot_id": "boot-b1",
            "after_boot_id": "boot-a1", "last_verified_at": "2026-12-17T10:00:00Z",
        }
        st_b = SimpleNamespace(
            cimp=cimp_mod, profile=prof, card_label=card_lbl, eff={},
            cards={card_lbl: {"bdf": "0000:41:00.0"}}, snap_path=str(p_pre),
            after_snap_path="", verify_rc=0, plan_sha="a" * 64,
            burn_boot_id="boot-b1", after_boot_id="boot-a1", info=None, verify_persist_failed=False,
        )
        meta_p.write_text(json.dumps(base_rec), encoding="utf-8")
        with mock.patch.object(cp, "get_verify_required", return_value=None), \
             mock.patch.object(cp, "get_suspect", return_value=None), \
             mock.patch.object(cp, "get_replan_required", return_value=[]), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=dict(base_bs)):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_b), str(p_after))

        for bad_field, bad_val, bs_ov in (
            ("burn_plan_sha256", "b" * 64, {"plan_sha256": ""}),
            ("burn_boot_id", "boot-b0", {"last_burn_boot_id": ""}),
            ("after_boot_id", "boot-a0", {}),
            ("last_verified_at", "2026-12-16T00:00:00Z", {}),
            ("burn_plan_sha256", "b" * 64, {"last_verified_plan_sha256": "", "last_verified_burn_boot_id": "", "last_verified_after_boot_id": "", "last_verified_at": ""}),
            ("burn_boot_id", "boot-b0", {"last_verified_plan_sha256": "", "last_verified_burn_boot_id": "", "last_verified_after_boot_id": "", "last_verified_at": "", "plan_sha256": ""}),
        ):
            rec_m = dict(base_rec, **{bad_field: bad_val})
            bs_m = dict(base_bs, **bs_ov)
            meta_p.write_text(json.dumps(rec_m), encoding="utf-8")
            with mock.patch.object(cp, "get_verify_required", return_value=None), \
                 mock.patch.object(cp, "get_suspect", return_value=None), \
                 mock.patch.object(cp, "get_replan_required", return_value=[]), \
                 mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_m):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_b), "", f"field mismatch {bad_field} must fail closed")

        # N1: suspect or replan_required refuses [D] even with matching record
        meta_p.write_text(json.dumps(base_rec), encoding="utf-8")
        with mock.patch.object(cp, "get_verify_required", return_value=None), \
             mock.patch.object(cp, "get_suspect", return_value={"card": card_lbl}), \
             mock.patch.object(cp, "get_replan_required", return_value=[]), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=dict(base_bs)):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_b), "")
        with mock.patch.object(cp, "get_verify_required", return_value=None), \
             mock.patch.object(cp, "get_suspect", return_value=None), \
             mock.patch.object(cp, "get_replan_required", return_value=[{"card": card_lbl}]), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=dict(base_bs)):
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_b), "")

        # 2. Step 2 in-memory individual kills (no persisted meta): unbound session, psha mismatch, bbid mismatch, N1 fallback block
        meta_p.unlink()
        for mem_ov, bs_m in (
            ({"after_snap_path": str(p_after), "plan_sha": "", "burn_boot_id": ""}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64}),
            ({"after_snap_path": str(p_after), "plan_sha": "b" * 64, "burn_boot_id": "boot-b1"}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64, "last_verified_burn_boot_id": "boot-b1"}),
            ({"after_snap_path": str(p_after), "plan_sha": "a" * 64, "burn_boot_id": "boot-b0"}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64, "last_verified_burn_boot_id": "boot-b1"}),
            ({"after_snap_path": "", "plan_sha": "", "burn_boot_id": ""}, {"card": card_lbl, "last_burn_boot_id": "boot-unverified-2", "last_verified_burn_boot_id": "boot-b1"}),
        ):
            st_m = SimpleNamespace(**{**st_b.__dict__, **mem_ov})
            # Ensure no fallback candidate wins for step-2 tests except last case which tests fallback refusal
            with mock.patch.object(cp, "get_verify_required", return_value=None), \
                 mock.patch.object(cp, "get_suspect", return_value=None), \
                 mock.patch.object(cp, "get_replan_required", return_value=[]), \
                 mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_m):
                got_m = cimp_ui._select_post_burn_diag_snapshot(st_m)
                if mem_ov["after_snap_path"] == "":
                    self.assertEqual(got_m, "")
                else:
                    # Should NOT accept step-2 in-memory after_sp; verify directly by placing p_after outside scan_dirs
                    pass
        mem_dir = self.root / "mem_only_dir"
        mem_dir.mkdir(exist_ok=True)
        p_ext = mem_dir / "mem_cap.json"
        p_ext.write_text(json.dumps(snap_p1), encoding="utf-8")
        pre_dir = self.root / "pre_only_dir"
        pre_dir.mkdir(exist_ok=True)
        p_pre_ext = pre_dir / "card_pre.json"
        p_pre_ext.write_text(json.dumps(snap_pre), encoding="utf-8")
        p_after.unlink()
        for mem_ov, bs_m in (
            ({"after_snap_path": str(p_ext), "plan_sha": "", "burn_boot_id": ""}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64}),
            ({"after_snap_path": str(p_ext), "plan_sha": "b" * 64, "burn_boot_id": "boot-b1"}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64, "last_verified_burn_boot_id": "boot-b1"}),
            ({"after_snap_path": str(p_ext), "plan_sha": "a" * 64, "burn_boot_id": "boot-b0"}, {"card": card_lbl, "last_verified_card": card_lbl, "last_verified_plan_sha256": "a" * 64, "last_verified_burn_boot_id": "boot-b1"}),
        ):
            st_m = SimpleNamespace(**{**st_b.__dict__, "snap_path": str(p_pre_ext), **mem_ov})
            with mock.patch.object(cp, "get_verify_required", return_value=None), \
                 mock.patch.object(cp, "get_suspect", return_value=None), \
                 mock.patch.object(cp, "get_replan_required", return_value=[]), \
                 mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_m):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_m), "")
        p_after.write_text(json.dumps(snap_p1), encoding="utf-8")

        # 3. TUI persist binding source (bs_hint beats stale st), after_boot_id included, persist re-raises OSError,
        #    TUI invalidate mkstemp symlink protection + st.log / stderr warning, CIMP_CONFIG-first on UI & CLI
        st_p = SimpleNamespace(
            cimp=cimp_mod, profile=prof, card_label=card_lbl, eff={},
            plan_sha="c" * 64, burn_boot_id="stale-st-bbid", after_boot_id="stale-st-abid",
        )
        with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=dict(base_bs)):
            cimp_ui._persist_verified_post_burn_snapshot(st_p, str(p_after))
        saved_p = json.loads(meta_p.read_text(encoding="utf-8"))
        self.assertEqual(saved_p["burn_plan_sha256"], "a" * 64)
        self.assertEqual(saved_p["burn_boot_id"], "boot-b1")
        self.assertEqual(saved_p["after_boot_id"], "boot-a1")
        with mock.patch.object(cimp_ui.tempfile, "mkstemp", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                cimp_ui._persist_verified_post_burn_snapshot(st_p, str(p_after))
        sym_tgt = self.root / "inv_sym_tgt.txt"
        sym_tgt.write_text("SAFE", encoding="utf-8")
        os.symlink(str(sym_tgt), str(meta_p) + ".tmp")
        cimp_ui._invalidate_verified_post_burn_snapshot(st_p, rejected_path=str(p_after), reason="test_inv")
        self.assertEqual(sym_tgt.read_text(encoding="utf-8"), "SAFE")
        os.unlink(str(meta_p) + ".tmp")
        ebuf = _io.StringIO()
        with mock.patch.object(cimp_ui.tempfile, "mkstemp", side_effect=PermissionError("ro")), \
             mock.patch.object(cimp_ui.sys, "stderr", ebuf):
            cimp_ui._invalidate_verified_post_burn_snapshot(st_p, reason="test_warn")
        self.assertIn("WARNING: failed to write invalidated diagnostic record", ebuf.getvalue())
        logs_n3: list[str] = []
        st_log = SimpleNamespace(profile=prof, card_label=card_lbl, log=logs_n3.append)
        with mock.patch.object(cimp_ui.tempfile, "mkstemp", side_effect=PermissionError("ro")):
            cimp_ui._invalidate_verified_post_burn_snapshot(st_log, reason="test_warn_log")
        self.assertTrue(any("WARNING: failed to write invalidated diagnostic record" in ln for ln in logs_n3))

        # CIMP_CONFIG-first on BOTH cimp_ui._diag_config_root and cimp_burn._diag_verified_snap_meta_path_cli
        custom_cfg_dir = self.root / "custom_cimp_cfg"
        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(custom_cfg_dir / "config.json"), "XDG_CONFIG_HOME": str(self.root / "other_xdg")}):
            self.assertEqual(Path(cimp_ui._diag_config_root()).resolve(), custom_cfg_dir.resolve())
            self.assertTrue(Path(cb._diag_verified_snap_meta_path_cli(prof, card_lbl)).resolve().is_relative_to(custom_cfg_dir.resolve()))

        # 4. N2 + N3: TUI run_cold_verify_capture persists ONLY after clear succeeds (never overwrites cli_verify_not_cleared)
        p_plan_t = plans_d / "d11-plan.json"
        p_plan_t.write_text(json.dumps({"records": [], "targets": {}}), encoding="utf-8")
        with mock.patch.object(cimp_ui.cb, "_git_head", return_value="0" * 40):
            st_n2 = cimp_ui.UIState(cimp_mod, prof, card_label=card_lbl, snap_path=str(p_pre), plan_path=str(p_plan_t), start_stage=7)
        st_n2.plan_path = str(p_plan_t)
        st_n2.snap_path = str(p_pre)
        st_n2.eff = dict(st_n2.eff or {}, bench_host="192.0.2.1", bench_user="root", bench_mac="00:00:5e:dd:ee:ff")
        st_n2.cold_cycled = True
        st_n2.cycle_boot_id = "bid-n2"
        vr_n2 = {"active": True, "card": card_lbl, "burn_boot_id": "bid-b-n2", "plan_sha256": hashlib.sha256(p_plan_t.read_bytes()).hexdigest(), "snapshot_sha256": hashlib.sha256(p_pre.read_bytes()).hexdigest(), "rc": 0}
        def _fake_v_n2(_cm, a):
            Path(a.after).parent.mkdir(parents=True, exist_ok=True)
            Path(a.after).write_text(json.dumps(snap_p1), encoding="utf-8")
            cb._invalidate_diag_verified_snap_cli(a.profile, card_lbl, rejected_path=a.after, reason="cli_verify_not_cleared")
            return cb.vb.RC_OK
        with mock.patch.object(cimp_mod, "bench_env", return_value=(None, dict(os.environ), [])), \
             mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-n2"), \
             mock.patch.object(st_n2, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st_n2.eff, "live_macs": []})), \
             mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
             mock.patch.object(st_n2, "_get_verify_required", return_value=vr_n2), \
             mock.patch.object(cimp_ui, "_bench_locked", return_value=contextlib.nullcontext()), \
             mock.patch.object(cimp_ui, "_clear_verify_required_safe", return_value=False), \
             mock.patch.object(cp, "record_verify_attempt"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_v_n2):
            st_n2.run_cold_verify_capture()
        rec_n2 = json.loads(meta_p.read_text(encoding="utf-8"))
        self.assertEqual(rec_n2["status"], "invalidated")
        self.assertEqual(rec_n2.get("reason"), "verify_not_cleared")
        # N5: mark_boot_armed and record_cold_cycle do NOT carry legacy last_verified_rc=0 onto a new arm/cycle
        st_n2.plan_sha = "e" * 64
        eff_n5 = {"bench_host": "bench.local", "bench_id": "bench-n5", "bench_mac": "00:25:90:77:88:99"}
        cp._write_burnstate_synced(cimp_mod, prof, {"armed_boot_id": "", "cycled_boot_id": "bid-leg", "last_verified_rc": 0, "last_verified_at": "2026-12-01T00:00:00Z"}, card_label="n5c", cfg=eff_n5)
        cp.record_cold_cycle(cimp_mod, prof, "bid-n5-cyc", "n5c", cfg=eff_n5, cycled_live_macs=["00:25:90:77:88:99"])
        bs_n5 = cp.load_burnstate(cimp_mod, prof, "n5c", cfg=eff_n5)
        self.assertNotIn("last_verified_rc", bs_n5)
        self.assertFalse(st_n2._is_burnstate_plan_completed(bs_n5))

        # 5. cimp_plan.py: mark_boot_armed preserves binding + sets last_burn_boot_id, clear writes after_boot_id,
        #    record_cold_cycle picks NEWEST last_verified_at across profile + bench-state mirrors
        eff_pl = {"bench_host": "bench.local", "bench_id": "bench-d11", "bench_mac": "00:25:90:44:55:66"}
        sha_pl1 = "1" * 64
        sha_pl2 = "2" * 64
        sha_sp = hashlib.sha256(p_pre.read_bytes()).hexdigest()
        cp.mark_boot_armed(cimp_mod, prof, card_lbl, "boot-pl-1", plan_sha256=sha_pl1, snapshot_sha256=sha_sp, snapshot_path=str(p_pre), cfg=eff_pl)
        bs_arm1 = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_pl)
        self.assertEqual(bs_arm1.get("last_burn_boot_id"), "boot-pl-1")
        cp.record_burn_outcome(cimp_mod, prof, card_lbl, "boot-pl-1", 0, plan_sha256=sha_pl1, snapshot_sha256=sha_sp, snapshot_path=str(p_pre), cfg=eff_pl)
        cp.record_cold_cycle(cimp_mod, prof, "boot-pl-c1", card_lbl, cfg=eff_pl, cycled_live_macs=["00:25:90:44:55:66"])
        self.assertTrue(cp.clear_verify_required(cimp_mod, prof, card_lbl, 0, plan_sha256=sha_pl1, snapshot_sha256=sha_sp, after_boot_id="boot-pl-c1", cfg=eff_pl, snapshot_path=str(p_pre), after_snapshot_path=str(p_after)))
        bs_c1 = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_pl)
        self.assertEqual(bs_c1.get("last_verified_after_boot_id"), "boot-pl-c1")
        cp.mark_boot_armed(cimp_mod, prof, card_lbl, "boot-hunt-1", reason="hunt", set_verify_pending=False, cfg=eff_pl)
        bs_h1 = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_pl)
        self.assertEqual(bs_h1.get("last_verified_plan_sha256"), sha_pl1)
        self.assertEqual(bs_h1.get("last_verified_after_boot_id"), "boot-pl-c1")
        # Seed older profile mirror vs newer bench-state mirror -> record_cold_cycle MUST pick newest!
        prof_bs_p = Path(cp.burnstate_path(cimp_mod, prof, card_lbl))
        bstate_dir = Path(cp._bench_state_dir(cimp_mod, prof))
        mac_files = [p for p in bstate_dir.glob("mac-*.json") if "bench-d11" in p.read_text(encoding="utf-8")]
        self.assertTrue(mac_files)
        d_old = json.loads(prof_bs_p.read_text(encoding="utf-8"))
        d_old["last_verified_at"] = "2026-12-01T00:00:00Z"
        d_old["last_verified_sync_at"] = "2026-12-01T00:00:00Z"
        d_old["last_verified_plan_sha256"] = sha_pl1
        prof_bs_p.write_text(json.dumps(d_old), encoding="utf-8")
        d_new = json.loads(mac_files[0].read_text(encoding="utf-8"))
        d_new["last_verified_at"] = "2099-12-18T23:59:59Z"
        d_new["last_verified_sync_at"] = "2099-12-18T23:59:59Z"
        d_new["last_verified_plan_sha256"] = sha_pl2
        mac_files[0].write_text(json.dumps(d_new), encoding="utf-8")
        cp.record_cold_cycle(cimp_mod, prof, "boot-pl-c2", card_lbl, cfg=eff_pl, cycled_live_macs=["00:25:90:44:55:66"])
        bs_pick = cp.load_burnstate(cimp_mod, prof, card_lbl, cfg=eff_pl)
        self.assertEqual(bs_pick.get("last_verified_plan_sha256"), sha_pl2)
        self.assertEqual(bs_pick.get("last_verified_at"), "2099-12-18T23:59:59Z")

        # 6. ALL CLI cmd_verify failing paths + persist after_boot_id + bs_post bbid + cmd_run call order
        plan_v = plans_d / "d11-cli-plan.json"
        plan_v.write_text(json.dumps({"schema": "cmp170hx.ffplan.v1", "groups": ["shaders"], "records": [{"row": 299, "word": "0x00000001", "chain": 1, "block": 1}]}), encoding="utf-8")
        sha_pv = hashlib.sha256(plan_v.read_bytes()).hexdigest()
        def _seed_verified():
            cb._persist_diag_verified_snap_cli(prof, card_lbl, str(p_after), burn_boot_id="boot-b1", plan_sha256=sha_pv, after_boot_id="boot-a1", last_verified_at="2026-12-17T10:00:00Z")
        def _run_cmd_verify_case(*, vb_rc=0, burned_unavail=False, reread_err=False, fp_state="noop", cleared_ret=True, bs_bbid="boot-bs-post"):
            _seed_verified()
            ns_v = argparse.Namespace(
                profile=prof, card=card_lbl, plan="" if burned_unavail else str(plan_v),
                snapshot="" if burned_unavail else str(p_pre), after="", capture=True,
                bdf="0000:41:00.0", allow_group=[], outdir=str(plans_d),
            )
            vr_obj = {
                "active": True, "card": card_lbl, "burn_boot_id": "boot-ctx-old",
                "plan_sha256": sha_pv, "snapshot_sha256": sha_sp,
                "plan_path": str(self.root / "missing_burned_plan.json") if burned_unavail else str(plan_v),
                "snapshot_path": str(p_pre),
            }
            def _fake_load_j(pth):
                if reread_err:
                    raise ValueError("corrupt reread")
                if str(pth) == str(plan_v):
                    return json.loads(plan_v.read_text(encoding="utf-8")), sha_pv, plan_v.read_bytes()
                return json.loads(Path(pth).read_text(encoding="utf-8")), sha_sp, Path(pth).read_bytes()
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(cimp_mod, "resolve", return_value=(eff_pl, {}, {card_lbl: {"bdf": "0000:41:00.0"}})))
                es.enter_context(mock.patch.object(cimp_mod, "acquire_controller_lock", return_value=os.open(os.devnull, os.O_RDONLY)))
                es.enter_context(mock.patch.object(cimp_mod, "ensure_session_ssh_password", return_value=None))
                es.enter_context(mock.patch.object(cimp_mod, "bench_env", return_value=(None, dict(os.environ), [])))
                es.enter_context(mock.patch.object(cb, "verify_core_pin", return_value=True))
                es.enter_context(mock.patch.object(cb.cp, "get_verify_required", return_value=vr_obj))
                es.enter_context(mock.patch.object(cb.cp, "capture_cold_snapshot", return_value=str(p_after)))
                es.enter_context(mock.patch.object(cb, "read_bench_boot_id", return_value="boot-cap-new"))
                es.enter_context(mock.patch.object(cb.cp, "record_verify_attempt", return_value=None))
                es.enter_context(mock.patch.object(cb.cp, "clear_verify_required", return_value=cleared_ret))
                es.enter_context(mock.patch.object(cb.cp, "load_burnstate", return_value={
                    "last_verified_burn_boot_id": bs_bbid, "last_verified_plan_sha256": sha_pv,
                    "last_verified_after_boot_id": "boot-cap-new", "last_verified_at": "2026-12-17T15:00:00Z",
                }))
                es.enter_context(mock.patch.object(cb.vb, "cmd_verify", return_value=vb_rc))
                es.enter_context(mock.patch.object(cb.fc, "load_json_sha", side_effect=_fake_load_j))
                es.enter_context(mock.patch.object(cb.fc, "load_plan", return_value={"groups": ["shaders"], "records": [{"row": 299, "word": 1}], "media_keep_off": None}))
                es.enter_context(mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}))
                es.enter_context(mock.patch.object(cb.cp, "run_fuseplan_export", return_value=(fp_state, b"{}", "detail")))
                return cb.cmd_verify(cimp_mod, ns_v)

        for label_c, kw_c, want_reason in (
            ("burned_unavail", {"burned_unavail": True}, "cli_verify_burned_pair_unavailable"),
            ("rc_partial", {"vb_rc": cb.vb.RC_PARTIAL}, f"cli_verify_rc_{cb.vb.RC_PARTIAL}"),
            ("reread_err", {"reread_err": True}, "cli_verify_reread_error"),
            ("fp_mismatch", {"fp_state": "plan"}, "cli_verify_fuseplan_mismatch"),
        ):
            _run_cmd_verify_case(**kw_c)
            rec_v = json.loads(meta_p.read_text(encoding="utf-8"))
            self.assertEqual(rec_v["status"], "invalidated", label_c)
            self.assertEqual(rec_v["reason"], want_reason, label_c)

        # Clean CLI verify persists after_boot_id AND bs_post last_verified_burn_boot_id (NOT stale vr_bbid_ctx)
        rc_vok = _run_cmd_verify_case(vb_rc=cb.vb.RC_OK, cleared_ret=True, bs_bbid="boot-bs-authoritative")
        self.assertEqual(rc_vok, 0)
        rec_vok = json.loads(meta_p.read_text(encoding="utf-8"))
        self.assertEqual(rec_vok["status"], "verified")
        self.assertEqual(rec_vok["after_boot_id"], "boot-cap-new")
        self.assertEqual(rec_vok["burn_boot_id"], "boot-bs-authoritative")

        # cmd_run call order: record_burn_outcome MUST run BEFORE cli_burn_executed invalidation
        order_log: list[str] = []
        orig_inv = cb._invalidate_diag_verified_snap_cli
        def _trace_inv(*a, **kw):
            order_log.append(f"inv:{kw.get('reason', '')}")
            return orig_inv(*a, **kw)
        def _trace_rbo(*a, **kw):
            order_log.append("record_burn_outcome")
            return {}
        eff_cli = dict(eff_pl, bench_dir="/opt/vfi", bench_py="/opt/vfi/venv/bin/python")
        ns_ord = argparse.Namespace(
            profile=prof, card=card_lbl, plan=str(plan_v), snapshot=str(p_pre),
            bdf="0000:41:00.0", dry_run=False, test_row_only=False, step=True, no_step=False,
            yes=False, ack_suspect=False, ack_media=False, complete_partial=False,
            allow_red=False, force_replan=False, media_sweep="", sync_plan=False,
            allow_group=[], rc4_journal_out="", a100_flasher="", a100_rom="", a100_backup_dir="", outdir="",
        )
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.object(cimp_mod, "resolve", return_value=(eff_cli, {}, {card_lbl: {"bdf": "0000:41:00.0"}})))
            es.enter_context(mock.patch.object(cimp_mod, "acquire_controller_lock", return_value=os.open(os.devnull, os.O_RDONLY)))
            es.enter_context(mock.patch.object(cimp_mod, "ensure_session_ssh_password", return_value=None))
            es.enter_context(mock.patch.object(cimp_mod, "bench_env", return_value=(None, dict(os.environ), [])))
            es.enter_context(mock.patch.object(cb, "verify_core_pin", return_value=True))
            es.enter_context(mock.patch.object(cb, "_check_clean_burn_tree", return_value=True))
            es.enter_context(mock.patch.object(cb, "_local_check_and_hashes", return_value=({"groups": ["shaders"], "records": [{"row": 299, "word": 1}], "media_keep_off": None}, {}, sha_pl1, sha_sp)))
            es.enter_context(mock.patch.object(cb, "check_boot_not_consumed", return_value=(True, "boot-ord-9")))
            es.enter_context(mock.patch.object(cb, "_stage_burn_tools", return_value=None))
            es.enter_context(mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:41:00.0"))
            es.enter_context(mock.patch.object(cb, "_ensure_remote_plan_files", return_value=("/opt/vfi/plans/p.json", "/opt/vfi/plans/s.json")))
            es.enter_context(mock.patch.object(cb, "mark_boot_armed", return_value="tok-ord"))
            es.enter_context(mock.patch.object(cb.cp, "enforce_bench_gate", return_value={"ok": True, "eff_live": eff_cli, "live_macs": ["00:25:90:44:55:66"], "boot_id": "boot-ord-9"}))
            es.enter_context(mock.patch.object(cb.cp, "get_suspect", return_value=None))
            es.enter_context(mock.patch.object(cb.cp, "get_replan_required", return_value=[]))
            es.enter_context(mock.patch.object(cb.cp, "get_verify_required", return_value=None))
            es.enter_context(mock.patch.object(cb.cp, "record_burn_outcome", side_effect=_trace_rbo))
            es.enter_context(mock.patch.object(cb, "_invalidate_diag_verified_snap_cli", side_effect=_trace_inv))
            es.enter_context(mock.patch.object(cb.sys.stdin, "isatty", return_value=True))
            es.enter_context(mock.patch.object(cb.sys.stdout, "isatty", return_value=True))
            es.enter_context(mock.patch.object(cb.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, "", "")))
            cb.cmd_run(cimp_mod, ns_ord)
        self.assertIn("record_burn_outcome", order_log)
        self.assertIn("inv:cli_burn_executed", order_log)
        self.assertLess(order_log.index("record_burn_outcome"), order_log.index("inv:cli_burn_executed"))

        # 7. UTC sort: +2h bench skew passes, +10d future cap rejected (rank 0), naive utc ignored in favor of filename
        now_u = datetime.now(timezone.utc)
        p_skew = self.root / "d11-skew-20200101T000000Z.json"
        p_skew.write_text(json.dumps({"utc": (now_u + timedelta(hours=2)).isoformat(timespec="seconds")}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_skew))[0], 1)
        p_fut = self.root / "d11-fut-20200101T000000Z.json"
        p_fut.write_text(json.dumps({"utc": (now_u + timedelta(days=10)).isoformat(timespec="seconds")}), encoding="utf-8")
        # Future utc rejected -> falls back to 2020 filename timestamp (far behind 2026)
        self.assertLess(cimp_ui._snapshot_filename_sort_key(str(p_fut))[1], (now_u - timedelta(days=365)).timestamp())
        p_fut_nofn = self.root / "d11-fut-plain.json"
        p_fut_nofn.write_text(json.dumps({"utc": (now_u + timedelta(days=10)).isoformat(timespec="seconds")}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_fut_nofn))[0], 0)
        p_naive = self.root / "d11-postburn-20261201T000000Z.json"
        p_naive.write_text(json.dumps({"utc": "2026-12-17T12:00:00"}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_naive))[1], datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp())

        # 8. CVD interior whitespace tokens refused (no silent truncation)
        fl_ws = [
            {"index": 0, "bdf": "0000:41:00.0", "uuid": "GPU-A100-0", "is_ga100": True},
            {"index": 1, "bdf": "0000:61:00.0", "uuid": "GPU-A100-1", "is_ga100": True},
        ]
        for ws_cvd in ("0, 1", "0 ,1", "0\t1", "GPU-A100-0, GPU-A100-1"):
            with self.assertRaises(RuntimeError):
                Q.resolve_caller_cuda_visible_uuids(fl_ws, env={"CUDA_VISIBLE_DEVICES": ws_cvd, "CUDA_DEVICE_ORDER": "PCI_BUS_ID"})

    def test_diag_real_postcycle_multicard_clean_refusal_mixed_versions_tui_logging_and_env(self) -> None:
        """Cover real post-cycle card='' burnstate through burn->cycle->abandon->ack->replan->[D]
        (P02/P03/P05/P06/P07/P08/P09/U04-U10), multi-card isolation, clean vfi_burn refusal restore,
        mixed-version burnstates, TUI verify/logging/stderr redirection (U12/U14/U15/V14/B07/B10/U25),
        +4h utc vs +1h filename caps (U19/U20/U22), CVD interior whitespace (Q03), and conftest env (C01/C02)."""
        import argparse
        import contextlib
        import hashlib
        import io
        import shutil
        from datetime import datetime, timedelta, timezone
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui
        import vfi_burn as vb
        from ten_gb import qualify as Q

        # 1. Conftest isolation (active under pytest): short XDG_RUNTIME_DIR <= 33 chars, XDG_CACHE_HOME isolated, CUDA_VISIBLE_DEVICES scrubbed
        if os.environ.get("PYTEST_CURRENT_TEST"):
            xdg_run = os.environ.get("XDG_RUNTIME_DIR", "")
            self.assertTrue(xdg_run and os.path.isdir(xdg_run))
            self.assertTrue(os.path.basename(xdg_run).startswith("cr-"), f"conftest must set isolated short XDG_RUNTIME_DIR, got {xdg_run!r}")
            self.assertLessEqual(len(os.path.join(xdg_run, f"cimp-{os.getuid()}")), cimp_mod._CONTROL_DIR_MAX)
            self.assertTrue(os.environ.get("XDG_CACHE_HOME", ""))
            self.assertNotIn("CUDA_VISIBLE_DEVICES", os.environ)

        # 2. U25: _diag_config_root ignores CIMP_CONFIG=/dev/null and falls back to CIMP_CONFIG_DIR
        with mock.patch.dict(os.environ, {"CIMP_CONFIG": os.devnull, "CIMP_CONFIG_DIR": str(self.root / "cfg_u25")}, clear=False):
            self.assertEqual(cimp_ui._diag_config_root(), str(self.root / "cfg_u25"))

        # 3. Helper for real burnstate + snapshot fixture
        cfg_root = self.root / "r12_diag_cfg"
        prof_dir = cfg_root / "profiles" / "default"
        plans_dir = prof_dir / "plans"
        plans_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_root / "config.json"
        cfg_file.write_text("{}", encoding="utf-8")
        mac = "00:1b:21:12:34:56"
        eff = {"bench_mac": mac, "bench_host": "bench.test", "bench_dir": "/opt/vfi", "bench_py": "/usr/bin/python3"}

        class _FakeCimp:
            @staticmethod
            def profile_dir(p):
                d = cfg_root / "profiles" / p
                d.mkdir(parents=True, exist_ok=True)
                return str(d)
            @staticmethod
            def state_dir():
                d = cfg_root / "bench-state"
                d.mkdir(parents=True, exist_ok=True)
                return str(d)
            @staticmethod
            def resolve(p):
                return dict(eff), {}, {}
            @staticmethod
            def bench_env(p, e, c):
                return 1, dict(os.environ), ["-o", "BatchMode=yes"]
            @staticmethod
            def generate(p, e, c):
                return {}
            @staticmethod
            def ensure_session_ssh_password(p, e):
                return None
            @staticmethod
            def acquire_controller_lock(p):
                return os.open(os.devnull, os.O_RDONLY)
            @staticmethod
            def shell_q(val):
                import shlex
                return shlex.quote(str(val))
            @staticmethod
            def ssh_base_cmd(p, e, batch=None, tty=False):
                return ["ssh", "bench.test"]
            @staticmethod
            def controller_lock_busy(p):
                return False
            @staticmethod
            def bench_host(e):
                return str(e.get("bench_host") or "bench.test")

        def _mk_snap(name: str, dsov: int = 1, die_word: int = 0x12345678, sms: int = 128) -> str:
            p = plans_dir / name
            rows = [f"0x{(die_word + r) & 0xFFFFFFFF:08x}" for r in range(32)]
            gpc_st = "0x23" if sms < 100 else "0x00"
            p.write_text(json.dumps({
                "regs": {"DSOV": hex(dsov), "GPC_STATUS": gpc_st},
                "per_gpc": [{"tpc_status": "0x00"} for _ in range(8)],
                "rows": rows,
            }), encoding="utf-8")
            return str(p)

        snap_pre_a = _mk_snap("c_a-pre.json", dsov=1, die_word=0x11110000, sms=74)
        snap_p1_a = _mk_snap("c_a-postburn-20261201T100000Z.json", dsov=1, die_word=0x11110000, sms=128)
        snap_p2_a = _mk_snap("c_a-postburn-20261202T100000Z.json", dsov=1, die_word=0x11110000, sms=128)
        snap_pre_b = _mk_snap("c_b-pre.json", dsov=1, die_word=0x22220000, sms=74)
        snap_p1_b = _mk_snap("c_b-postburn-20261201T110000Z.json", dsov=1, die_word=0x22220000, sms=128)
        sha_p1 = "1" * 64
        sha_p2 = "2" * 64
        sha_b1 = "3" * 64
        ssha_a = hashlib.sha256(Path(snap_pre_a).read_bytes()).hexdigest()
        ssha_b = hashlib.sha256(Path(snap_pre_b).read_bytes()).hexdigest()
        die_a = cp.snapshot_die_id_sha256(snap_pre_a)

        def _mk_st(card: str, pre_sp: str, after_sp: str = "", bbid: str = "", psha: str = ""):
            with mock.patch.object(cb, "_git_head", return_value="deadbeef"), \
                 mock.patch.object(cimp_ui.UIState, "_init_watch", return_value=None), \
                 mock.patch.object(cimp_ui.UIState, "detect_detached_hunt", return_value=None):
                st = cimp_ui.UIState(_FakeCimp, "default")
            st.eff = dict(eff)
            st.card_label = card
            st.snap_path = pre_sp
            st.after_snap_path = after_sp
            st.burn_boot_id = bbid
            st.plan_sha = psha
            return st

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_file), "CIMP_CONFIG_DIR": str(cfg_root)}, clear=False):
            # 3a. Real Pass-1 burn -> cycle -> verify -> persist -> Pass-2 burn -> REAL cycle (card="") -> abandon -> ack -> replan clear
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-a1", reason="burn", plan_sha256=sha_p1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "c_a", "boot-a1", 0, plan_sha256=sha_p1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a1-cyc", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "c_a", 0, plan_sha256=sha_p1, snapshot_sha256=ssha_a, after_boot_id="boot-a1-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_a, after_snapshot_path=snap_p1_a))
            bs_after_p1 = cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac])
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "c_a", snap_p1_a,
                burn_boot_id="boot-a1", plan_sha256=sha_p1,
                after_boot_id="boot-a1-cyc", last_verified_at=str(bs_after_p1.get("last_verified_at") or ""),
            ))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)

            # Pass-2 burn -> real cold cycle (sets card="") -> ABANDON -> ack_suspect -> clear_replan_required
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-a2", reason="burn", plan_sha256=sha_p2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "c_a", "boot-a2", 0, plan_sha256=sha_p2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a2-cyc", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            bs_post_cyc = cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_post_cyc.get("card"), "")
            self.assertEqual(bs_post_cyc.get("last_burn_boot_id"), "boot-a2")
            ok_ab, msg_ab = cp.abandon_verify_required(
                _FakeCimp, "default", "c_a", "ABANDON c_a",
                last_verify_rc=3, last_verify_boot_id="boot-a2-cyc", last_verify_dsov=1,
                cfg=eff, live_macs=[mac],
            )
            self.assertTrue(ok_ab, msg_ab)
            ok_ack, msg_ack = cp.ack_suspect(_FakeCimp, "default", "c_a", "SUSPECT", cfg=eff, live_macs=[mac])
            self.assertTrue(ok_ack, msg_ack)
            fresh_a = _mk_snap("c_a-fresh-replan.json", dsov=1, die_word=0x11110000, sms=128)
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a2-cyc2", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            cap_rec = cp.record_fresh_cold_capture(
                _FakeCimp, "default", snap_path=fresh_a, boot_id="boot-a2-cyc2", dsov=1,
                card_label="c_a", cfg=eff, always_record=True, live_macs=[mac],
            )
            self.assertIsNotNone(cap_rec)
            self.assertTrue(cp.clear_replan_required_for_new_plan(
                _FakeCimp, "default", new_plan_sha256="4" * 64,
                new_snapshot_sha256=hashlib.sha256(Path(fresh_a).read_bytes()).hexdigest(),
                card_label="c_a", cfg=eff,
                new_snapshot_canonical_sha256=cp.canonical_snapshot_sha256(fresh_a),
                new_snapshot_path=fresh_a,
                die_id_sha256=die_a, fresh_capture=True, captured_boot_id="boot-a2-cyc2",
                captured_ts=str((cap_rec or {}).get("ts") or ""),
                live_macs=[mac],
            ))
            # Kills P05 & U08 & U09: card="" post-cycle state MUST reject stale Pass-1 persisted record!
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")
            # Also kills U09 when last_burn_card is absent (legacy post-cycle burnstate with card="")
            bs_p = cp.burnstate_path(_FakeCimp, "default", "c_a")
            for p_bs in [bs_p] + [str(x) for x in Path(_FakeCimp.state_dir()).glob("*.json")]:
                if os.path.isfile(p_bs):
                    d_bs = json.loads(Path(p_bs).read_text(encoding="utf-8"))
                    d_bs.pop("last_burn_card", None)
                    Path(p_bs).write_text(json.dumps(d_bs), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # P02 + P03 + P09: non-burn arm preserves last_burn_boot_id and NEVER carries last_verified_rc
            for p_bs in [bs_p] + [str(x) for x in Path(_FakeCimp.state_dir()).glob("mac-*.json")]:
                if os.path.isfile(p_bs):
                    d_p3 = json.loads(Path(p_bs).read_text(encoding="utf-8"))
                    d_p3["last_verified_rc"] = 0
                    Path(p_bs).write_text(json.dumps(d_p3), encoding="utf-8")
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-hunt-1", reason="hunt", cfg=eff, live_macs=[mac])
            bs_hunt = cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_hunt.get("last_burn_boot_id"), "boot-a2")
            self.assertNotIn("last_verified_rc", bs_hunt)
            self.assertIn("last_burn_boot_id", cp._KNOWN_BURNSTATE_KEYS)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # U04, U05, U06, U10: persisted empty bbid, in-memory bbid mismatch/empty, invalidated record with valid path
            cp.record_cold_cycle(_FakeCimp, "default", "boot-hunt-cyc", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            meta_p_a = cimp_ui._diag_verified_snap_meta_path("default", "c_a")
            # U04: persisted record with empty burn_boot_id rejected while last_burn_boot_id is set
            md = json.loads(Path(meta_p_a).read_text(encoding="utf-8"))
            md["burn_boot_id"] = ""
            Path(meta_p_a).write_text(json.dumps(md), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")
            # U10: invalidated record with valid path+sha rejected
            md["burn_boot_id"] = "boot-a2"
            md["status"] = "invalidated"
            Path(meta_p_a).write_text(json.dumps(md), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")
            # U05 + U06: remove persisted record; in-memory st.after_snap_path with wrong or empty burn_boot_id rejected!
            Path(meta_p_a).unlink()
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a, snap_p1_a, bbid="boot-a1", psha=sha_p1)), "")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a, snap_p1_a, bbid="", psha=sha_p1)), "")

            # Direct kills for U04, U08, U09, U10 in _select_post_burn_diag_snapshot:
            bs_files_u = [bs_p] + [str(x) for x in Path(_FakeCimp.state_dir()).glob("mac-*.json")]
            def _write_all_bs(d_obj: dict) -> None:
                for f_bs in bs_files_u:
                    Path(f_bs).write_text(json.dumps(d_obj), encoding="utf-8")
            # U10: meta matches every binding field EXCEPT status="invalidated" -> MUST return ""!
            for _sc_f in list(Path(_FakeCimp.profile_dir("default")).glob("*burnstate*")) + list(Path(_FakeCimp.state_dir()).glob("*.json")):
                if _sc_f.name not in ("bench-burnstate.json",) and "retired" in _sc_f.name or "journal" in _sc_f.name:
                    _sc_f.unlink(missing_ok=True)
            _write_all_bs({
                "bench_mac": mac, "burnstate_format": 2, "card": "c_a", "reason": "cold-cycle",
                "armed_boot_id": "", "cycled_boot_id": "boot-a1-cyc",
                "last_burn_boot_id": "boot-a1", "last_burn_card": "c_a",
                "last_verified_burn_boot_id": "boot-a1", "last_verified_plan_sha256": sha_p1,
                "last_verified_after_boot_id": "boot-a1-cyc", "last_verified_card": "c_a",
                "last_verified_at": str(bs_after_p1.get("last_verified_at") or ""),
            })
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "c_a", snap_p1_a, burn_boot_id="boot-a1", plan_sha256=sha_p1,
                after_boot_id="boot-a1-cyc", last_verified_at=str(bs_after_p1.get("last_verified_at") or ""),
            ))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)
            md_u10 = json.loads(Path(meta_p_a).read_text(encoding="utf-8"))
            md_u10["status"] = "invalidated"
            Path(meta_p_a).write_text(json.dumps(md_u10), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # U04: burnstate has ONLY last_burn_boot_id (no last_verified_*, no plan_sha256), meta has empty burn_boot_id=""
            _write_all_bs({
                "bench_mac": mac, "burnstate_format": 2, "card": "c_a", "reason": "cold-cycle",
                "armed_boot_id": "", "cycled_boot_id": "boot-a2-cyc",
                "last_burn_boot_id": "boot-a2", "last_burn_card": "c_a",
            })
            self.assertTrue(cb._persist_diag_verified_snap_cli("default", "c_a", snap_p1_a, burn_boot_id="", plan_sha256=sha_p1))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # U09: burnstate has card="" (post-cycle) + plan_sha256=sha_p2 (no last_burn_boot_id/last_verified_*), meta has sha_p1
            _write_all_bs({
                "bench_mac": mac, "burnstate_format": 2, "card": "", "reason": "cold-cycle",
                "armed_boot_id": "", "cycled_boot_id": "boot-a2-cyc", "plan_sha256": sha_p2,
            })
            self.assertTrue(cb._persist_diag_verified_snap_cli("default", "c_a", snap_p1_a, burn_boot_id="boot-a1", plan_sha256=sha_p1))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # U08: fallback scan (no meta file, after_sp="") with post-cycle card="", last_burn_card="", last_burn_boot_id != last_verified_burn_boot_id
            Path(meta_p_a).unlink(missing_ok=True)
            _write_all_bs({
                "bench_mac": mac, "burnstate_format": 2, "card": "", "reason": "cold-cycle",
                "armed_boot_id": "", "cycled_boot_id": "boot-a2-cyc",
                "last_burn_boot_id": "boot-a2", "last_verified_burn_boot_id": "boot-a1",
            })
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), "")

            # P06 + P07 + P08 + mixed2/mixed4: legacy/mixed-version armed burnstate & two copies with different timestamps
            bs_files = [bs_p] + [str(x) for x in Path(_FakeCimp.state_dir()).glob("mac-*.json")]
            self.assertGreaterEqual(len(bs_files), 2)
            # Mixed-version burn: older build burned boot-mixed-p2 (reason=burn) leaving stale last_burn_boot_id=boot-a1
            d_mix = json.loads(Path(bs_files[0]).read_text(encoding="utf-8"))
            d_mix["armed_boot_id"] = "boot-mixed-p2"
            d_mix["reason"] = "burn"
            d_mix["card"] = "c_a"
            d_mix["last_burn_boot_id"] = "boot-a1"
            d_mix["ts"] = "2026-12-17T10:00:00Z"
            for f_bs in bs_files:
                Path(f_bs).write_text(json.dumps(d_mix), encoding="utf-8")
            cp.record_cold_cycle(_FakeCimp, "default", "boot-mixed-cyc", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            self.assertEqual(cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), "boot-mixed-p2")

            # P07 + P08: two burnstate copies with different ts -> record_cold_cycle picks NEWEST ts regardless of order!
            for idx_pair, (ts0, b0, ts1, b1) in enumerate((
                ("2026-12-17T08:00:00Z", "boot-older", "2026-12-17T12:00:00Z", "boot-newer"),
                ("2026-12-17T12:00:00Z", "boot-newer2", "2026-12-17T08:00:00Z", "boot-older2"),
            )):
                d0 = {"armed_boot_id": "", "card": "", "cycled_boot_id": f"c0-{idx_pair}", "reason": "cold-cycle", "ts": ts0, "last_burn_boot_id": b0, "last_burn_card": "c_a"}
                d1 = {"armed_boot_id": "", "card": "", "cycled_boot_id": f"c1-{idx_pair}", "reason": "cold-cycle", "ts": ts1, "last_burn_boot_id": b1, "last_burn_card": "c_a"}
                Path(bs_files[0]).write_text(json.dumps(d0), encoding="utf-8")
                Path(bs_files[1]).write_text(json.dumps(d1), encoding="utf-8")
                cp.record_cold_cycle(_FakeCimp, "default", f"boot-p78-{idx_pair}", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
                want_b = b1 if ts1 > ts0 else b0
                self.assertEqual(cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), want_b)

            # mixed1: abandon_verify_required folds matched burn_boot_id into stale last_burn_boot_id
            d_m1 = {
                "armed_boot_id": "", "card": "", "cycled_boot_id": "boot-m1-cyc", "reason": "cold-cycle",
                "ts": "2026-12-17T13:00:00Z", "last_burn_boot_id": "boot-a1", "last_burn_card": "c_a",
                "last_verified_burn_boot_id": "boot-a1", "last_verified_card": "c_a",
                "bench_mac": mac, "burnstate_format": 2,
                "verify_required": {"rc": 0, "burn_boot_id": "boot-m1-p2", "plan_sha256": sha_p2, "snapshot_sha256": ssha_a, "card": "c_a", "ts": "2026-12-17T12:55:00Z"},
                "verify_required_list": [{"rc": 0, "burn_boot_id": "boot-m1-p2", "plan_sha256": sha_p2, "snapshot_sha256": ssha_a, "card": "c_a", "ts": "2026-12-17T12:55:00Z"}],
            }
            for f_bs in bs_files:
                Path(f_bs).write_text(json.dumps(d_m1), encoding="utf-8")
            ok_m1, msg_m1 = cp.abandon_verify_required(
                _FakeCimp, "default", "c_a", "ABANDON c_a",
                last_verify_rc=3, last_verify_boot_id="boot-m1-cyc", last_verify_dsov=1,
                cfg=eff, live_macs=[mac],
            )
            self.assertTrue(ok_m1, msg_m1)
            self.assertEqual(cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), "boot-m1-p2")

            # 3b. Cross-card isolation (multicard) + clean vfi_burn refusal restore (refused)
            for f_bs in bs_files:
                Path(f_bs).unlink(missing_ok=True)
            for _sc_f in list(Path(_FakeCimp.profile_dir("default")).glob("*burnstate*")) + list(Path(_FakeCimp.state_dir()).glob("*.json")):
                if _sc_f.name not in ("bench-burnstate.json",) and "retired" in _sc_f.name or "journal" in _sc_f.name:
                    _sc_f.unlink(missing_ok=True)
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-mc-a1", reason="burn", plan_sha256=sha_p1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "c_a", "boot-mc-a1", 0, plan_sha256=sha_p1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-mc-a1c", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "c_a", 0, plan_sha256=sha_p1, snapshot_sha256=ssha_a, after_boot_id="boot-mc-a1c", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_a, after_snapshot_path=snap_p1_a))
            bs_mc_a = cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac])
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "c_a", snap_p1_a, burn_boot_id="boot-mc-a1", plan_sha256=sha_p1,
                after_boot_id="boot-mc-a1c", last_verified_at=str(bs_mc_a.get("last_verified_at") or ""),
            ))
            # Card B burns + verifies on same profile -> Card A [D] STILL returns Card A snapshot before & after hunt/cycle!
            cp.mark_boot_armed(_FakeCimp, "default", "c_b", "boot-mc-b1", reason="burn", plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "c_b", "boot-mc-b1", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-mc-b1c", card_label="c_b", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "c_b", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, after_boot_id="boot-mc-b1c", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_b, after_snapshot_path=snap_p1_b))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-mc-ahunt", reason="hunt", cfg=eff, live_macs=[mac])
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)
            cp.record_cold_cycle(_FakeCimp, "default", "boot-mc-ahuntc", card_label="c_a", cfg=eff, cycled_live_macs=[mac])
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)

            # Clean vfi_burn refusal on Pass-2 restores previous last_burn_boot_id & does not break [D]!
            cp.mark_boot_armed(_FakeCimp, "default", "c_a", "boot-ref-p2", reason="burn", plan_sha256=sha_p2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, write_token="tok-r1", cfg=eff, live_macs=[mac])
            self.assertTrue(cp.clear_pending_verify_on_clean_refusal(_FakeCimp, "default", "c_a", "boot-ref-p2", cfg=eff, write_token="tok-r1", live_macs=[mac]))
            bs_ref = cp.load_burnstate(_FakeCimp, "default", "c_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_ref.get("reason"), "burn-refused")
            self.assertNotEqual(bs_ref.get("last_burn_boot_id"), "boot-ref-p2")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("c_a", snap_pre_a)), snap_p1_a)

            # 4. TUI verify: U12 (not owed still persists), U14 + V14 (persist OSError raises + logs WARNING), U15 (rc!=0 invalidate OSError logs WARNING)
            st_v = _mk_st("c_a", snap_pre_a, after_sp="", bbid="boot-mc-a1", psha=sha_p1)
            st_v.plan_path = str(plans_dir / "c_a-plan.json")
            Path(st_v.plan_path).write_text("{}", encoding="utf-8")
            st_v.plan_sha = sha_p1
            st_v.snap_sha = ssha_a
            st_v.log_lines = []
            st_v.log = st_v.log_lines.append
            # V14: _persist_verified_post_burn_snapshot MUST re-raise OSError
            with mock.patch.object(cimp_ui.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    cimp_ui._persist_verified_post_burn_snapshot(st_v, snap_p2_a)

            def _run_tui_v(rc_ret: int, *, fail_persist: bool = False, fail_inval: bool = False):
                st_v.log_lines.clear()
                st_v.verify_rc = None
                st_v.after_snap_path = ""
                st_v.cold_cycled = True
                st_v.cycle_boot_id = "boot-v12"
                Path(cimp_ui._diag_verified_snap_meta_path("default", "c_a")).unlink(missing_ok=True)
                p_ctx = mock.patch.object(cimp_ui, "_persist_verified_post_burn_snapshot", side_effect=OSError("no space")) if fail_persist else contextlib.nullcontext()
                i_ctx = mock.patch.object(cimp_ui, "_invalidate_verified_post_burn_snapshot", side_effect=OSError("ro fs")) if fail_inval else contextlib.nullcontext()
                def _fake_cmd_v(_cm, _a):
                    shutil.copyfile(snap_p2_a, _a.after)
                    sys.stderr.write("tui_verify_stderr_line\n")
                    return rc_ret
                with mock.patch.object(st_v, "_check_local_bench_preflight", return_value=(True, "")), \
                     mock.patch.object(st_v, "hunt_alive", return_value=False), \
                     mock.patch.object(st_v, "has_active_hold", return_value=False), \
                     mock.patch.object(st_v, "reload_cold_cycle_from_burnstate", return_value=None), \
                     mock.patch.object(st_v, "_enforce_bench_gate", return_value=(True, "", {"eff_live": dict(eff), "live_macs": [mac]})), \
                     mock.patch.object(st_v, "_get_verify_required", return_value=None), \
                     mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="boot-v12"), \
                     mock.patch.object(cb, "cmd_verify", side_effect=_fake_cmd_v), \
                     p_ctx, i_ctx:
                    return st_v.run_cold_verify_capture()

            # U12: not owed + rc=0 -> persists! Also checks redirect_stderr captured stderr into verify_output!
            _run_tui_v(0)
            self.assertTrue(os.path.isfile(cimp_ui._diag_verified_snap_meta_path("default", "c_a")))
            self.assertTrue(any("tui_verify_stderr_line" in ln for ln in st_v.verify_output), st_v.verify_output)
            # U14: persist OSError logs WARNING in TUI log
            _run_tui_v(0, fail_persist=True)
            self.assertTrue(any("WARNING: failed to save verified post-burn diagnostic record" in ln for ln in st_v.log_lines), st_v.log_lines)
            # U15: rc!=0 invalidate OSError logs WARNING in TUI log
            _run_tui_v(3, fail_inval=True)
            self.assertTrue(any("WARNING: failed to invalidate diagnostic record" in ln for ln in st_v.log_lines), st_v.log_lines)

            # B07: CLI cmd_verify capture with DSOV != 1 invalidates diag record with cli_verify_dsov_not_1
            snap_dsov0 = _mk_snap("c_a-dsov0.json", dsov=0, die_word=0x11110000)
            self.assertTrue(cb._persist_diag_verified_snap_cli("default", "c_a", snap_p2_a, burn_boot_id="boot-mc-a1", plan_sha256=sha_p1))
            a_v0 = argparse.Namespace(
                profile="default", card="c_a", plan=st_v.plan_path, snapshot=snap_pre_a,
                after=snap_dsov0, capture=True, allow_group=[], media_keep_off_nvdec=None,
                media_keep_off_nvjpg_ofa=None, media_sweep=None, bdf="0000:41:00.0",
            )
            fake_plan_v0 = {"groups": ["sm_unlock"], "records": [{"row": 300}]}
            plan_sha_v0 = hashlib.sha256(Path(st_v.plan_path).read_bytes()).hexdigest()
            vr_v0 = {"rc": 0, "plan_sha256": plan_sha_v0, "snapshot_sha256": ssha_a, "burn_boot_id": "boot-mc-a1", "card": "c_a"}
            with mock.patch.object(cb, "_resolve_card_files", return_value=("c_a", {"bdf": "0000:41:00.0"}, st_v.plan_path, snap_pre_a, "", "")), \
                 mock.patch.object(cp, "get_verify_required", return_value=vr_v0), \
                 mock.patch.object(cp, "record_verify_attempt", return_value=None), \
                 mock.patch.object(cb, "_local_check_and_hashes", return_value=(fake_plan_v0, {}, sha_p1, ssha_a)), \
                 mock.patch.object(cp, "bench_locked", return_value=contextlib.nullcontext()), \
                 mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "eff_live": dict(eff), "live_macs": [mac]}), \
                 mock.patch.object(cb, "read_bench_boot_id", return_value="boot-b07"), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=snap_dsov0), \
                 mock.patch.object(cb.vb, "cmd_verify", return_value=0), \
                 mock.patch.object(cb.fc, "load_plan", return_value=fake_plan_v0), \
                 mock.patch.object(cp, "run_fuseplan_export", return_value=("noop", b"", "ok")):
                rc_d0 = cb.cmd_verify(_FakeCimp, a_v0)
            self.assertEqual(rc_d0, 0)
            md_d0 = json.loads(Path(cimp_ui._diag_verified_snap_meta_path("default", "c_a")).read_text(encoding="utf-8"))
            self.assertEqual(md_d0.get("status"), "invalidated")
            self.assertEqual(md_d0.get("reason"), "cli_verify_dsov_not_1")

            # B10: real cb.cmd_run calls record_burn_outcome BEFORE cli_burn_executed invalidation
            inv_calls_b10: list[str] = []
            def _rec_boom(*_a, **_k):
                raise RuntimeError("boom_rbo")
            a_run_b10 = argparse.Namespace(
                profile="default", card="c_a", plan=st_v.plan_path, snapshot=snap_pre_a,
                bdf="0000:41:00.0", outdir="/opt/vfi/vfi-burns", no_step=False,
                test_row_only=False, complete_partial=False, partial_journal="",
                sync_plan=False, allow_group=[], media_keep_off_nvdec=None,
                media_keep_off_nvjpg_ofa=None, media_sweep=None, rc4_journal_out="",
                a100_flasher="", a100_rom="", a100_backup_dir="",
            )
            fake_plan_b10 = {"groups": ["sm_unlock"], "records": [{"row": 300}]}
            class _FakeTty(io.StringIO):
                def isatty(self):
                    return True
            fake_out_b10 = _FakeTty()
            with contextlib.ExitStack() as _es_b10:
                for _p_b10 in (
                    mock.patch.object(cb.sys, "stdin", _FakeTty()),
                    mock.patch.object(cb.sys, "stdout", fake_out_b10),
                    mock.patch.object(cb, "_check_clean_burn_tree", return_value=True),
                    mock.patch.object(cb, "verify_core_pin", return_value=True),
                    mock.patch.object(cb, "_check_not_abandoned_paths", return_value=(True, "")),
                    mock.patch.object(cp, "check_plan_not_abandoned", return_value=(True, "")),
                    mock.patch.object(cp, "check_verify_not_owed", return_value=(True, "")),
                    mock.patch.object(cp, "check_not_suspect", return_value=(True, "")),
                    mock.patch.object(cp, "check_media_functional_not_owed", return_value=(True, "")),
                    mock.patch.object(cb, "_resolve_card_files", return_value=("c_a", {"bdf": "0000:41:00.0"}, st_v.plan_path, snap_pre_a, "", "")),
                    mock.patch.object(cb, "_local_check_and_hashes", return_value=(fake_plan_b10, {}, sha_p1, ssha_a)),
                    mock.patch.object(cp, "bench_locked", return_value=contextlib.nullcontext()),
                    mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "eff_live": dict(eff), "live_macs": [mac]}),
                    mock.patch.object(cb, "check_boot_not_consumed", return_value=(True, "boot-b10")),
                    mock.patch.object(cb, "_stage_burn_tools", return_value=None),
                    mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:41:00.0"),
                    mock.patch.object(cb, "_ensure_remote_plan_files", return_value=("/opt/vfi/p.json", "/opt/vfi/s.json")),
                    mock.patch.object(cb, "mark_boot_armed", return_value=None),
                    mock.patch.object(cb.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0)),
                    mock.patch.object(cb, "_invalidate_diag_verified_snap_cli", side_effect=lambda *a, **k: (inv_calls_b10.append(k.get("reason", "")) or True)),
                    mock.patch.object(cp, "record_burn_outcome", side_effect=_rec_boom),
                ):
                    _es_b10.enter_context(_p_b10)
                try:
                    rc_b10 = cb.cmd_run(_FakeCimp, a_run_b10)
                    self.fail(f"expected RuntimeError from record_burn_outcome, got rc={rc_b10} out={fake_out_b10.getvalue()!r}")
                except RuntimeError as _exc_b10:
                    self.assertIn("boom_rbo", str(_exc_b10))
            self.assertIn("cli_burn_started", inv_calls_b10)
            self.assertNotIn("cli_burn_executed", inv_calls_b10)

        # 5. UTC sort cap (+4h) vs filename cap (+1h) with plain non-timestamped filenames (kills U19/U20/U22!)
        now_u = datetime.now(timezone.utc)
        p_utc_25h = self.root / "plain_utc_25h.json"
        p_utc_25h.write_text(json.dumps({"utc": (now_u + timedelta(hours=2, minutes=30)).isoformat(timespec="seconds")}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_utc_25h))[0], 1)  # kills U19 (+1h)
        p_utc_6h = self.root / "plain_utc_6h.json"
        p_utc_6h.write_text(json.dumps({"utc": (now_u + timedelta(hours=6)).isoformat(timespec="seconds")}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_utc_6h))[0], 0)  # kills U20 (+8h)
        fn_25h_ts = (now_u + timedelta(hours=2, minutes=30)).strftime("%Y%m%dT%H%M%SZ")
        p_fn_25h = self.root / f"c_a-postburn-{fn_25h_ts}.json"
        p_fn_25h.write_text(json.dumps({"regs": {"DSOV": "0x1"}}), encoding="utf-8")
        self.assertEqual(cimp_ui._snapshot_filename_sort_key(str(p_fn_25h))[0], 0)  # kills U22 (filename cap widened to +4h)

        # 6. Q03: CVD interior whitespace in second token ('0,1	2') refused
        fl_q03 = [
            {"index": 0, "bdf": "0000:41:00.0", "uuid": "GPU-A100-0", "is_ga100": True},
            {"index": 1, "bdf": "0000:61:00.0", "uuid": "GPU-A100-1", "is_ga100": True},
            {"index": 2, "bdf": "0000:81:00.0", "uuid": "GPU-A100-2", "is_ga100": True},
        ]
        with self.assertRaises(RuntimeError) as ctx_q03:
            Q.resolve_caller_cuda_visible_uuids(fl_q03, env={"CUDA_VISIBLE_DEVICES": "0,1\t2", "CUDA_DEVICE_ORDER": "PCI_BUS_ID"})
        self.assertIn("whitespace", str(ctx_q03.exception).lower())

    def test_per_card_binding_cross_card_mixed_version_tui_verify_and_conftest(self) -> None:
        """Cover per-card last_burn/last_verified binding across Card A/B abandon, persist-failure,
        refusal-after-abandon, mixed-version legacy burnstate/journal/retired files, CLI and TUI
        burn-start invalidation refusal, TUI verify stderr/warning/per-card boot_id handling,
        and conftest XDG_RUNTIME_DIR uniqueness and cleanup."""
        import argparse
        import contextlib
        import hashlib
        import importlib
        import io
        import shlex
        import sys
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui

        cfg_root = self.root / "iso_cfg_a"
        cfg_file = cfg_root / "config.json"
        prof_dir = cfg_root / "profiles" / "default"
        plans_dir = prof_dir / "plans"
        st_dir = cfg_root / "bench-state"
        plans_dir.mkdir(parents=True, exist_ok=True)
        st_dir.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text("{}", encoding="utf-8")
        mac = "00:11:22:33:44:55"
        eff = {"bench_mac": mac, "bench_host": "bench.test", "bench_user": "root", "bench_dir": "/opt/vfi", "bench_py": "/opt/vfi/venv/bin/python"}

        class _FakeCimp:
            @staticmethod
            def profile_dir(profile="default"):
                return str(prof_dir)
            @staticmethod
            def state_dir():
                return str(st_dir)
            @staticmethod
            def resolve(p):
                return dict(eff), {}, {}
            @staticmethod
            def bench_env(p, e, c):
                return 1, dict(os.environ), ["-o", "BatchMode=yes"]
            @staticmethod
            def generate(p, e, c):
                return {}
            @staticmethod
            def ensure_session_ssh_password(p, e):
                return None
            @staticmethod
            def acquire_controller_lock(p):
                return os.open(os.devnull, os.O_RDONLY)
            @staticmethod
            def shell_q(val):
                return shlex.quote(str(val))
            @staticmethod
            def ssh_base_cmd(p, e, batch=None, tty=False):
                return ["ssh", "bench.test"]
            @staticmethod
            def controller_lock_busy(p):
                return False
            @staticmethod
            def bench_host(e):
                return str(e.get("bench_host") or "bench.test")

        def _mk_snap(name: str, die_word: int, sms: int = 128) -> str:
            p = plans_dir / name
            rows = [f"0x{(die_word + r) & 0xFFFFFFFF:08x}" for r in range(32)]
            p.write_text(json.dumps({
                "regs": {"DSOV": "0x1", "GPC_STATUS": "0x23" if sms < 100 else "0x00"},
                "per_gpc": [{"tpc_status": "0x00"} for _ in range(8)],
                "rows": rows,
            }), encoding="utf-8")
            return str(p)

        snap_pre_a = _mk_snap("card_a-pre.json", 0x11110000, sms=74)
        snap_p1_a = _mk_snap("card_a-postburn-20261201T100000Z.json", 0x11110000, sms=128)
        snap_pre_b = _mk_snap("card_b-pre.json", 0x22220000, sms=74)
        snap_p1_b = _mk_snap("card_b-postburn-20261201T110000Z.json", 0x22220000, sms=128)
        ssha_a = hashlib.sha256(Path(snap_pre_a).read_bytes()).hexdigest()
        ssha_b = hashlib.sha256(Path(snap_pre_b).read_bytes()).hexdigest()
        sha_a1 = "a1" * 32
        sha_a2 = "a2" * 32
        sha_a3 = "a3" * 32
        sha_b1 = "b1" * 32

        def _mk_st(cimp_cls, card_lbl: str, pre_p: str, after_p: str = "", bbid: str = "", psha: str = ""):
            with mock.patch.object(cb, "_git_head", return_value="deadbeef"), \
                 mock.patch.object(cimp_ui.UIState, "_init_watch", return_value=None), \
                 mock.patch.object(cimp_ui.UIState, "detect_detached_hunt", return_value=None):
                st = cimp_ui.UIState(cimp_cls, "default")
            st.eff = dict(eff)
            st.card_label = card_lbl
            st.snap_path = pre_p
            st.after_snap_path = after_p
            st.burn_boot_id = bbid
            st.plan_sha = psha
            return st

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_file), "CIMP_CONFIG_DIR": str(cfg_root)}, clear=False):
            # 1. Cross-card xcard_abandon: A P1 verified -> A P2 burned & abandoned (disk meta left intact) ->
            #    B P1 burned & verified -> [D B] returns B's snap, [D A] returns ""
            cp.mark_boot_armed(_FakeCimp, "default", "card_a", "boot-a1", reason="burn", plan_sha256=sha_a1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "card_a", "boot-a1", 0, plan_sha256=sha_a1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a1-cyc", card_label="card_a", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "card_a", 0, plan_sha256=sha_a1, snapshot_sha256=ssha_a, after_boot_id="boot-a1-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_a, after_snapshot_path=snap_p1_a))
            bs_a1 = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "card_a", snap_p1_a, burn_boot_id="boot-a1", plan_sha256=sha_a1,
                after_boot_id="boot-a1-cyc", last_verified_at=str(bs_a1.get("last_verified_at") or ""),
            ))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_a", snap_pre_a)), snap_p1_a)

            # Non-burn arm carries last_burn_card, prev_last_burn_*, and per-card maps
            cp.mark_boot_armed(_FakeCimp, "default", "card_a", "boot-a2", reason="burn", plan_sha256=sha_a2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            bs_arm_a2 = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_arm_a2.get("last_burn_card"), "card_a")
            self.assertEqual(bs_arm_a2.get("prev_last_burn_boot_id"), "boot-a1")
            self.assertEqual(bs_arm_a2.get("prev_last_burn_card"), "card_a")
            cp.mark_boot_armed(_FakeCimp, "default", "card_a", "boot-hunt-x", reason="hunt", cfg=eff, live_macs=[mac])
            bs_after_hunt = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_after_hunt.get("last_burn_card"), "card_a")
            self.assertEqual(bs_after_hunt.get("prev_last_burn_boot_id"), "boot-a1")
            self.assertEqual(bs_after_hunt.get("prev_last_burn_card"), "card_a")

            cp.record_burn_outcome(_FakeCimp, "default", "card_a", "boot-a2", 0, plan_sha256=sha_a2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a2-cyc", card_label="card_a", cfg=eff, cycled_live_macs=[mac])
            ok_ab, msg_ab = cp.abandon_verify_required(
                _FakeCimp, "default", "card_a", "ABANDON card_a",
                last_verify_rc=3, last_verify_boot_id="boot-a2-cyc", last_verify_dsov=1,
                cfg=eff, live_macs=[mac],
            )
            self.assertTrue(ok_ab, msg_ab)
            ok_ack, msg_ack = cp.ack_suspect(_FakeCimp, "default", "card_a", "SUSPECT", cfg=eff, live_macs=[mac])
            self.assertTrue(ok_ack, msg_ack)
            fresh_a = _mk_snap("card_a-fresh-post.json", 0x11110000, sms=128)
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a2-cyc2", card_label="card_a", cfg=eff, cycled_live_macs=[mac])
            cap_rec = cp.record_fresh_cold_capture(
                _FakeCimp, "default", snap_path=fresh_a, boot_id="boot-a2-cyc2", dsov=1,
                card_label="card_a", cfg=eff, always_record=True, live_macs=[mac],
            )
            self.assertIsNotNone(cap_rec)
            self.assertTrue(cp.clear_replan_required_for_new_plan(
                _FakeCimp, "default", new_plan_sha256=sha_a3,
                new_snapshot_sha256=hashlib.sha256(Path(fresh_a).read_bytes()).hexdigest(),
                card_label="card_a", cfg=eff,
                new_snapshot_canonical_sha256=cp.canonical_snapshot_sha256(fresh_a),
                new_snapshot_path=fresh_a,
                die_id_sha256=cp.snapshot_die_id_sha256(snap_pre_a), fresh_capture=True,
                captured_boot_id="boot-a2-cyc2", captured_ts=str((cap_rec or {}).get("ts") or ""),
                live_macs=[mac],
            ))
            bs_ab = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_ab.get("last_burn_card"), "card_a")
            self.assertEqual((bs_ab.get("last_burn_by_card") or {}).get("card_a", {}).get("boot_id"), "boot-a2")

            # Refusal-after-abandon on A MUST keep boot-a2 (never restore boot-a1) so [D A] stays ""
            cp.mark_boot_armed(_FakeCimp, "default", "card_a", "boot-a3", reason="burn", plan_sha256=sha_a3, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.clear_pending_verify_on_clean_refusal(_FakeCimp, "default", "card_a", "boot-a3", cfg=eff, live_macs=[mac])
            bs_ref_ab = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertEqual((bs_ref_ab.get("last_burn_by_card") or {}).get("card_a", {}).get("boot_id"), "boot-a2")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_a", snap_pre_a)), "")

            # Card B burns and verifies cleanly -> [D B] works, [D A] STILL ""
            cp.mark_boot_armed(_FakeCimp, "default", "card_b", "boot-b1", reason="burn", plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "card_b", "boot-b1", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-b1-cyc", card_label="card_b", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "card_b", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, after_boot_id="boot-b1-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_b, after_snapshot_path=snap_p1_b))
            bs_b1 = cp.load_burnstate(_FakeCimp, "default", "card_b", cfg=eff, live_macs=[mac])
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "card_b", snap_p1_b, burn_boot_id="boot-b1", plan_sha256=sha_b1,
                after_boot_id="boot-b1-cyc", last_verified_at=str(bs_b1.get("last_verified_at") or ""),
            ))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_b", snap_pre_b)), snap_p1_b)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_a", snap_pre_a)), "")
            # In-memory Pass-1 capture for A also rejected while B is last_verified_card
            self.assertEqual(
                cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_a", snap_pre_a, snap_p1_a, bbid="boot-a1", psha=sha_a1)),
                "",
            )

            # 2. Cross-card xcard_persistfail: A Pass-2 verified without updating disk meta -> B verifies -> [D A] still ""
            cp.mark_boot_armed(_FakeCimp, "default", "card_a", "boot-a4", reason="burn", plan_sha256=sha_a2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "card_a", "boot-a4", 0, plan_sha256=sha_a2, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-a4-cyc", card_label="card_a", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "card_a", 0, plan_sha256=sha_a2, snapshot_sha256=ssha_a, after_boot_id="boot-a4-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_a, after_snapshot_path=snap_p1_a))
            cp.mark_boot_armed(_FakeCimp, "default", "card_b", "boot-b2", reason="burn", plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_burn_outcome(_FakeCimp, "default", "card_b", "boot-b2", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
            cp.record_cold_cycle(_FakeCimp, "default", "boot-b2-cyc", card_label="card_b", cfg=eff, cycled_live_macs=[mac])
            self.assertTrue(cp.clear_verify_required(_FakeCimp, "default", "card_b", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, after_boot_id="boot-b2-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_b, after_snapshot_path=snap_p1_b))
            bs_b2 = cp.load_burnstate(_FakeCimp, "default", "card_b", cfg=eff, live_macs=[mac])
            self.assertTrue(cb._persist_diag_verified_snap_cli(
                "default", "card_b", snap_p1_b, burn_boot_id="boot-b2", plan_sha256=sha_b1,
                after_boot_id="boot-b2-cyc", last_verified_at=str(bs_b2.get("last_verified_at") or ""),
            ))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_b", snap_pre_b)), snap_p1_b)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_FakeCimp, "card_a", snap_pre_a)), "")

            # 3. Isolated burnstate helper edge cases (clean refusal pop, mismatch bid, prev_last_burn_card,
            #    stale prev pop, outcome-only last_burn, legacy clear_verify_required folding, legacy reason="",
            #    mixed-version m6 unscoped last_verified_at, mixed5 journal abandon_verify)
            iso_root = self.root / "iso_cfg_b"
            iso_cfg = iso_root / "config.json"
            p_iso = iso_root / "profiles" / "default"
            s_iso = iso_root / "bench-state"
            p_iso.mkdir(parents=True, exist_ok=True)
            s_iso.mkdir(parents=True, exist_ok=True)
            iso_cfg.write_text("{}", encoding="utf-8")

            class _IsoCimp(_FakeCimp):
                @staticmethod
                def profile_dir(profile="default"):
                    return str(p_iso)
                @staticmethod
                def state_dir():
                    return str(s_iso)

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(iso_cfg), "CIMP_CONFIG_DIR": str(iso_root)}, clear=False):
                bs_files = lambda: [p_iso / "bench-burnstate.json"] + list(s_iso.glob("mac-*.json"))
                def _write_iso(obj):
                    for fp in bs_files():
                        fp.write_text(json.dumps(obj), encoding="utf-8")

                # First-ever burn clean refusal pops last_burn_boot_id / last_burn_card
                cp.mark_boot_armed(_IsoCimp, "default", "c1", "boot-first", reason="burn", plan_sha256=sha_a1, cfg=eff, live_macs=[mac])
                cp.clear_pending_verify_on_clean_refusal(_IsoCimp, "default", "c1", "boot-first", cfg=eff, live_macs=[mac])
                bs_f1 = cp.load_burnstate(_IsoCimp, "default", "c1", cfg=eff, live_macs=[mac])
                self.assertFalse(bs_f1.get("last_burn_boot_id"))
                self.assertFalse(bs_f1.get("last_burn_card"))

                # Clean refusal with non-matching boot_id (when that boot_id IS removed from pending list) must NOT overwrite last_burn_boot_id
                cp.mark_boot_armed(_IsoCimp, "default", "c1", "boot-real", reason="burn", plan_sha256=sha_a1, cfg=eff, live_macs=[mac])
                d_f03 = cp.load_burnstate(_IsoCimp, "default", "c1", cfg=eff, live_macs=[mac])
                d_f03["verify_required_list"] = [
                    {"card": "c1", "burn_boot_id": "boot-other", "rc": "pending", "plan_sha256": sha_a2},
                    {"card": "c1", "burn_boot_id": "boot-real", "rc": "pending", "plan_sha256": sha_a1},
                ]
                d_f03["prev_last_burn_boot_id"] = "boot-older"
                _write_iso(d_f03)
                self.assertTrue(cp.clear_pending_verify_on_clean_refusal(_IsoCimp, "default", "c1", "boot-other", cfg=eff, live_macs=[mac]))
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "c1", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), "boot-real")

                # Burn arm when prev["card"]="other" and prev["last_burn_card"]="c1" preserves "c1" as prev_last_burn_card
                cur_d = cp.load_burnstate(_IsoCimp, "default", "c1", cfg=eff, live_macs=[mac])
                cur_d["card"] = "other"
                cur_d["last_burn_card"] = "c1"
                _write_iso(cur_d)
                cp.mark_boot_armed(_IsoCimp, "default", "c2", "boot-c2", reason="burn", plan_sha256=sha_b1, cfg=eff, live_macs=[mac])
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "c2", cfg=eff, live_macs=[mac]).get("prev_last_burn_card"), "c1")

                # Stale prev_last_burn_* popped when arming burn with no prior last_burn_boot_id
                cur_d2 = cp.load_burnstate(_IsoCimp, "default", "c2", cfg=eff, live_macs=[mac])
                cur_d2.pop("last_burn_boot_id", None)
                cur_d2.pop("last_burn_card", None)
                cur_d2["prev_last_burn_boot_id"] = "boot-stale-prev"
                cur_d2["prev_last_burn_card"] = "stale_card"
                _write_iso(cur_d2)
                cp.mark_boot_armed(_IsoCimp, "default", "c2", "boot-c2-fresh", reason="burn", plan_sha256=sha_b1, cfg=eff, live_macs=[mac])
                bs_pop = cp.load_burnstate(_IsoCimp, "default", "c2", cfg=eff, live_macs=[mac])
                self.assertNotIn("prev_last_burn_boot_id", bs_pop)
                self.assertNotIn("prev_last_burn_card", bs_pop)

                # record_burn_outcome sets last_burn_boot_id even if missing before outcome
                cur_o = cp.load_burnstate(_IsoCimp, "default", "c2", cfg=eff, live_macs=[mac])
                cur_o.pop("last_burn_boot_id", None)
                _write_iso(cur_o)
                cp.record_burn_outcome(_IsoCimp, "default", "c2", "boot-out-only", 0, cfg=eff, live_macs=[mac])
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "c2", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), "boot-out-only")

                # clear_verify_required folds vr["burn_boot_id"] and vr["card"] when last_burn_boot_id was absent
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "other_slot",
                    "verify_required": {"card": "c_fold", "burn_boot_id": "boot-fold-1", "plan_sha256": sha_a1, "ts": "2026-12-17T00:00:00Z"},
                })
                self.assertTrue(cp.clear_verify_required(_IsoCimp, "default", "c_fold", 0, plan_sha256=sha_a1, after_boot_id="boot-fold-cyc", cfg=eff, live_macs=[mac]))
                bs_vf = cp.load_burnstate(_IsoCimp, "default", "c_fold", cfg=eff, live_macs=[mac])
                self.assertEqual(bs_vf.get("last_burn_boot_id"), "boot-fold-1")
                self.assertEqual(bs_vf.get("last_burn_card"), "c_fold")

                # record_cold_cycle treats legacy reason="" with armed_boot_id as a burn boot
                _write_iso({"bench_mac": mac, "burnstate_format": 2, "card": "c_leg", "reason": "", "armed_boot_id": "boot-leg-arm"})
                cp.record_cold_cycle(_IsoCimp, "default", "boot-leg-cyc", card_label="c_leg", cfg=eff, cycled_live_macs=[mac])
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "c_leg", cfg=eff, live_macs=[mac]).get("last_burn_boot_id"), "boot-leg-arm")

                # Mixed-version m6 (legacy unscoped last_verified_at after A P1, then B burns & verifies) -> [D A] == ""
                for f_cl in list(p_iso.glob("*")) + list(s_iso.glob("*")):
                    if f_cl.is_file():
                        f_cl.unlink()
                cp.mark_boot_armed(_IsoCimp, "default", "card_m", "boot-m1", reason="burn", plan_sha256=sha_a1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
                cp.record_burn_outcome(_IsoCimp, "default", "card_m", "boot-m1", 0, plan_sha256=sha_a1, snapshot_sha256=ssha_a, snapshot_path=snap_pre_a, cfg=eff, live_macs=[mac])
                cp.record_cold_cycle(_IsoCimp, "default", "boot-m1-cyc", card_label="card_m", cfg=eff, cycled_live_macs=[mac])
                self.assertTrue(cp.clear_verify_required(_IsoCimp, "default", "card_m", 0, plan_sha256=sha_a1, snapshot_sha256=ssha_a, after_boot_id="boot-m1-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_a, after_snapshot_path=snap_p1_a))
                self.assertTrue(cb._persist_diag_verified_snap_cli(
                    "default", "card_m", snap_p1_a, burn_boot_id="boot-m1", plan_sha256=sha_a1,
                    after_boot_id="boot-m1-cyc", last_verified_at="2026-12-17T01:00:00Z",
                ))
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "card_m", "reason": "cold-cycle",
                    "armed_boot_id": "", "cycled_boot_id": "boot-m2-cyc", "last_verified_at": "2026-12-17T02:00:00Z",
                })
                cp.mark_boot_armed(_IsoCimp, "default", "card_n", "boot-n1", reason="burn", plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "card_n", cfg=eff, live_macs=[mac]).get("last_burn_card"), "card_n")
                cp.record_burn_outcome(_IsoCimp, "default", "card_n", "boot-n1", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, snapshot_path=snap_pre_b, cfg=eff, live_macs=[mac])
                cp.record_cold_cycle(_IsoCimp, "default", "boot-n1-cyc", card_label="card_n", cfg=eff, cycled_live_macs=[mac])
                self.assertTrue(cp.clear_verify_required(_IsoCimp, "default", "card_n", 0, plan_sha256=sha_b1, snapshot_sha256=ssha_b, after_boot_id="boot-n1-cyc", cfg=eff, live_macs=[mac], snapshot_path=snap_pre_b, after_snapshot_path=snap_p1_b))
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_m", snap_pre_a)), "")

                # Direct legacy_unscoped_verified_at check: card_m matches its own per-card maps, ONLY newer unscoped watermark rejects it
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "card_n", "reason": "cold-cycle",
                    "armed_boot_id": "", "cycled_boot_id": "boot-n1-cyc",
                    "last_burn_boot_id": "boot-n1", "last_burn_card": "card_n",
                    "last_verified_burn_boot_id": "boot-n1", "last_verified_card": "card_n",
                    "last_verified_at": "2026-12-17T02:30:00Z",
                    "legacy_unscoped_verified_at": "2026-12-17T02:00:00Z",
                    "last_burn_by_card": {"card_m": {"boot_id": "boot-m1"}, "card_n": {"boot_id": "boot-n1"}},
                    "last_verified_by_card": {
                        "card_m": {"burn_boot_id": "boot-m1", "after_boot_id": "boot-m1-cyc", "plan_sha256": sha_a1, "at": "2026-12-17T01:00:00Z"},
                        "card_n": {"burn_boot_id": "boot-n1", "after_boot_id": "boot-n1-cyc", "plan_sha256": sha_b1, "at": "2026-12-17T02:30:00Z"},
                    },
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_m", snap_pre_a)), "")

                # Direct per-card last_burn_by_card check: top-level is card_n, card_m's last_verified_by_card still matches disk meta,
                # ONLY last_burn_by_card["card_m"] holds newer boot-m2
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "card_n", "reason": "cold-cycle",
                    "armed_boot_id": "", "cycled_boot_id": "boot-n1-cyc",
                    "last_burn_boot_id": "boot-n1", "last_burn_card": "card_n",
                    "last_verified_burn_boot_id": "boot-n1", "last_verified_card": "card_n",
                    "last_verified_at": "2026-12-17T02:30:00Z",
                    "last_burn_by_card": {"card_m": {"boot_id": "boot-m2"}, "card_n": {"boot_id": "boot-n1"}},
                    "last_verified_by_card": {
                        "card_m": {"burn_boot_id": "boot-m1", "after_boot_id": "boot-m1-cyc", "plan_sha256": sha_a1, "at": "2026-12-17T01:00:00Z"},
                        "card_n": {"burn_boot_id": "boot-n1", "after_boot_id": "boot-n1-cyc", "plan_sha256": sha_b1, "at": "2026-12-17T02:30:00Z"},
                    },
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_m", snap_pre_a)), "")

                # Legacy burnstate without per-card maps: fallback scan checks last_burn_card before bs.card
                fb_plans = p_iso / "plans"
                fb_plans.mkdir(parents=True, exist_ok=True)
                fb_pre = fb_plans / "card_fb-pre-20261217T000000Z.json"
                fb_after = fb_plans / "card_fb-after-20261217T010000Z.json"
                fb_pre.write_bytes(Path(snap_pre_a).read_bytes())
                fb_after.write_bytes(Path(snap_p1_a).read_bytes())
                raw_bs_other = {
                    "card": "card_n", "reason": "cold-cycle", "armed_boot_id": "",
                    "last_burn_boot_id": "boot-m2", "last_burn_card": "card_n",
                    "last_verified_burn_boot_id": "boot-m1", "last_verified_card": "card_n",
                }
                raw_bs_self = dict(raw_bs_other, last_burn_card="card_fb")
                with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=raw_bs_other):
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_fb", str(fb_pre))), str(fb_after))
                with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=raw_bs_self):
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_fb", str(fb_pre))), "")

                # abandon_verify_required updates top-level last_burn_card to the abandoned card
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "card_n", "reason": "cold-cycle",
                    "armed_boot_id": "", "cycled_boot_id": "boot-ab-cyc",
                    "last_burn_boot_id": "boot-n1", "last_burn_card": "card_n",
                    "verify_required_list": [{
                        "rc": 1, "burn_boot_id": "boot-m-ab", "plan_sha256": sha_a2,
                        "snapshot_sha256": ssha_a, "card": "card_m", "ts": "2026-12-17T03:00:00Z",
                    }],
                })
                ok_ab, msg_ab = cp.abandon_verify_required(_IsoCimp, "default", "card_m", "ABANDON card_m", last_verify_rc=3, last_verify_boot_id="boot-ab-cyc", last_verify_dsov=1, cfg=eff, live_macs=[mac])
                self.assertTrue(ok_ab, msg_ab)
                self.assertEqual(cp.load_burnstate(_IsoCimp, "default", "card_m", cfg=eff, live_macs=[mac]).get("last_burn_card"), "card_m")

                # Mixed-version journal abandon_verify from an older build supersedes A's persisted record
                _write_iso({
                    "bench_mac": mac, "burnstate_format": 2, "card": "card_m", "reason": "cold-cycle",
                    "armed_boot_id": "", "cycled_boot_id": "boot-m1-cyc", "last_verified_at": "2026-12-17T01:00:00Z",
                    "last_burn_boot_id": "boot-m1", "last_burn_card": "card_m",
                    "last_verified_burn_boot_id": "boot-m1", "last_verified_plan_sha256": sha_a1,
                    "last_verified_after_boot_id": "boot-m1-cyc", "last_verified_card": "card_m",
                })
                (p_iso / "burnstate-journal.jsonl").write_text(
                    json.dumps({"ts": "2026-12-17T03:00:00Z", "event": "abandon_verify", "card": "card_m"}) + "\n",
                    encoding="utf-8",
                )
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st(_IsoCimp, "card_m", snap_pre_a)), "")

            # 4. CLI cmd_run refuses before burning if burn-start invalidation fails
            fake_plan_p = str(self.root / "fake_plan.json")
            Path(fake_plan_p).write_text(json.dumps({"groups": ["sm_unlock"], "records": [{"row": 300}]}), encoding="utf-8")
            args_inv = argparse.Namespace(
                profile="default", card="card_a", plan=fake_plan_p, snapshot=snap_pre_a,
                bdf="0000:41:00.0", outdir="/opt/vfi/vfi-burns", no_step=False,
                test_row_only=False, complete_partial=False, partial_journal="",
                sync_plan=False, allow_group=[], media_keep_off_nvdec=None,
                media_keep_off_nvjpg_ofa=None, media_sweep=None, rc4_journal_out="",
                a100_flasher="", a100_rom="", a100_backup_dir="",
            )
            class _FakeTtyInv(io.StringIO):
                def isatty(self):
                    return True
            with contextlib.ExitStack() as _es_inv:
                m_clr_ref = _es_inv.enter_context(mock.patch.object(cp, "clear_pending_verify_on_clean_refusal"))
                for _p_inv in (
                    mock.patch.object(cb.sys, "stdin", _FakeTtyInv()),
                    mock.patch.object(cb.sys, "stdout", _FakeTtyInv()),
                    mock.patch.object(cb, "_check_clean_burn_tree", return_value=True),
                    mock.patch.object(cb, "verify_core_pin", return_value=True),
                    mock.patch.object(cb, "_check_not_abandoned_paths", return_value=(True, "")),
                    mock.patch.object(cp, "check_plan_not_abandoned", return_value=(True, "")),
                    mock.patch.object(cp, "check_verify_not_owed", return_value=(True, "")),
                    mock.patch.object(cp, "check_not_suspect", return_value=(True, "")),
                    mock.patch.object(cp, "check_media_functional_not_owed", return_value=(True, "")),
                    mock.patch.object(cb, "_resolve_card_files", return_value=("card_a", {"bdf": "0000:41:00.0"}, fake_plan_p, snap_pre_a, "", "")),
                    mock.patch.object(cb, "_local_check_and_hashes", return_value=({"groups": ["sm_unlock"], "records": [{"row": 300}]}, {}, sha_a1, ssha_a)),
                    mock.patch.object(cp, "bench_locked", return_value=contextlib.nullcontext()),
                    mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "eff_live": dict(eff), "live_macs": [mac]}),
                    mock.patch.object(cb, "check_boot_not_consumed", return_value=(True, "boot-inv-1")),
                    mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:41:00.0"),
                    mock.patch.object(cb, "_ensure_remote_plan_files", return_value=("/opt/vfi/p.json", "/opt/vfi/s.json")),
                    mock.patch.object(cb, "_invalidate_diag_verified_snap_cli", return_value=False),
                    mock.patch.object(cb.subprocess, "run", side_effect=AssertionError("must refuse before burn subprocess")),
                ):
                    _es_inv.enter_context(_p_inv)
                m_stage_inv = _es_inv.enter_context(mock.patch.object(cb, "_stage_burn_tools", return_value=None))
                m_arm_inv = _es_inv.enter_context(mock.patch.object(cb, "mark_boot_armed", return_value=None))
                rc_cli_inv = cb.cmd_run(_FakeCimp, args_inv)
            self.assertNotEqual(rc_cli_inv, 0)
            self.assertFalse(m_stage_inv.called)
            self.assertFalse(m_arm_inv.called)
            self.assertFalse(m_clr_ref.called)

            # 5. TUI _persist_verified_post_burn_snapshot uses Card A's own boot_id (never Card B's),
            #    _first_verify_reason skips WARNING: lines, and run_cold_verify_capture logs WARNING: + keeps stderr on exception
            self.assertEqual(
                cimp_ui._first_verify_reason(["WARNING: disk slow", "ERROR: fuse row mismatch"]),
                "ERROR: fuse row mismatch",
            )
            self.assertEqual(
                cimp_ui._first_verify_reason(["WARNING: only warning"]),
                "WARNING: only warning",
            )
            st_tui = _mk_st(_FakeCimp, "card_a", snap_pre_a, psha=sha_a1)
            st_tui._logs = []
            st_tui.log = lambda msg: st_tui._logs.append(msg)
            # Top-level burnstate currently holds Card B's boot-b2, while per-card map holds Card A's boot-a4
            bs_now_ab = cp.load_burnstate(_FakeCimp, "default", "card_a", cfg=eff, live_macs=[mac])
            self.assertEqual(bs_now_ab.get("last_burn_boot_id"), "boot-b2")
            cimp_ui._persist_verified_post_burn_snapshot(st_tui, snap_p1_a)
            saved_meta_a = json.loads(Path(cimp_ui._diag_verified_snap_meta_path("default", "card_a")).read_text(encoding="utf-8"))
            self.assertEqual(saved_meta_a["burn_boot_id"], "boot-a4")

            def _boom_verify(_cimp, _args):
                sys.stderr.write("WARNING: benign notice\nFATAL: cold verify boom\n")
                raise RuntimeError("verify exploded")
            st_tui.plan_path = fake_plan_p
            st_tui.cold_cycled = True
            st_tui.cycle_boot_id = "boot-a4-cyc"
            with mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="boot-a4-cyc"), \
                 mock.patch.object(st_tui, "_enforce_bench_gate", return_value=(True, "", {"eff_live": dict(eff), "live_macs": [mac]})), \
                 mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={}), \
                 mock.patch.object(st_tui, "_get_verify_required", return_value=None), \
                 mock.patch.object(cb, "cmd_verify", side_effect=_boom_verify):
                with self.assertRaises(RuntimeError):
                    st_tui.run_cold_verify_capture()
            self.assertTrue(any("FATAL: cold verify boom" in ln for ln in st_tui.verify_output), st_tui.verify_output)
            self.assertTrue(any("WARNING: benign notice" in ln for ln in st_tui._logs), st_tui._logs)

        # 6. conftest._isolate_cimp_user_env uses distinct per-test XDG_RUNTIME_DIR, scrubs CUDA_*, and deletes it on teardown
        tests_dir = str(Path(__file__).resolve().parent)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        conftest_mod = importlib.import_module("conftest")
        _fx = conftest_mod._isolate_cimp_user_env
        _fn = _fx._get_wrapped_function() if hasattr(_fx, "_get_wrapped_function") else getattr(_fx, "__wrapped__", _fx)

        class _FakeMP:
            def __init__(self):
                self.env = {}
                self.dels = []
            def delenv(self, k, raising=False):
                self.dels.append(k)
            def setenv(self, k, v):
                self.env[k] = v

        t1, t2 = self.root / "cf_t1", self.root / "cf_t2"
        t1.mkdir(parents=True)
        t2.mkdir(parents=True)
        mp1, mp2 = _FakeMP(), _FakeMP()
        with mock.patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": "0", "CUDA_DEVICE_ORDER": "PCI_BUS_ID"}, clear=False):
            g1 = _fn(t1, mp1)
            next(g1)
            r1 = Path(mp1.env["XDG_RUNTIME_DIR"])
            self.assertTrue(r1.is_dir())
            g2 = _fn(t2, mp2)
            next(g2)
            r2 = Path(mp2.env["XDG_RUNTIME_DIR"])
            self.assertTrue(r2.is_dir())
        import cimp as _cimp_ctl
        self.assertNotEqual(r1, r2)
        self.assertTrue(r1.name.startswith("cr-"))
        self.assertLessEqual(len(os.path.join(str(r1), f"cimp-{os.getuid()}")), _cimp_ctl._CONTROL_DIR_MAX)
        self.assertIn("CUDA_VISIBLE_DEVICES", mp1.dels)
        self.assertIn("CUDA_DEVICE_ORDER", mp1.dels)
        for gen in (g1, g2):
            try:
                next(gen)
            except StopIteration:
                pass
        self.assertFalse(r1.exists())
        self.assertFalse(r2.exists())


    def test_mixed_version_watermark_inmem_journal_and_special_cfg(self) -> None:
        """Cover mixed-version legacy Pass-2 watermark, not-owed rc 7
        per-card update (t13_rc7), not-owed rc 0 upgrade restoration (t13_upgrade), empty-card CLI
        burn invalidation, fail-closed journal errors (U08/U19/U22), retired/journal/map/verified-at
        binding/journal/retired/verified-at guards, and /dev/null special-config parity."""
        import hashlib
        import io
        from types import SimpleNamespace
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui
        import cimp_update
        import vfi_burn as vb

        cfg_root = self.root / "mixed_diag_cfg"
        prof = "default"
        prof_dir = cfg_root / "profiles" / prof
        plans_dir = prof_dir / "plans"
        plans_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_root / "config.json"
        cfg_file.write_text("{}", encoding="utf-8")
        mac = "00:25:90:14:14:14"
        eff = {"bench_mac": mac, "bench_host": "bench.mixed", "bench_id": "bench-mixed", "bench_dir": "/opt/vfi"}

        class _FC:
            @staticmethod
            def profile_dir(p):
                d = cfg_root / "profiles" / p
                d.mkdir(parents=True, exist_ok=True)
                return str(d)
            @staticmethod
            def state_dir():
                d = cfg_root / "bench-state"
                d.mkdir(parents=True, exist_ok=True)
                return str(d)

        def _mk_snap(name: str, die_base: int, dsov: int = 1, gpc: str = "0x00") -> str:
            p = plans_dir / name
            rows = [f"0x{(die_base + i) & 0xFFFFFFFF:08x}" for i in range(32)]
            p.write_text(json.dumps({
                "regs": {"DSOV": hex(dsov), "GPC_DISABLE": gpc},
                "per_gpc": {"tpc_disable": ["0x00"] * 8},
                "rows": rows,
            }), encoding="utf-8")
            return str(p)

        def _st(card: str, pre: str, **kw):
            obj = SimpleNamespace(
                cimp=_FC, profile=prof, card_label=card, eff=eff,
                snap_path=pre, after_snap_path="", verify_rc=None, info=None,
                verify_persist_failed=False, plan_sha="", burn_boot_id="",
                after_boot_id="", last_verified_at="",
                log=lambda _m: None,
            )
            for k, v in kw.items():
                setattr(obj, k, v)
            return obj

        def _pass(card: str, pre: str, after: str, bbid: str, psha: str, abid: str, persist: bool = True):
            ssha = hashlib.sha256(Path(pre).read_bytes()).hexdigest()
            cp.mark_boot_armed(_FC, prof, card, bbid, plan_sha256=psha, snapshot_sha256=ssha, snapshot_path=pre, cfg=eff)
            cp.record_burn_outcome(_FC, prof, card, bbid, 0, plan_sha256=psha, snapshot_sha256=ssha, snapshot_path=pre, cfg=eff)
            cp.record_cold_cycle(_FC, prof, abid, card, cfg=eff, cycled_live_macs=[mac])
            ok = cp.clear_verify_required(
                _FC, prof, card, 0, plan_sha256=psha, snapshot_sha256=ssha, after_boot_id=abid,
                cfg=eff, snapshot_path=pre, after_snapshot_path=after,
            )
            self.assertTrue(ok)
            if persist:
                bs = cp.load_burnstate(_FC, prof, card, cfg=eff)
                lv = (bs.get("last_verified_by_card") or {}).get(card) or {}
                self.assertTrue(cb._persist_diag_verified_snap_cli(
                    prof, card, after,
                    burn_boot_id=str(lv.get("burn_boot_id") or ""),
                    plan_sha256=str(lv.get("plan_sha256") or ""),
                    after_boot_id=str(lv.get("after_boot_id") or ""),
                    last_verified_at=str(lv.get("at") or ""),
                ))

        pre_a = _mk_snap("ca-pre.json", 0x10000000, gpc="0x23")
        p1_a = _mk_snap("ca-postburn-20261201T100000.json", 0x10000000, gpc="0x03")
        p2_a = _mk_snap("ca-postburn-20261210T100000.json", 0x10000000, gpc="0x00")
        pre_b = _mk_snap("cb-pre.json", 0x20000000, gpc="0x23")
        p1_b = _mk_snap("cb-postburn-20261201T100000.json", 0x20000000, gpc="0x03")
        p2_b = _mk_snap("cb-postburn-20261210T100000.json", 0x20000000, gpc="0x00")
        P1, P2, P3, P4 = "a" * 64, "b" * 64, "c" * 64, "d" * 64

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_file), "CIMP_CONFIG_DIR": str(cfg_root)}, clear=False):
            # 1. Empty-card CLI burn invalidation returns True (LOW)
            self.assertTrue(cb._invalidate_diag_verified_snap_cli(prof, "", reason="cli_burn_started"))

            # 2. A and B Pass 1 on current build -> older build overwrites last_verified_at only ->
            #    [D A] refused; then B hunt + B Pass 2 -> [D B] valid and [D A] STILL refused!
            _pass("ca", pre_a, p1_a, "boot-a1", P1, "boot-a1-cold", persist=True)
            _pass("cb", pre_b, p1_b, "boot-b1", P3, "boot-b1-cold", persist=True)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("ca", pre_a)), p1_a)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), p1_b)

            # Simulate older build writing newer last_verified_at while leaving last_verified_sync_at and maps stale
            for bs_p in [Path(cp.burnstate_path(_FC, prof, "ca"))] + list((cfg_root / "bench-state").glob("*.json")):
                if bs_p.is_file():
                    d = json.loads(bs_p.read_text(encoding="utf-8"))
                    d["last_verified_at"] = "2099-01-01T00:00:00.000000Z"
                    bs_p.write_text(json.dumps(d), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("ca", pre_a)), "", "m8: [D A] must fail after main Pass 2")
            # mem-c: in-memory Pass-1 session (without persisted record) must ALSO refuse under watermark!
            meta_a = Path(cimp_ui._diag_verified_snap_meta_path(prof, "ca"))
            saved_meta_a = meta_a.read_text(encoding="utf-8")
            meta_a.unlink()
            try:
                st_mem_c = _st("ca", pre_a, after_snap_path=p1_a, burn_boot_id="boot-a1", plan_sha=P1, after_boot_id="boot-a1-cold", verify_rc=0)
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_mem_c), "", "mem-c: stale in-memory session must fail")
            finally:
                meta_a.write_text(saved_meta_a, encoding="utf-8")
            # m8b: B hunt + B Pass 2 at newer timestamp -> [D B] recovers, [D A] stays refused
            cp.mark_boot_armed(_FC, prof, "cb", "boot-bh", reason="hunt", set_verify_pending=False, cfg=eff)
            cp.record_cold_cycle(_FC, prof, "boot-bh-c", "cb", cfg=eff, cycled_live_macs=[mac])
            with mock.patch.object(cp, "_utc_now_iso", return_value="2099-02-01T00:00:00.000000Z"):
                _pass("cb", pre_b, p2_b, "boot-b2", P4, "boot-b2-cold", persist=True)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), p2_b, "m8b: [D B] must pass")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("ca", pre_a)), "", "m8b: [D A] must remain refused")

            # 3. t13_rc7: not-owed rc 7 verify on A updates A's entry without breaking [D B]
            cp.record_cold_cycle(_FC, prof, "boot-a-r7", "ca", cfg=eff, cycled_live_macs=[mac])
            with mock.patch.object(cp, "_utc_now_iso", return_value="2099-03-01T00:00:00.000000Z"):
                self.assertTrue(cp.clear_verify_required(
                    _FC, prof, "ca", 7, plan_sha256=P1, snapshot_sha256=hashlib.sha256(Path(pre_a).read_bytes()).hexdigest(),
                    after_boot_id="boot-a-r7", cfg=eff, snapshot_path=pre_a, after_snapshot_path=p1_a,
                ))
            cimp_ui._persist_verified_post_burn_snapshot(_st("ca", pre_a), p1_a)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("ca", pre_a)), p1_a, "t13_rc7: [D A] must pass")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), p2_b, "t13_rc7: [D B] must stay valid")

            # 4. t13_upgrade: card C finished on main (not in maps), restored cleanly via not-owed rc=0 cold verify
            pre_c = _mk_snap("cc-pre.json", 0x30000000, gpc="0x23")
            p1_c = _mk_snap("cc-postburn-20261205T100000.json", 0x30000000, gpc="0x00")
            # U12: card missing from lv_map when maps exist -> refused even with matching persisted record!
            cb._persist_diag_verified_snap_cli(prof, "cc", p1_c, burn_boot_id="boot-c0", plan_sha256=P2, after_boot_id="boot-c0-c", last_verified_at="2099-03-01T00:00:00.000000Z")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cc", pre_c)), "", "U12: card missing from lv_map must fail")
            # Now run real not-owed rc=0 cold verify on cc -> restores [D C] without breaking [D B]
            cp.record_cold_cycle(_FC, prof, "boot-c-upg", "cc", cfg=eff, cycled_live_macs=[mac])
            with mock.patch.object(cp, "_utc_now_iso", return_value="2099-04-01T00:00:00.000000Z"):
                self.assertTrue(cp.clear_verify_required(
                    _FC, prof, "cc", 0, plan_sha256=P2, snapshot_sha256=hashlib.sha256(Path(pre_c).read_bytes()).hexdigest(),
                    after_boot_id="boot-c-upg", cfg=eff, snapshot_path=pre_c, after_snapshot_path=p1_c,
                ))
            cimp_ui._persist_verified_post_burn_snapshot(_st("cc", pre_c), p1_c)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cc", pre_c)), p1_c, "t13_upgrade: [D C] restored")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), p2_b, "t13_upgrade: [D B] stays valid")

            # 5. Isolated binding/journal guards: retired-only without journal, journal-only without retired,
            #    U08/U19/U22 (corrupt/unreadable journal fails closed across persisted, in-memory, fallback),
            #    U13 (per-card verified-at mismatch), U17 (in-memory per-card block when top-level is another card),
            #    P01/P02 (per-card vs top-level boot_id during _persist_verified_post_burn_snapshot).
            jpath = Path(cp.burnstate_journal_path(_FC, prof))
            # U13: lv_map[cb]["at"] bumped while plan_sha & burn_boot_id stay identical -> persisted record refused
            bs_orig = cp.load_burnstate(_FC, prof, "cb", cfg=eff)
            bs_u13 = json.loads(json.dumps(bs_orig))
            bs_u13["last_verified_by_card"]["cb"]["at"] = "2099-05-01T00:00:00.000000Z"
            bs_u13["last_verified_card"] = "cc"
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_u13):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U13: per-card at mismatch must fail")

            # U03: retired_entries ONLY (no journal file) with newer burn_boot_id -> refused on BOTH persisted & in-mem
            if jpath.exists():
                jpath.unlink()
            bs_u03 = json.loads(json.dumps(bs_orig))
            bs_u03["retired_entries"] = [{
                "card": "cb",
                "burn_boot_id": "boot-b-abandoned",
                "abandoned_plan_sha256": "e" * 64,
                "ts": "2099-06-01T00:00:00.000000Z",
            }]
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_u03):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U03: retired entry must fail persisted")
                meta_b = Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb"))
                sb_txt = meta_b.read_text(encoding="utf-8")
                meta_b.unlink()
                try:
                    st_mb = _st("cb", pre_b, after_snap_path=p2_b, burn_boot_id="boot-b2", plan_sha=P4, after_boot_id="boot-b2-cold")
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_mb), "", "mem-d/U03: retired entry must fail in-memory")
                finally:
                    meta_b.write_text(sb_txt, encoding="utf-8")

            # U07: journal-only abandon_verify (NO retired_entries in burnstate) -> refused!
            jpath.write_text(json.dumps({
                "event": "abandon_verify",
                "card": "cb",
                "ts": "2099-06-02T00:00:00.000000Z",
                "verify_required": {"burn_boot_id": "boot-b-abj", "plan_sha256": "f" * 64},
            }) + "\n", encoding="utf-8")
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_orig):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U07: journal abandon must fail persisted")
            # U08 / U19 / U22: corrupt JSON line in journal fails closed across persisted, in-memory, and fallback scan!
            jpath.write_text("{corrupt-json\n", encoding="utf-8")
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_orig):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U08: corrupt journal must fail persisted")
                meta_b = Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb"))
                sb_txt = meta_b.read_text(encoding="utf-8")
                meta_b.unlink()
                try:
                    st_mb = _st("cb", pre_b, after_snap_path=p2_b, burn_boot_id="boot-b2", plan_sha=P4, after_boot_id="boot-b2-cold")
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_mb), "", "U19: corrupt journal must fail in-memory")
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U22: corrupt journal must fail fallback scan")
                finally:
                    meta_b.write_text(sb_txt, encoding="utf-8")
            # Also verify U22 against a clean bs (where fallback scan succeeds without journal and fails with journal)
            bs_u22_clean = {
                "card": "cb",
                "last_burn_card": "cb",
                "last_burn_boot_id": "boot-b2",
                "last_verified_card": "cb",
                "last_verified_burn_boot_id": "boot-b2",
                "last_verified_plan_sha256": P4,
                "last_verified_at": "2099-02-01T00:00:00Z",
                "last_burn_by_card": {"cb": {"boot_id": "boot-b2", "plan_sha256": P4, "ts": "2099-02-01T00:00:00Z"}},
                "last_verified_by_card": {"cb": {"at": "2099-02-01T00:00:00Z", "burn_boot_id": "boot-b2", "plan_sha256": P4, "after_boot_id": "boot-b2-cold"}},
            }
            meta_b = Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb"))
            sb_txt = meta_b.read_text(encoding="utf-8")
            meta_b.unlink()
            try:
                jpath.unlink()
                with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_u22_clean):
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), p2_b, "U22 baseline: clean fallback scan finds p2_b")
                jpath.write_text("{corrupt-json\n", encoding="utf-8")
                with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_u22_clean):
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_st("cb", pre_b)), "", "U22: corrupt journal blocks fallback scan")
            finally:
                meta_b.write_text(sb_txt, encoding="utf-8")
                if jpath.exists():
                    jpath.unlink()

            # U17: in-memory per-card block rejects when top-level last_burn/last_verified belong to another card!
            bs_u17 = {
                "card": "cc",
                "last_burn_card": "cc",
                "last_burn_boot_id": "boot-c1",
                "last_verified_card": "cc",
                "last_verified_burn_boot_id": "boot-c1",
                "last_burn_by_card": {"cb": {"boot_id": "boot-b-NEW", "plan_sha256": P4, "ts": "2099-07-01T00:00:00Z"}},
                "last_verified_by_card": {"cb": {"at": "2099-02-01T00:00:00Z", "burn_boot_id": "boot-b2", "plan_sha256": P4, "after_boot_id": "boot-b2-cold"}},
            }
            meta_b = Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb"))
            sb_txt = meta_b.read_text(encoding="utf-8")
            meta_b.unlink()
            try:
                st_u17 = _st("cb", pre_b, after_snap_path=p2_b, burn_boot_id="boot-b2", plan_sha=P4, after_boot_id="boot-b2-cold")
                with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_u17):
                    self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_u17), "", "U17: in-memory per-card block must reject")
            finally:
                meta_b.write_text(sb_txt, encoding="utf-8")

            # P01 + P02: _persist_verified_post_burn_snapshot uses card's own lv entry (not lb/top-level), and never copies another card's top-level!
            bs_p01 = {
                "card": "cc",
                "last_verified_card": "cc",
                "last_verified_burn_boot_id": "boot-cc-top",
                "last_verified_plan_sha256": "1" * 64,
                "last_verified_by_card": {"cb": {"at": "2099-02-01T00:00:00Z", "burn_boot_id": "boot-cb-own", "plan_sha256": P4, "after_boot_id": "boot-cb-cold"}},
                "last_burn_by_card": {"cb": {"boot_id": "boot-cb-other", "plan_sha256": P4, "ts": "2099-02-01T00:00:00Z"}},
            }
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_p01):
                cimp_ui._persist_verified_post_burn_snapshot(_st("cb", pre_b), p2_b)
            rec_p01 = json.loads(Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb")).read_text(encoding="utf-8"))
            self.assertEqual(rec_p01["burn_boot_id"], "boot-cb-own", "P01: must read per-card lv burn_boot_id")
            bs_p02 = {
                "card": "cc",
                "last_verified_card": "cc",
                "last_verified_burn_boot_id": "boot-cc-top",
                "last_verified_plan_sha256": "1" * 64,
                "last_verified_by_card": {},
                "last_burn_by_card": {},
            }
            with mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_p02):
                cimp_ui._persist_verified_post_burn_snapshot(_st("cb", pre_b), p2_b)
            rec_p02 = json.loads(Path(cimp_ui._diag_verified_snap_meta_path(prof, "cb")).read_text(encoding="utf-8"))
            self.assertEqual(rec_p02["burn_boot_id"], "", "P02: must NOT copy another card's top-level burn_boot_id")

            # T01: _invalidate_verified_post_burn_snapshot(..., raise_on_error=True) re-raises OSError
            st_t01 = _st("cb", pre_b)
            with mock.patch.object(cimp_ui.tempfile, "mkstemp", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    cimp_ui._invalidate_verified_post_burn_snapshot(st_t01, reason="new_burn_started", raise_on_error=True)

            # T04: _first_verify_reason skips WARNING: lines
            self.assertEqual(cimp_ui._first_verify_reason(["fuse row 317 mismatch", "WARNING: slow"]), "fuse row 317 mismatch")

        # 6. Special /dev/null config parity on 10g (no writes to ~/.config/cimp, parity with cimp_update._cimp_config_root)
        real_home = self.root / "special_cfg_home"
        real_prof = real_home / ".config" / "cimp" / "profiles" / "default"
        real_prof.mkdir(parents=True)
        (real_prof / "ssh_config").write_text("HostName keep.local\n", encoding="utf-8")
        sym_null = self.root / "sym_devnull"
        sym_null.symlink_to("/dev/null")
        for cfg_v in ("/dev/null", "//dev/null", "/dev/./null", str(sym_null), "/dev/zero"):
            with mock.patch.dict(os.environ, {"HOME": str(real_home), "CIMP_CONFIG": cfg_v}, clear=False):
                os.environ.pop("CIMP_CONFIG_DIR", None)
                self.assertTrue(cimp_mod._is_null_or_special_config())
                self.assertEqual(
                    os.path.normpath(os.path.dirname(os.path.dirname(cimp_mod.profile_dir("default")))),
                    os.path.normpath(str(cimp_update._cimp_config_root())),
                )
                self.assertFalse(os.path.normpath(cimp_mod.profile_dir("default")).startswith("/dev/"))
                self.assertIsNone(cimp_mod.load_file())
                buf_chk = io.StringIO()
                with mock.patch("sys.stdout", buf_chk):
                    eff_chk, _, cards_chk = cimp_mod.resolve("default")
                with mock.patch.object(cimp_mod, "generate", side_effect=AssertionError("special config must not call generate")): cimp_mod.run_checks("default", eff_chk, cards_chk)
        self.assertEqual((real_prof / "ssh_config").read_text(encoding="utf-8"), "HostName keep.local\n")


    def test_writer_stamp_mixed_version_clock_skew_c2314cb_and_journal_guards(self) -> None:
        """Cover writer_stamp foreign-write detection across older-build arm+cycle, pre-stamp map state,
        S10 clock-skew watermark, D07 stale in-memory no-fallback, U20/U21 fallback refusal, J02-J04 journal
        warning and torn-line recovery, older-build [V] restore, and unsynced-card preservation."""
        import cimp as cimp_mod
        import cimp_plan as cp

        cfg_p = self.root / "ws_cfg" / "config.json"
        bs_dir = self.root / "ws_bs"
        cfg_p.parent.mkdir(parents=True, exist_ok=True)
        bs_dir.mkdir(parents=True, exist_ok=True)
        cfg_p.write_text(json.dumps({
            "version": 1, "active_profile": "default",
            "profiles": {"default": {"bench_host": "bench.test", "bench_mac": "00:1b:21:aa:bb:15", "power": "manual", "cards": {}}},
        }), encoding="utf-8")

        def _make_snap(path: Path, *, dsov: int = 1, gpc: int = 0) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({
                "regs": {"DSOV": f"0x{dsov:x}", "GPC_DISABLE": f"0x{gpc:02x}", "GPC_STATUS": f"0x{gpc:02x}"},
                "per_gpc": {"tpc_disable": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"]},
                "sku": "cmp170hx",
                "gpc": f"0x{gpc:08x}",
            }), encoding="utf-8")
            return path

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "CIMP_BENCH_STATE_DIR": str(bs_dir)}, clear=False):
            pdir = Path(cimp_mod.profile_dir("default"))
            plans_d = pdir / "plans"
            plans_d.mkdir(parents=True, exist_ok=True)
            snap_a1 = _make_snap(plans_d / "a1-postburn-20261201T100000.json")
            snap_b1 = _make_snap(plans_d / "b1-postburn-20261201T100000.json")
            snap_b2 = _make_snap(plans_d / "b1-postburn-20261210T100000.json")
            plan_a1_sha = "1" * 64
            plan_b1_sha = "2" * 64
            plan_b2_sha = "3" * 64

            def _make_st(card: str, *, after_snap: str = "", mem_lva: str = "", mem_bbid: str = "", mem_abid: str = ""):
                st = types.SimpleNamespace()
                st.profile = "default"
                st.card = card
                st.card_label = card
                st.cimp = cimp_mod
                st.info = None
                st.after_info = None
                st.eff = {"bench_host": "bench.test", "bench_mac": "00:1b:21:aa:bb:15", "power": "manual"}
                st.cards = {card: {"tag": card}}
                st.after_snap_path = after_snap
                st.last_verify_rc = 0
                st.verify_rc = 0
                st.last_verified_at = mem_lva
                st.last_verify_burn_boot_id = mem_bbid
                st.last_verify_after_boot_id = mem_abid
                st.last_verify_plan_sha256 = plan_a1_sha if card == "a1" else plan_b1_sha
                st.last_verify_card = card
                st.plan_sha256 = st.last_verify_plan_sha256
                st.snap_path = ""
                st.snap_die_sha = ""
                st.logs = []
                st.log = lambda m: st.logs.append(str(m))
                return st

            # 1. A p1 + B p1 -> older-build Pass 2 + cycle (drops last_verified_at, preserves writer_stamp)
            cp.mark_boot_armed(cimp_mod, "default", "a1", "boot-a1", reason="burn", plan_sha256=plan_a1_sha, set_verify_pending=True, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_burn_outcome(cimp_mod, "default", "a1", "boot-a1", 0, plan_sha256=plan_a1_sha, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_cold_cycle(cimp_mod, "default", "boot-a1-cold", card_label="a1", cycled_live_macs=["00:1b:21:aa:bb:15"])
            cp.clear_verify_required(cimp_mod, "default", "a1", 0, plan_sha256=plan_a1_sha, after_boot_id="boot-a1-cold", live_macs=["00:1b:21:aa:bb:15"])
            bs_a1 = cp.load_burnstate(cimp_mod, "default", "a1")
            a1_lva = bs_a1["last_verified_by_card"]["a1"]["at"]
            cimp_ui._persist_verified_post_burn_snapshot(
                _make_st("a1", after_snap=str(snap_a1), mem_lva=a1_lva, mem_bbid="boot-a1", mem_abid="boot-a1-cold"),
                str(snap_a1),
            )

            cp.mark_boot_armed(cimp_mod, "default", "b1", "boot-b1", reason="burn", plan_sha256=plan_b1_sha, set_verify_pending=True, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_burn_outcome(cimp_mod, "default", "b1", "boot-b1", 0, plan_sha256=plan_b1_sha, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_cold_cycle(cimp_mod, "default", "boot-b1-cold", card_label="b1", cycled_live_macs=["00:1b:21:aa:bb:15"])
            cp.clear_verify_required(cimp_mod, "default", "b1", 0, plan_sha256=plan_b1_sha, after_boot_id="boot-b1-cold", live_macs=["00:1b:21:aa:bb:15"])
            bs_b1 = cp.load_burnstate(cimp_mod, "default", "b1")
            b1_lva = bs_b1["last_verified_by_card"]["b1"]["at"]
            cimp_ui._persist_verified_post_burn_snapshot(
                _make_st("b1", after_snap=str(snap_b1), mem_lva=b1_lva, mem_bbid="boot-b1", mem_abid="boot-b1-cold"),
                str(snap_b1),
            )

            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("a1")), str(snap_a1))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), str(snap_b1))

            bs_p = Path(cp.burnstate_path(cimp_mod, "default", "a1"))
            raw_bs = json.loads(bs_p.read_text(encoding="utf-8"))
            self.assertIn("writer_stamp", raw_bs)
            raw_bs.pop("last_verified_at", None)
            raw_bs.pop("last_verified_rc", None)
            raw_bs["cycled_boot_id"] = "boot-a2-main-cycle"
            raw_bs["card"] = "a1"
            raw_bs["ts"] = "2026-12-18T23:59:59Z"
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(raw_bs), encoding="utf-8")

            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("a1")), "")
            self.assertEqual(
                cimp_ui._select_post_burn_diag_snapshot(
                    _make_st("a1", after_snap=str(snap_a1), mem_lva=a1_lva, mem_bbid="boot-a1", mem_abid="boot-a1-cold")
                ),
                "",
            )
            cp.mark_boot_armed(cimp_mod, "default", "b1", "boot-bhunt", reason="hunt", live_macs=["00:1b:21:aa:bb:15"])
            cp.record_cold_cycle(cimp_mod, "default", "boot-bhunt-cold", card_label="b1", cycled_live_macs=["00:1b:21:aa:bb:15"])
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("a1")), "")

            # m8b recovery: branch runs B p2 -> _bump_iso_after strictly beats watermark -> [D B] PASSES, [D A] stays ""
            cp.mark_boot_armed(cimp_mod, "default", "b1", "boot-b2", reason="burn", plan_sha256=plan_b2_sha, set_verify_pending=True, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_burn_outcome(cimp_mod, "default", "b1", "boot-b2", 0, plan_sha256=plan_b2_sha, live_macs=["00:1b:21:aa:bb:15"])
            cp.record_cold_cycle(cimp_mod, "default", "boot-b2-cold", card_label="b1", cycled_live_macs=["00:1b:21:aa:bb:15"])
            cp.clear_verify_required(cimp_mod, "default", "b1", 0, plan_sha256=plan_b2_sha, after_boot_id="boot-b2-cold", live_macs=["00:1b:21:aa:bb:15"])
            bs_b2 = cp.load_burnstate(cimp_mod, "default", "b1")
            b2_lva = bs_b2["last_verified_by_card"]["b1"]["at"]
            st_b2_p = _make_st("b1", after_snap=str(snap_b2), mem_lva=b2_lva, mem_bbid="boot-b2", mem_abid="boot-b2-cold")
            st_b2_p.last_verify_plan_sha256 = st_b2_p.plan_sha256 = plan_b2_sha
            cimp_ui._persist_verified_post_burn_snapshot(st_b2_p, str(snap_b2))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), str(snap_b2))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("a1")), "")

            # 2. S10: clock skew (main clock set back -> watermark must cover lv_map["b1"]["at"] even when ws_stamp/ts/sync_at are earlier!)
            raw_s10 = json.loads(bs_p.read_text(encoding="utf-8"))
            raw_s10.pop("legacy_unscoped_verified_at", None)
            raw_s10.pop("last_verified_at", None)
            raw_s10["ts"] = "2020-01-01T00:00:00Z"
            raw_s10["last_verified_sync_at"] = "2020-01-01T00:00:30Z"
            raw_s10["cycled_boot_id"] = "boot-main-skew"
            raw_s10["writer_stamp"] = {
                "v": 1, "ts": "2020-01-01T00:00:30Z", "armed_boot_id": "",
                "cycled_boot_id": "boot-b2-cold", "last_verified_at": "2020-01-01T00:00:30Z",
                "last_verified_rc": 0, "card": "b1",
            }
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(raw_s10), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), "", "S10 clock skew must refuse stale capture")

            # 3. Pre-stamp shape (two-card maps + no writer_stamp + no sync_at) + older build writes last_verified_at while last_verified_card=b1
            s03_bs = {
                "armed_boot_id": "",
                "cycled_boot_id": "boot-a2-main",
                "last_burn_by_card": {
                    "a1": {"boot_id": "boot-a1", "plan_sha256": plan_a1_sha, "ts": a1_lva},
                    "b1": {"boot_id": "boot-b2", "plan_sha256": plan_b2_sha, "ts": b2_lva},
                },
                "last_verified_by_card": {
                    "a1": {"at": a1_lva, "burn_boot_id": "boot-a1", "plan_sha256": plan_a1_sha, "after_boot_id": "boot-a1-cold"},
                    "b1": {"at": b2_lva, "burn_boot_id": "boot-b2", "plan_sha256": plan_b2_sha, "after_boot_id": "boot-b2-cold"},
                },
                "last_verified_at": "2026-12-18T23:59:59Z",
                "last_verified_card": "b1",
                "last_verified_rc": 0,
            }
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(s03_bs), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("a1")), "", "pre-stamp map state + older-build write must refuse [D a1]")

            # 4. D07: stale in-memory session MUST NOT fall through to Section 3 fallback scan
            st_d07 = _make_st("b1", after_snap=str(snap_b1), mem_lva=b1_lva, mem_bbid="boot-b1", mem_abid="boot-b1-cold")
            rec_b_f = cimp_ui._diag_verified_snap_meta_path("default", "b1")
            if os.path.exists(rec_b_f):
                os.unlink(rec_b_f)
            d07_bs = {
                "armed_boot_id": "", "cycled_boot_id": "boot-b2-cold",
                "last_burn_by_card": {"b1": {"boot_id": "boot-b2", "plan_sha256": plan_b2_sha, "ts": "2026-12-18T12:00:00Z"}},
                "last_verified_by_card": {"b1": {"at": "2026-12-18T12:05:00Z", "burn_boot_id": "boot-b2", "plan_sha256": plan_b2_sha, "after_boot_id": "boot-b2-cold"}},
                "last_verified_at": "2026-12-18T12:05:00Z", "last_verified_sync_at": "2026-12-18T12:05:00Z",
                "last_verified_card": "b1", "last_verified_rc": 0, "card": "b1", "ts": "2026-12-18T12:05:00Z",
            }
            d07_bs["writer_stamp"] = cp._compute_writer_stamp(d07_bs)
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(d07_bs), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_d07), "", "D07: stale in-memory must fail closed, never fallback")

            # 5. U20/U21: Section 3 fallback scan refuses when watermark exists
            u20_bs = dict(d07_bs, legacy_unscoped_verified_at="2026-12-18T12:05:00Z")
            u20_bs["writer_stamp"] = cp._compute_writer_stamp(u20_bs)
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(u20_bs), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), "", "U20/U21 fallback must honor watermark")

            # 6. Unsynced pop of last_verified_card must not falsely refuse valid per-card entry when no watermark blocks it
            low2_bs = dict(d07_bs)
            low2_bs.pop("last_verified_card", None)
            low2_bs["card"] = "a1"
            low2_bs["writer_stamp"] = cp._compute_writer_stamp(low2_bs)
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(low2_bs), encoding="utf-8")
            st_l2_p = _make_st("b1", after_snap=str(snap_b2), mem_lva="2026-12-18T12:05:00Z", mem_bbid="boot-b2", mem_abid="boot-b2-cold")
            st_l2_p.last_verify_plan_sha256 = st_l2_p.plan_sha256 = plan_b2_sha
            cimp_ui._persist_verified_post_burn_snapshot(st_l2_p, str(snap_b2))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), str(snap_b2))

            # 7. J02/J03/J04 + torn journal line + warning logs
            jpath = Path(cp.burnstate_journal_path(cimp_mod, "default"))
            jpath.parent.mkdir(parents=True, exist_ok=True)
            jpath.write_text("[]\n", encoding="utf-8")
            st_j02 = _make_st("b1")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_j02), "", "J02 non-object journal must refuse")
            self.assertTrue(any("non-object" in m for m in st_j02.logs), f"J02 must log non-object warning: {st_j02.logs}")
            jpath.unlink()
            jpath.mkdir()
            st_j03d = _make_st("b1")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_j03d), "", "non-regular journal dir must refuse")
            self.assertTrue(any("WARNING:" in m for m in st_j03d.logs), f"non-regular journal must log warning: {st_j03d.logs}")
            jpath.rmdir()
            # J03: regular file unreadable (OSError on open) -> refuses AND logs WARNING
            jpath.write_text('{"event":"noop"}\n', encoding="utf-8")
            real_open = open
            def _fail_j_open(file, *a, **kw):
                if os.path.abspath(str(file)) == os.path.abspath(str(jpath)):
                    raise OSError("simulated EIO on journal")
                return real_open(file, *a, **kw)
            st_j03 = _make_st("b1")
            with mock.patch("builtins.open", side_effect=_fail_j_open):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_j03), "", "J03 unreadable journal must refuse")
            self.assertTrue(any("WARNING:" in m for m in st_j03.logs), f"J03 must log warning: {st_j03.logs}")
            jpath.unlink()
            jpath.write_text('{"event":"torn_prev"}', encoding="utf-8")
            cp.append_burnstate_journal(cimp_mod, "default", {"event": "replan_cleared", "card": "other"})
            jlines = jpath.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(jlines), 2)
            for jl in jlines:
                self.assertIsInstance(json.loads(jl), dict)
            jpath.unlink()

            j04_bs = dict(d07_bs)
            j04_bs["retired_entries"] = [{"burn_boot_id": "boot-b3-abandoned", "card": "b1", "reason": "abandon_verify"}]
            j04_bs["writer_stamp"] = cp._compute_writer_stamp(j04_bs)
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(j04_bs), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_make_st("b1")), "", "J04 retired burn_boot_id must refuse")

            # 8. Older-build upgrade restoration via not-owed cold [V] rc=0
            c23_bs = {
                "armed_boot_id": "", "cycled_boot_id": "boot-c23-cold",
                "last_burn_by_card": {"c23": {"boot_id": "boot-c23-burn", "plan_sha256": plan_a1_sha, "ts": "2026-12-16T10:00:00Z"}},
                "last_verified_at": "2026-12-16T10:05:00Z", "last_verified_rc": 0, "last_verified_card": "c23",
            }
            for mp in [bs_p] + list(bs_dir.glob("*.json")):
                mp.write_text(json.dumps(c23_bs), encoding="utf-8")
            cp.clear_verify_required(cimp_mod, "default", "c23", 0, plan_sha256=plan_a1_sha, after_boot_id="boot-c23-cold", live_macs=["00:1b:21:aa:bb:15"])
            c23_after = cp.load_burnstate(cimp_mod, "default", "c23")
            self.assertEqual(c23_after["last_verified_by_card"]["c23"]["burn_boot_id"], "boot-c23-burn")
            self.assertEqual(c23_after["last_verified_by_card"]["c23"]["after_boot_id"], "boot-c23-cold")

            # 9. Real Stage 7 [V] unexpected exception handler: sets verify_rc + last_verify_rc to RC_FAULT,
            #    invalidates verified_postburn_<card>.json, and logs exception + traceback frame!
            import vfi_burn as vb
            with mock.patch.object(cimp_ui.cb, "_git_head", return_value="0" * 40):
                st_exc = cimp_ui.UIState(cimp_mod, "default")
            st_exc.stage = 7
            st_exc.card_label = "a1"
            st_exc.card = "a1"
            st_exc.cold_cycled = True
            st_exc.cycle_boot_id = "boot-a1-cold"
            st_exc.plan_path = ""
            cimp_ui._persist_verified_post_burn_snapshot(
                _make_st("a1", after_snap=str(snap_a1), mem_lva=a1_lva, mem_bbid="boot-a1", mem_abid="boot-a1-cold"),
                str(snap_a1),
            )
            class _Stage7FakeScr:
                def __init__(self, keys):
                    self._keys = list(keys)
                def timeout(self, _v): pass
                def keypad(self, _v): pass
                def nodelay(self, _v): pass
                def erase(self): pass
                def clear(self): pass
                def refresh(self): pass
                def noutrefresh(self): pass
                def getmaxyx(self): return (32, 120)
                def addnstr(self, *a, **k): pass
                def addstr(self, *a, **k): pass
                def move(self, *a, **k): pass
                def attron(self, *a, **k): pass
                def attroff(self, *a, **k): pass
                def bkgd(self, *a, **k): pass
                def getch(self):
                    return self._keys.pop(0) if self._keys else ord("q")

            scr_v = _Stage7FakeScr([ord("v"), ord("q")])
            with mock.patch.object(st_exc, "run_cold_verify_capture", side_effect=RuntimeError("stage7 verify boom")), \
                 mock.patch.object(st_exc, "reload_cold_cycle_from_burnstate"), \
                 mock.patch.object(st_exc, "_disable_live_temp"), \
                 mock.patch.object(st_exc, "_get_verify_required", return_value=None), \
                 mock.patch.object(st_exc, "_plan_file_groups", return_value=[]), \
                 mock.patch.object(st_exc, "hunt_alive", return_value=False), \
                 mock.patch.object(st_exc, "_controller_lock_busy", return_value=False), \
                 mock.patch.object(st_exc, "has_active_hold", return_value=False), \
                 mock.patch.object(cimp_ui, "_ui_tick"), \
                 mock.patch.object(cimp_ui, "_paint_busy_status"), \
                 mock.patch.object(cimp_ui, "_set_bracketed_paste"), \
                 mock.patch.object(cimp_ui.curses, "has_colors", return_value=False), \
                 mock.patch.object(cimp_ui.curses, "curs_set"), \
                 mock.patch.object(cimp_ui.curses, "noecho"), \
                 mock.patch.object(cimp_ui.curses, "cbreak"), \
                 mock.patch.object(cimp_ui.curses, "flushinp"):
                cimp_ui._curses_loop(scr_v, st_exc)
            self.assertEqual(st_exc.verify_rc, vb.RC_FAULT)
            self.assertEqual(st_exc.last_verify_rc, vb.RC_FAULT)
            meta_a1_p = Path(cimp_ui._diag_verified_snap_meta_path("default", "a1"))
            meta_a1_d = json.loads(meta_a1_p.read_text(encoding="utf-8"))
            self.assertEqual(meta_a1_d.get("status"), "invalidated")
            self.assertEqual(meta_a1_d.get("reason"), "verify_unexpected_exception")
            self.assertTrue(any("stage7 verify boom" in ln for ln in st_exc.activity), st_exc.activity)
            self.assertTrue(
                any("stage7 verify boom" in ln and "RuntimeError" in ln and "(" in ln for ln in st_exc.activity),
                st_exc.activity,
            )

    def test_rebind_upgrade_cli_not_owed_fallback_overflow_and_special_config_session(self) -> None:
        """Verify burnstate rebind preserves binding maps/watermark/writer_stamp, pre-stamp mixed-version
        upgrades fail closed, CLI not-owed verify persists per-card bindings, fallback scan refuses unverified
        or never-burned cards on mapped profiles, symlinked journals fail closed, _bump_iso_after handles
        future skew and 9999-12-31 overflow, and special /dev/null configs isolate generated files per session."""
        import argparse
        import io
        import types
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui
        import cimp_update

        cfg_root = self.root / "rebind_cfg"
        bs_dir = self.root / "rebind_bs"
        cfg_root.mkdir(parents=True)
        bs_dir.mkdir(parents=True)
        mac = "00:1b:21:cc:dd:16"
        cfg_p = cfg_root / "config.json"
        cfg_p.write_text(json.dumps({
            "profiles": {
                "default": {
                    "bench_host": "bench.test",
                    "bench_mac": mac,
                    "bench_id": "bench-rebind-16",
                    "power": "manual",
                }
            }
        }), encoding="utf-8")

        def _mk_snap(path: Path, gpc: int = 0x00) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({
                "regs": {"DSOV": "0x1", "GPC_DISABLE": f"0x{gpc:02x}", "GPC_STATUS": f"0x{gpc:02x}"},
                "per_gpc": {"tpc_disable": ["0xff", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x03"]},
                "sku": "cmp170hx",
                "gpc": f"0x{gpc:08x}",
            }), encoding="utf-8")
            return path

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "CIMP_BENCH_STATE_DIR": str(bs_dir)}, clear=False):
            pdir = Path(cimp_mod.profile_dir("default"))
            plans_d = pdir / "plans"
            plans_d.mkdir(parents=True, exist_ok=True)
            snap_a1 = _mk_snap(plans_d / "ca-postburn-20261201T100000.json")
            snap_b1 = _mk_snap(plans_d / "cb-postburn-20261201T100000.json")
            snap_c1 = _mk_snap(plans_d / "cc-postburn-20261201T100000.json")
            snap_unv = _mk_snap(plans_d / "cd-postburn-20261201T100000.json")
            pa_sha = "a" * 64
            pb_sha = "b" * 64
            pd_sha = "d" * 64
            eff = {"bench_host": "bench.test", "bench_mac": mac, "bench_id": "bench-rebind-16", "power": "manual"}

            def _mk_st(card: str, after_snap: str = "", lva: str = "", bbid: str = "", abid: str = ""):
                return types.SimpleNamespace(
                    profile="default", card=card, card_label=card, cimp=cimp_mod,
                    info=None, after_info=None, eff=eff, cards={card: {"tag": card}},
                    after_snap_path=after_snap, last_verify_rc=0, verify_rc=0,
                    last_verified_at=lva, last_verify_burn_boot_id=bbid,
                    last_verify_after_boot_id=abid, last_verify_plan_sha256=pa_sha,
                    last_verify_card=card, plan_sha256=pa_sha, snap_path="", snap_die_sha="",
                    logs=[], log=lambda m: None,
                )

            # 1. Burn + verify A and B, persist verified records
            for lbl, bbid, abid, psha, sn in (
                ("ca", "boot-a1", "boot-a1-cold", pa_sha, snap_a1),
                ("cb", "boot-b1", "boot-b1-cold", pb_sha, snap_b1),
            ):
                cp.mark_boot_armed(cimp_mod, "default", lbl, bbid, reason="burn", plan_sha256=psha, set_verify_pending=True, cfg=eff, live_macs=[mac])
                cp.record_burn_outcome(cimp_mod, "default", lbl, bbid, 0, plan_sha256=psha, cfg=eff, live_macs=[mac])
                cp.record_cold_cycle(cimp_mod, "default", abid, card_label=lbl, cfg=eff, cycled_live_macs=[mac])
                cp.clear_verify_required(cimp_mod, "default", lbl, 0, plan_sha256=psha, after_boot_id=abid, cfg=eff, live_macs=[mac])
                bs_now = cp.load_burnstate(cimp_mod, "default", lbl, cfg=eff)
                cimp_ui._persist_verified_post_burn_snapshot(
                    _mk_st(lbl, str(sn), bs_now["last_verified_by_card"][lbl]["at"], bbid, abid),
                    str(sn),
                )

            # 2. Fallback scan refusal on mapped profile: never-burned card C AND unverified-burn card D (no persisted meta)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("cc")), "")
            # Add unverified burn entry for card D (in last_burn_by_card without matching last_verified_by_card)
            bs_p = Path(cp.burnstate_path(cimp_mod, "default"))
            raw_d = json.loads(bs_p.read_text(encoding="utf-8"))
            raw_d["last_burn_by_card"]["cd"] = {"boot_id": "boot-d1", "plan_sha256": pd_sha, "ts": "2026-12-18T10:00:00Z"}
            raw_d["writer_stamp"] = cp._compute_writer_stamp(raw_d)
            for p_bs in [bs_p] + list(bs_dir.glob("*.json")):
                p_bs.write_text(json.dumps(raw_d), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("cd")), "")
            # Clean cd out before rebind checks
            raw_d["last_burn_by_card"].pop("cd", None)
            raw_d["writer_stamp"] = cp._compute_writer_stamp(raw_d)
            for p_bs in [bs_p] + list(bs_dir.glob("*.json")):
                p_bs.write_text(json.dumps(raw_d), encoding="utf-8")

            # 3. REBIND-only preserves binding maps, writer_stamp, and both [D A] and [D B] while still refusing C!
            ok_rb, _msg_rb = cp.rebind_bench_identity(cimp_mod, "default", "REBIND default", cfg=eff, live_macs=[mac])
            self.assertTrue(ok_rb)
            bs_rb = json.loads(bs_p.read_text(encoding="utf-8"))
            self.assertIn("writer_stamp", bs_rb)
            self.assertEqual(bs_rb["writer_stamp"], cp._compute_writer_stamp(bs_rb))
            self.assertIn("ca", bs_rb.get("last_verified_by_card", {}))
            self.assertIn("cb", bs_rb.get("last_verified_by_card", {}))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("ca")), str(snap_a1))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("cb")), str(snap_b1))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("cc")), "")

            # 4. REBIND-before + foreign main write: writer_stamp mismatch catches foreign write!
            foreign_d = json.loads(bs_p.read_text(encoding="utf-8"))
            foreign_d["ts"] = "2026-12-18T23:59:00Z"
            foreign_d["cycled_boot_id"] = "boot-main-foreign"
            foreign_d["card"] = "ca"
            for p_bs in [bs_p] + list(bs_dir.glob("*.json")):
                p_bs.write_text(json.dumps(foreign_d), encoding="utf-8")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("ca")), "")

            # 5. REBIND-after: rebind latches foreign watermark and [D A] stays refused!
            ok_rb2, _ = cp.rebind_bench_identity(cimp_mod, "default", "REBIND default", cfg=eff, live_macs=[mac])
            self.assertTrue(ok_rb2)
            bs_rb2 = json.loads(bs_p.read_text(encoding="utf-8"))
            self.assertTrue(bs_rb2.get("legacy_unscoped_verified_at"))
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("ca")), "")

            # 6. Pre-stamp mixed-version upgrade (no writer_stamp, maps present) + non-dict writer_stamp both fail closed!
            for bad_case in ("absent", "nondict"):
                d_up = dict(raw_d)
                if bad_case == "absent":
                    d_up.pop("writer_stamp", None)
                else:
                    d_up["writer_stamp"] = "corrupt-stamp"
                d_up.pop("legacy_unscoped_verified_at", None)
                _, _, uvat_chk = cp._extract_card_binding_maps(d_up)
                self.assertTrue(uvat_chk, f"{bad_case} stamp must latch legacy_unscoped_verified_at")

            # 7. Future-skewed watermark + not-owed restoration bumps strictly past watermark & handles 9999-12-31 overflow!
            self.assertEqual(cp._bump_iso_after("2026-12-18T00:00:00Z", "9999-12-31T23:59:59.999999Z"), "9999-12-31T23:59:59.999999Z1")
            fut_d = dict(raw_d)
            fut_d["legacy_unscoped_verified_at"] = "2036-01-01T00:00:00.000000Z"
            fut_d["writer_stamp"] = cp._compute_writer_stamp(fut_d)
            for p_bs in [bs_p] + list(bs_dir.glob("*.json")):
                p_bs.write_text(json.dumps(fut_d), encoding="utf-8")
            self.assertTrue(cp.clear_verify_required(cimp_mod, "default", "ca", 0, plan_sha256=pa_sha, after_boot_id="boot-a-fut", cfg=eff, live_macs=[mac]))
            bs_fut = cp.load_burnstate(cimp_mod, "default", "ca", cfg=eff)
            at_fut = bs_fut["last_verified_by_card"]["ca"]["at"]
            self.assertTrue(cp._ts_after(at_fut, "2036-01-01T00:00:00.000000Z"), at_fut)

            # 8. CLI not-owed verify on card A after card B was last_verified_card persists A's own burn_boot_id!
            for p_bs in [bs_p] + list(bs_dir.glob("*.json")):
                p_bs.write_text(json.dumps(raw_d), encoding="utf-8")
            bs_pre_cli = cp.load_burnstate(cimp_mod, "default", "ca", cfg=eff)
            self.assertEqual(bs_pre_cli.get("last_verified_card"), "cb")
            plan_a_f = plans_d / "plan_ca.json"
            plan_a_f.write_text(json.dumps({"records": [], "plan_sha256": pa_sha}), encoding="utf-8")
            pre_a_f = _mk_snap(plans_d / "ca-preburn.json")
            with mock.patch.object(cimp_mod, "resolve", return_value=(eff, {}, {"ca": {"tag": "ca"}})), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cb, "_resolve_card_files", return_value=("ca", {"tag": "ca"}, str(plan_a_f), str(pre_a_f), pa_sha, "s" * 64)), \
                 mock.patch.object(cb, "verify_core_pin", return_value=True), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=str(snap_a1)), \
                 mock.patch.object(cb.vb, "cmd_verify", return_value=0), \
                 mock.patch.object(cb.fc, "load_json_sha", side_effect=lambda p: ({"groups": ["compute"]}, pa_sha, b"{}") if str(p) == str(plan_a_f) else ({"regs": {"DSOV": 1}}, "a" * 64, b"{}")), \
                 mock.patch.object(cb.fc, "load_plan", return_value={"groups": ["compute"]}), \
                 mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}), \
                 mock.patch.object(cp, "run_fuseplan_export", return_value=("noop", b"", "")), \
                 mock.patch.object(cp, "snapshot_die_id_sha256", return_value="e" * 64), \
                 mock.patch("sys.stdout", io.StringIO()):
                ns_v = argparse.Namespace(
                    profile="default", card="ca", plan=str(plan_a_f), snapshot=str(pre_a_f),
                    after=None, capture=True, bdf="0000:01:00.0", media_sweep=None, outdir="", json=False,
                )
                rc_cli_v = cb.cmd_verify(cimp_mod, ns_v)
            self.assertEqual(rc_cli_v, 0)
            rec_a_cli = json.loads(Path(cb._diag_verified_snap_meta_path_cli("default", "ca")).read_text(encoding="utf-8"))
            self.assertEqual(rec_a_cli.get("burn_boot_id"), "boot-a1")
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("ca")), str(snap_a1))

            # 9. Symlinked burnstate-journal.jsonl refused by both [D] selection and append_burnstate_journal
            j_p = Path(cp.burnstate_journal_path(cimp_mod, "default"))
            j_p.unlink(missing_ok=True)
            j_tgt = self.root / "sym_journal_target.jsonl"
            j_tgt.write_text("", encoding="utf-8")
            os.symlink(j_tgt, j_p)
            self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_st("ca")), "")
            with self.assertRaises(OSError):
                cp.append_burnstate_journal(cimp_mod, "default", {"event": "test"})
            j_p.unlink()

        # 10. Special CIMP_CONFIG=/dev/null (and //dev/null, /dev/zero, symlink) isolates generated files
        #     into a per-session temp dir without modifying real ~/.config/cimp or writing under /dev/!
        real_home = self.root / "sess_home"
        real_prof = real_home / ".config" / "cimp" / "profiles" / "default"
        real_prof.mkdir(parents=True)
        (real_prof / "ssh_config").write_text("HostName operator-keep.local\n", encoding="utf-8")
        sym_null = self.root / "sym_null_cfg"
        sym_null.symlink_to("/dev/null")
        for cfg_v in ("/dev/null", "//dev/null", "/dev/zero", str(sym_null)):
            with mock.patch.dict(os.environ, {"HOME": str(real_home), "CIMP_CONFIG": cfg_v}, clear=False):
                os.environ.pop("CIMP_CONFIG_DIR", None)
                os.environ.pop("XDG_CONFIG_HOME", None)
                root_cimp = os.path.normpath(cimp_mod._config_root())
                root_upd = os.path.normpath(str(cimp_update._cimp_config_root()))
                self.assertEqual(root_cimp, root_upd)
                self.assertFalse(root_cimp.startswith("/dev"))
                self.assertEqual(root_cimp, os.path.normpath(str(real_home / ".config" / "cimp")))
                self.assertEqual(os.path.normpath(cimp_ui._diag_config_root()), root_cimp)
                self.assertTrue(os.path.normpath(cb._diag_verified_snap_meta_path_cli("default", "a1")).startswith(root_cimp))
                eff_g, _, cards_g = cimp_mod.resolve("default")
                gen_g = cimp_mod.generate("default", eff_g, cards_g)
                self.assertFalse(os.path.normpath(gen_g["ssh_config"]).startswith(root_cimp))
                self.assertFalse(os.path.normpath(gen_g["ssh_config"]).startswith("/dev"))
        self.assertEqual((real_prof / "ssh_config").read_text(encoding="utf-8"), "HostName operator-keep.local\n")



    def test_writer_stamp_watermarks_restoration_and_ui_freshness_guards(self) -> None:
        """Verify every stamped burnstate field detects foreign writes, watermark extraction/merging uses
        UTC chronological order, not-owed restoration guards reject unverified/abandoned/already-fresh cards,
        and both persisted and in-memory UI snapshot selectors enforce strict watermarks and card scoping."""
        import hashlib
        import cimp as cimp_mod
        import cimp_plan as cp
        import cimp_ui

        prof = "default"
        bid_a = "11111111-1111-1111-1111-111111111111"
        bid_b = "22222222-2222-2222-2222-222222222222"
        bid_c = "33333333-3333-3333-3333-333333333333"
        psha_a = "a" * 64
        psha_b = "b" * 64

        # 1. Every stamped field (ts, armed_boot_id, cycled_boot_id, last_verified_at, card)
        #    triggers foreign-write watermark advancement when modified without recomputing writer_stamp.
        base_bs = {
            "ts": "2026-12-17T01:00:00Z",
            "armed_boot_id": bid_a,
            "cycled_boot_id": bid_b,
            "last_verified_at": "2026-12-17T01:00:00Z",
            "last_verified_sync_at": "2026-12-17T01:00:00Z",
            "last_verified_rc": 0,
            "card": "a1",
            "last_verified_by_card": {
                "a1": {"at": "2026-12-17T01:00:00Z", "plan_sha256": psha_a, "burn_boot_id": bid_a, "after_boot_id": bid_b},
            },
        }
        base_bs["writer_stamp"] = cp._compute_writer_stamp(base_bs)
        self.assertEqual(set(base_bs["writer_stamp"].keys()), {"v", "ts", "armed_boot_id", "cycled_boot_id", "last_verified_at", "last_verified_rc", "card"})
        self.assertEqual(base_bs["writer_stamp"]["last_verified_at"], "2026-12-17T01:00:00Z")
        # Baseline clean: legacy_unscoped_verified_at stays empty
        _, _, u_clean = cp._extract_card_binding_maps(base_bs)
        self.assertEqual(u_clean, "")
        for field, mutated in (
            ("ts", "2026-12-17T02:00:00Z"),
            ("armed_boot_id", bid_c),
            ("cycled_boot_id", bid_c),
            ("last_verified_at", "2026-12-16T23:00:00Z"),
            ("card", "a2"),
        ):
            mod_bs = json.loads(json.dumps(base_bs))
            mod_bs[field] = mutated
            if field == "last_verified_at":
                mod_bs["last_verified_sync_at"] = mutated
            _, _, u_mut = cp._extract_card_binding_maps(mod_bs)
            self.assertTrue(u_mut, f"Mutating stamped field {field!r} must trigger foreign_write watermark")
            if field == "ts":
                self.assertEqual(u_mut, "2026-12-17T02:00:00Z")

        # 2. Non-foreign legacy top-level last_verified_at advance (top_lvat > sync_at) raises watermark
        #    across top_lvat, sync_at, and lv_map ats; merge compares timestamps chronologically (not lexically).
        nf_lv = json.loads(json.dumps(base_bs))
        nf_lv["last_verified_at"] = "2026-12-17T03:00:00Z"
        nf_lv["last_verified_by_card"]["a1"]["at"] = "2026-12-17T05:00:00Z"
        nf_lv["writer_stamp"] = cp._compute_writer_stamp(nf_lv)
        _, _, u_nf_lv = cp._extract_card_binding_maps(nf_lv)
        self.assertEqual(u_nf_lv, "2026-12-17T05:00:00Z")

        nf_sync = json.loads(json.dumps(base_bs))
        nf_sync["last_verified_sync_at"] = "2026-12-17T04:00:00Z"
        nf_sync["last_verified_at"] = "2026-12-17T04:00:01Z"
        # Make top_lvat > sync_at via timezone so sync_at is strictly newer than unscoped_vat; also test sync_at > top_lvat edge:
        nf_sync2 = json.loads(json.dumps(base_bs))
        nf_sync2["last_verified_at"] = "2026-12-17T03:30:00+02:00"  # 01:30Z != sync_at 04:00Z
        nf_sync2["last_verified_sync_at"] = "2026-12-17T04:00:00Z"
        nf_sync2["writer_stamp"] = cp._compute_writer_stamp(nf_sync2)
        _, _, u_nf_sync = cp._extract_card_binding_maps(nf_sync2)
        self.assertEqual(u_nf_sync, "2026-12-17T04:00:00Z")

        # Chronological timezone merge (string compare gets this backwards: "2026-12-17T00:00:00+02:00" > "2026-12-16T23:00:00Z"
        # lexically, yet 2026-12-16T23:00:00Z is 1 hour LATER in UTC than 2026-12-16T22:00:00Z!)
        m_dst = {}
        cp._merge_card_binding_maps(
            m_dst,
            {"legacy_unscoped_verified_at": "2026-12-17T00:00:00+02:00"},
            {"legacy_unscoped_verified_at": "2026-12-16T23:00:00Z"},
        )
        self.assertEqual(m_dst["legacy_unscoped_verified_at"], "2026-12-16T23:00:00Z")

        # 3. record_burn_outcome / record_cold_cycle recompute writer_stamp (never leaves stale writer_stamp)
        cfg_root = self.root / "diag_ws_cfg"
        cfg_root.mkdir(parents=True)
        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_root / "config.json")}, clear=False):
            pdir = Path(cimp_mod.profile_dir(prof))
            pdir.mkdir(parents=True, exist_ok=True)
            eff = {}
            bs_file = Path(cp.burnstate_path(cimp_mod, prof))

            def _write_bs(d: dict) -> None:
                d = json.loads(json.dumps(d))
                d.setdefault("armed_boot_id", "")
                d.setdefault("cycled_boot_id", bid_b)
                d["writer_stamp"] = cp._compute_writer_stamp(d)
                bs_file.write_text(json.dumps(d), encoding="utf-8")

            cp.record_burn_outcome(cimp_mod, prof, "a1", bid_a, 0, plan_sha256=psha_a, cfg=eff, live_macs=["00:1b:21:aa:bb:cc"])
            bs1 = json.loads(bs_file.read_text(encoding="utf-8"))
            st1 = dict(bs1["writer_stamp"])
            cp.record_cold_cycle(cimp_mod, prof, bid_b, "a1", cfg=eff, cycled_live_macs=["00:1b:21:aa:bb:cc"])
            bs2 = json.loads(bs_file.read_text(encoding="utf-8"))
            self.assertEqual(bs2["writer_stamp"], cp._compute_writer_stamp(bs2))
            self.assertNotEqual(bs2["writer_stamp"], st1)
            # Passing a dict that already carries a stale writer_stamp to _write_burnstate_synced MUST recompute it!
            bs_stale_in = dict(bs2)
            bs_stale_in["card"] = "a9_recomputed"
            bs_stale_in["writer_stamp"] = {"v": 1, "card": "stale_old"}
            cp._write_burnstate_synced(cimp_mod, prof, bs_stale_in, card_label="a9_recomputed", cfg=eff, live_macs=["00:1b:21:aa:bb:cc"])
            bs_recomp = json.loads(bs_file.read_text(encoding="utf-8"))
            self.assertEqual(bs_recomp["writer_stamp"]["card"], "a9_recomputed")
            # Restore bs2 cleanly for Step 4
            _write_bs(bs2)

            # 4. Owed clear_verify_required bumps strictly above legacy_unscoped_verified_at floor
            bs_ow = json.loads(bs_file.read_text(encoding="utf-8"))
            bs_ow["legacy_unscoped_verified_at"] = "2099-01-01T00:00:00Z"
            _write_bs(bs_ow)
            cp.clear_verify_required(cimp_mod, prof, "a1", 0, plan_sha256=psha_a, after_boot_id=bid_b, cfg=eff, live_macs=["00:1b:21:aa:bb:cc"])
            bs_ow_after = json.loads(bs_file.read_text(encoding="utf-8"))
            self.assertTrue(cp._ts_after(bs_ow_after["last_verified_by_card"]["a1"]["at"], "2099-01-01T00:00:00Z"))

            # 5. Not-owed clear_verify_required restoration guards (each case uses an isolated config root)
            def _run_not_owed(tag: str, bs_seed: dict, card_name: str = "a1") -> dict:
                sub_cfg = self.root / f"diag_nv_{tag}"
                sub_cfg.mkdir(parents=True, exist_ok=True)
                with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(sub_cfg / "config.json")}, clear=False):
                    pd_sub = Path(cimp_mod.profile_dir(prof))
                    pd_sub.mkdir(parents=True, exist_ok=True)
                    bf_sub = Path(cp.burnstate_path(cimp_mod, prof))
                    d = json.loads(json.dumps(bs_seed))
                    d.pop("verify_required", None)
                    d.setdefault("armed_boot_id", "")
                    d.setdefault("cycled_boot_id", bid_b)
                    d["writer_stamp"] = cp._compute_writer_stamp(d)
                    bf_sub.write_text(json.dumps(d), encoding="utf-8")
                    cp.clear_verify_required(cimp_mod, prof, card_name, 0, after_boot_id=bid_b, cfg=eff)
                    return json.loads(bf_sub.read_text(encoding="utf-8"))

            # Abandoned burn keyed ONLY by abandoned_burn_boot_id blocks restoration
            bid_ab = "44444444-4444-4444-4444-444444444444"
            bs_ab = _run_not_owed("ab", {
                "legacy_unscoped_verified_at": "2099-02-01T00:00:00Z",
                "last_burn_by_card": {"a1": {"boot_id": bid_ab, "at": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"a1": {"at": "2026-12-17T02:00:00Z", "burn_boot_id": bid_ab, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                "retired_entries": [{"card": "a1", "abandoned_burn_boot_id": bid_ab, "abandoned_plan_sha256": psha_a, "at": "2026-12-17T02:30:00Z"}],
            })
            self.assertEqual(bs_ab["last_verified_by_card"]["a1"]["at"], "2026-12-17T02:00:00Z")

            # Existing last_verified_by_card with empty burn_boot_id while last_burn_by_card has boot_id triggers restoration
            bs_lbnolv = _run_not_owed("lbnolv", {
                "last_burn_by_card": {"a1": {"boot_id": bid_a, "at": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"a1": {"at": "2026-12-17T02:00:00Z", "burn_boot_id": "", "after_boot_id": bid_b, "plan_sha256": psha_a}},
            })
            self.assertEqual(bs_lbnolv["last_verified_by_card"]["a1"]["burn_boot_id"], bid_a)

            # Existing last_verified_by_card missing after_boot_id triggers restoration
            bs_noab = _run_not_owed("noab", {
                "last_burn_by_card": {"a1": {"boot_id": bid_a, "at": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"a1": {"at": "2026-12-17T02:00:00Z", "burn_boot_id": bid_a, "after_boot_id": "", "plan_sha256": psha_a}},
            })
            self.assertEqual(bs_noab["last_verified_by_card"]["a1"]["after_boot_id"], bid_b)

            # Exact equality prev_lv_at == watermark MUST trigger restoration and bump strictly above floor
            bs_eq = _run_not_owed("eq", {
                "legacy_unscoped_verified_at": "2099-02-01T00:00:00Z",
                "last_burn_by_card": {"a1": {"boot_id": bid_a, "at": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"a1": {"at": "2099-02-01T00:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
            })
            self.assertTrue(cp._ts_after(bs_eq["last_verified_by_card"]["a1"]["at"], "2099-02-01T00:00:00Z"))

            # Card already strictly above watermark with complete binding must NOT be overwritten on not-owed verify
            bs_fresh = _run_not_owed("fresh", {
                "legacy_unscoped_verified_at": "2026-12-17T01:00:00Z",
                "last_burn_by_card": {"a1": {"boot_id": bid_a, "at": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"a1": {"at": "2099-03-01T00:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
            })
            self.assertEqual(bs_fresh["last_verified_by_card"]["a1"]["at"], "2099-03-01T00:00:00Z")

            # 6. UI persisted & in-memory watermark and single-slot card scoping (isolated config root + positive baselines)
            ui_cfg = self.root / "diag_ui_sec6"
            ui_cfg.mkdir(parents=True, exist_ok=True)
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(ui_cfg / "config.json")}, clear=False):
                Path(cimp_mod.profile_dir(prof)).mkdir(parents=True, exist_ok=True)
                ui_bs_file = Path(cp.burnstate_path(cimp_mod, prof))
                pre_snap_f = self.root / "ui_pre_snap.json"
                after_snap_f = self.root / "ui_after_snap.json"
                rows_die = ["0x00000000"] * 512
                for ri in range(8, 16):
                    rows_die[ri] = f"0xA10000{ri:02X}"
                opt_post = {"devida": 0x20B5, "gpc_disable": 0xC0}
                for gi in range(8):
                    opt_post[f"tpc_gpc{gi}_disable"] = 0
                pre_snap_f.write_text(json.dumps({"dsov": 1, "rows": rows_die, "opt_regs": {"devida": 0x20C2}, "card": "a1"}), encoding="utf-8")
                after_bytes = json.dumps({"dsov": 1, "rows": rows_die, "opt_regs": opt_post, "card": "a1", "sm_count": 108}).encode("utf-8")
                after_snap_f.write_bytes(after_bytes)
                after_sha = hashlib.sha256(after_bytes).hexdigest()
                die_sha = cp.snapshot_die_id_sha256(str(after_snap_f))
                self.assertTrue(die_sha)

                def _set_ui_bs(d: dict) -> None:
                    d = json.loads(json.dumps(d))
                    d.setdefault("armed_boot_id", "")
                    d.setdefault("cycled_boot_id", bid_b)
                    d["writer_stamp"] = cp._compute_writer_stamp(d)
                    ui_bs_file.write_text(json.dumps(d), encoding="utf-8")

                def _mk_ui_st(card_lbl: str, after_p: str = "", mem_lva: str = "") -> object:
                    return types.SimpleNamespace(
                        cimp=cimp_mod, profile=prof, eff={}, card_label=card_lbl,
                        snap_path=str(pre_snap_f), info={"die_id_sha256": die_sha},
                        after_snap_path=after_p,
                        plan_sha=psha_a if after_p else "",
                        burn_boot_id=bid_a if after_p else "",
                        after_boot_id=bid_b if after_p else "",
                        last_verified_at=mem_lva,
                    )

                def _write_rec(rec_lva: str) -> None:
                    mp = Path(cimp_ui._diag_verified_snap_meta_path(prof, "a1"))
                    mp.parent.mkdir(parents=True, exist_ok=True)
                    mp.write_text(json.dumps({
                        "path": str(after_snap_f), "sha256": after_sha, "card_label": "a1",
                        "die_id_sha256": die_sha, "burn_plan_sha256": psha_a,
                        "burn_boot_id": bid_a, "after_boot_id": bid_b,
                        "last_verified_at": rec_lva, "invalidated": False,
                    }), encoding="utf-8")

                # Positive baseline: persisted record strictly above watermark is ACCEPTED
                _write_rec("2026-12-17T06:00:00Z")
                _set_ui_bs({
                    "legacy_unscoped_verified_at": "2026-12-17T05:00:00Z",
                    "last_verified_by_card": {"a1": {"at": "2026-12-17T06:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1")), str(after_snap_f))

                # Persisted watermark with NO per-card own_vat (legacy single-slot only) MUST REJECT even when rec_lva > watermark
                _write_rec("2026-12-17T06:00:00Z")
                _set_ui_bs({
                    "legacy_unscoped_verified_at": "2026-12-17T05:00:00Z",
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1")), "")

                # Persisted with per-card maps present and EMPTY top-level last_verified_card (stale top-level plan_sha) MUST ACCEPT a1!
                _write_rec("2026-12-17T06:00:00Z")
                _set_ui_bs({
                    "last_verified_card": "",
                    "last_verified_plan_sha256": psha_b,
                    "last_verified_by_card": {"a1": {"at": "2026-12-17T06:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1")), str(after_snap_f))

                # Remove persisted record to test in-memory path
                Path(cimp_ui._diag_verified_snap_meta_path(prof, "a1")).unlink()

                # Positive baseline: in-memory capture strictly above watermark is ACCEPTED
                _set_ui_bs({
                    "legacy_unscoped_verified_at": "2026-12-17T05:00:00Z",
                    "last_verified_by_card": {"a1": {"at": "2026-12-17T06:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1", str(after_snap_f), "2026-12-17T06:00:00Z")), str(after_snap_f))

                # In-memory own_vat == watermark (exact equality, empty session _mem_lva) MUST REJECT!
                _set_ui_bs({
                    "legacy_unscoped_verified_at": "2026-12-17T05:00:00Z",
                    "last_verified_by_card": {"a1": {"at": "2026-12-17T05:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1", str(after_snap_f), "")), "")

                # In-memory with per-card maps present and EMPTY top-level last_verified_card (stale top-level plan_sha) MUST ACCEPT a1!
                _set_ui_bs({
                    "last_verified_card": "",
                    "last_verified_plan_sha256": psha_b,
                    "last_verified_by_card": {"a1": {"at": "2026-12-17T06:00:00Z", "burn_boot_id": bid_a, "after_boot_id": bid_b, "plan_sha256": psha_a}},
                })
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(_mk_ui_st("a1", str(after_snap_f), "2026-12-17T06:00:00Z")), str(after_snap_f))


    def test_mixed_version_rebind_floor_journal_and_special_config_persistence(self) -> None:
        """Verify missing-card map refusal, pre-stamp maps-without-sync watermark, unstamped rebind
        watermark, offset timestamp overflow safety, per-card future-skew isolation, non-blocking
        journal flock timeout, CLI not-owed capture/root bindings, mirror merge newest selection,
        traceback tail logging, and cross-process /dev/null persistence with private temp gen dirs."""
        import argparse
        import fcntl
        import hashlib
        import io
        import stat
        import subprocess
        import types
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui

        # 1. Maps present without card A entry (no lb/lv for A) MUST refuse A's persisted record
        td = self.root / "diag_extra"
        td.mkdir(parents=True)
        cfg_p = td / "config.json"
        mac = "00:1b:21:44:55:66"
        cfg_p.write_text(json.dumps({"profiles": {"default": {"bench_host": "192.0.2.20", "bench_mac": mac, "bench_id": "bench-de-1"}}}), encoding="utf-8")
        bs_d = td / "bs"
        bs_d.mkdir()
        eff = {"bench_host": "192.0.2.20", "bench_mac": mac, "bench_id": "bench-de-1", "power": "manual"}

        with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "CIMP_BENCH_STATE_DIR": str(bs_d)}, clear=False):
            pdir = Path(cimp_mod.profile_dir("default"))
            plans_d = pdir / "plans"
            plans_d.mkdir(parents=True, exist_ok=True)
            snap_a = plans_d / "ca-postburn-20261201T100000.json"
            snap_a.write_text(json.dumps({
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"},
                "per_gpc": {"tpc_disable": ["0x00"] * 8},
                "rows": [0x11223344 + i for i in range(32)],
            }), encoding="utf-8")
            sha_a = hashlib.sha256(snap_a.read_bytes()).hexdigest()
            die_a = cp.snapshot_die_id_sha256(str(snap_a))
            meta_a = Path(cimp_ui._diag_verified_snap_meta_path("default", "ca"))
            meta_a.parent.mkdir(parents=True, exist_ok=True)
            meta_a.write_text(json.dumps({
                "status": "verified", "card_label": "ca", "path": str(snap_a),
                "sha256": sha_a, "die_id_sha256": die_a,
                "burn_plan_sha256": "a" * 64, "burn_boot_id": "boot-a1",
                "after_boot_id": "boot-a1-cold", "last_verified_at": "2026-12-17T01:00:00Z",
            }), encoding="utf-8")
            logs_w: list[str] = []
            st_a = types.SimpleNamespace(
                profile="default", card="ca", card_label="ca", cimp=cimp_mod,
                info=None, after_info=None, eff=eff, cards={"ca": {"bdf": "0000:41:00.0"}},
                after_snap_path="", snap_path="", snap_die_sha="", verify_rc=0,
                last_verify_rc=0, plan_sha="a" * 64, burn_boot_id="boot-a1", after_boot_id="boot-a1-cold",
                verify_persist_failed=False, log=logs_w.append,
            )
            bs_maps_only_b = {
                "last_burn_by_card": {"cb": {"boot_id": "boot-b1", "plan_sha256": "b" * 64, "ts": "2026-12-17T02:00:00Z"}},
                "last_verified_by_card": {"cb": {"at": "2026-12-17T02:01:00Z", "burn_boot_id": "boot-b1", "after_boot_id": "boot-b1-cold", "plan_sha256": "b" * 64}},
                "last_verified_card": "cb",
                "last_verified_at": "2026-12-17T02:01:00Z",
            }
            with mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "get_suspect", return_value=None),                  mock.patch.object(cp, "get_replan_required", return_value=[]),                  mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_maps_only_b):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_a), "")

            # 2. Pre-stamp state with maps and NO last_verified_sync_at latches foreign-writer watermark AND logs reason
            bs_nostamp_maps = {
                "ts": "2026-12-17T03:00:00Z",
                "last_verified_by_card": {"ca": {"at": "2026-12-17T01:00:00Z", "burn_boot_id": "boot-a1", "after_boot_id": "boot-a1-cold", "plan_sha256": "a" * 64}},
            }
            _, _, wm_ns = cp._extract_card_binding_maps(bs_nostamp_maps)
            self.assertEqual(wm_ns, "2026-12-17T03:00:00Z")
            bs_wm_ui = dict(bs_nostamp_maps, legacy_unscoped_verified_at=wm_ns)
            logs_w.clear()
            with mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "get_suspect", return_value=None),                  mock.patch.object(cp, "get_replan_required", return_value=[]),                  mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value=bs_wm_ui):
                self.assertEqual(cimp_ui._select_post_burn_diag_snapshot(st_a), "")
            self.assertTrue(any("another or older build" in ln for ln in logs_w), logs_w)

            # 3. Unstamped rebind file latches watermark; stamped rebind file does not
            _, _, wm_rb = cp._extract_card_binding_maps({
                "ts": "2026-12-17T04:00:00Z", "rebound_at": "2026-12-17T04:00:00Z", "rebound_by_profile": "default",
            })
            self.assertEqual(wm_rb, "2026-12-17T04:00:00Z")
            d_rb_ok = {"ts": "2026-12-17T04:00:00Z", "rebound_at": "2026-12-17T04:00:00Z", "rebound_by_profile": "default", "armed_boot_id": "", "cycled_boot_id": "b1", "card": ""}
            d_rb_ok["writer_stamp"] = cp._compute_writer_stamp(d_rb_ok)
            _, _, wm_rb_ok = cp._extract_card_binding_maps(d_rb_ok)
            self.assertEqual(wm_rb_ok, "")

            # 4. Offset timestamps near datetime bounds return None instead of raising OverflowError
            self.assertIsNone(cp._parse_utc_iso("9999-12-31T23:00:00-05:00"))
            self.assertIsNone(cp._parse_utc_iso("0001-01-01T00:00:00+05:00"))

            # 5. Pre-map legacy state (no maps, no stamp) does NOT falsely latch watermark when this build arms B
            bs_p = Path(cp.burnstate_path(cimp_mod, "default"))
            bs_p.parent.mkdir(parents=True, exist_ok=True)
            bs_p.write_text(json.dumps({
                "burnstate_format": 2, "bench_id": "bench-de-1", "bench_mac": mac, "mac_set": [mac],
                "armed_boot_id": "", "cycled_boot_id": "boot-a1-cold", "card": "ca",
                "last_burn_boot_id": "boot-a1", "last_burn_card": "ca",
                "last_verified_rc": 0, "last_verified_at": "2026-12-17T01:00:00Z",
                "last_verified_card": "ca", "last_verified_burn_boot_id": "boot-a1",
                "last_verified_plan_sha256": "a" * 64, "last_verified_after_boot_id": "boot-a1-cold",
                "ts": "2026-12-17T01:00:00Z",
            }), encoding="utf-8")
            cp.mark_boot_armed(cimp_mod, "default", "cb", "boot-b1", "burn",
                               plan_sha256="b" * 64, snapshot_sha256="c" * 64,
                               plan_path="/tmp/pb.json", snapshot_path="/tmp/sb.json", cfg=eff)
            bs_after_arm = cp.load_burnstate(cimp_mod, "default", cfg=eff)
            self.assertFalse(bs_after_arm.get("legacy_unscoped_verified_at"))
            self.assertIn("ca", bs_after_arm.get("last_verified_by_card") or {})

            # 6. Future-skewed card B does not pin card A; card A backward clock skew still bumps strictly past A's own prior at
            cp.record_cold_cycle(cimp_mod, "default", "boot-b1-cold", cfg=eff, cycled_live_macs=[mac])
            with mock.patch.object(cp, "_utc_now_iso", return_value="2099-01-15T00:00:00Z"):
                self.assertTrue(cp.clear_verify_required(cimp_mod, "default", "cb", 0, plan_sha256="b" * 64, snapshot_sha256="c" * 64, after_boot_id="boot-b1-cold", cfg=eff))
            cp.mark_boot_armed(cimp_mod, "default", "ca", "boot-a2", "burn",
                               plan_sha256="d" * 64, snapshot_sha256="e" * 64,
                               plan_path="/tmp/pa.json", snapshot_path="/tmp/sa.json", cfg=eff)
            cp.record_cold_cycle(cimp_mod, "default", "boot-a2-cold", cfg=eff, cycled_live_macs=[mac])
            with mock.patch.object(cp, "_utc_now_iso", return_value="2026-12-17T00:30:00Z"):
                self.assertTrue(cp.clear_verify_required(cimp_mod, "default", "ca", 0, plan_sha256="d" * 64, snapshot_sha256="e" * 64, after_boot_id="boot-a2-cold", cfg=eff))
            bs_skew = cp.load_burnstate(cimp_mod, "default", cfg=eff)
            a_at_skew = bs_skew["last_verified_by_card"]["ca"]["at"]
            self.assertFalse(a_at_skew.startswith("2099-"), f"Card A must not be pinned to Card B future clock: {a_at_skew}")
            self.assertTrue(cp._ts_after(a_at_skew, "2026-12-17T01:00:00Z"), f"Card A must bump past its own prior at: {a_at_skew}")

            # Not-owed verification (rc=7 media-owed) under backward clock skew also bumps strictly past card's own prior at
            with mock.patch.object(cp, "_utc_now_iso", return_value="2026-12-17T00:15:00Z"):
                cp.clear_verify_required(cimp_mod, "default", "ca", 7, plan_sha256="d" * 64, after_boot_id="boot-a2-cold2", cfg=eff)
            bs_nv_skew = cp.load_burnstate(cimp_mod, "default", cfg=eff)
            self.assertTrue(cp._ts_after(bs_nv_skew["last_verified_by_card"]["ca"]["at"], a_at_skew))

            # 7. _merge_card_binding_maps always keeps newest lb & lv entries regardless of source order
            s_old = {
                "last_burn_by_card": {"ca": {"boot_id": "b-old", "plan_sha256": "1" * 64, "ts": "2026-12-17T01:00:00Z"}},
                "last_verified_by_card": {"ca": {"at": "2026-12-17T01:05:00Z", "burn_boot_id": "b-old", "after_boot_id": "c-old", "plan_sha256": "1" * 64}},
            }
            s_new = {
                "last_burn_by_card": {"ca": {"boot_id": "b-new", "plan_sha256": "2" * 64, "ts": "2026-12-17T02:00:00Z"}},
                "last_verified_by_card": {"ca": {"at": "2026-12-17T02:05:00Z", "burn_boot_id": "b-new", "after_boot_id": "c-new", "plan_sha256": "2" * 64}},
            }
            for order in ((s_old, s_new), (s_new, s_old)):
                dst_m: dict = {}
                lb_m, lv_m = cp._merge_card_binding_maps(dst_m, *order)
                self.assertEqual(lb_m["ca"]["boot_id"], "b-new")
                self.assertEqual(lv_m["ca"]["burn_boot_id"], "b-new")

            # 8. Burnstate journal takes exclusive LOCK_EX|LOCK_NB and times out against an active LOCK_SH holder
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            Path(jpath).parent.mkdir(parents=True, exist_ok=True)
            jfd = os.open(jpath, os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(jfd, fcntl.LOCK_SH)
            try:
                ticks = iter([0.0, 6.0, 6.0])
                with mock.patch.object(cp.time, "monotonic", side_effect=lambda: next(ticks, 6.0)),                      mock.patch.object(cp.time, "sleep", lambda _s: None):
                    with self.assertRaises(TimeoutError):
                        cp.append_burnstate_journal(cimp_mod, "default", {"event": "lock_probe"})
            finally:
                fcntl.flock(jfd, fcntl.LOCK_UN)
                os.close(jfd)

            # 9. CLI not-owed --capture persists cycled_boot_id (never armed_boot_id) and honors CIMP_CONFIG_DIR
            plan_nv = plans_d / "ca-nv-plan.json"
            plan_nv.write_text(json.dumps({"records": [], "plan_sha256": "d" * 64}), encoding="utf-8")
            pre_nv = plans_d / "ca-nv-pre.json"
            pre_nv.write_text(snap_a.read_text(encoding="utf-8"), encoding="utf-8")
            with mock.patch.object(cimp_mod, "resolve", return_value=(eff, {}, {"ca": {"tag": "ca"}})),                  mock.patch.object(cimp_mod, "ensure_session_ssh_password"),                  mock.patch.object(cb, "_resolve_card_files", return_value=("ca", {"tag": "ca"}, str(plan_nv), str(pre_nv), "d" * 64, "e" * 64)),                  mock.patch.object(cb, "verify_core_pin", return_value=True),                  mock.patch.object(cp, "capture_cold_snapshot", return_value=str(snap_a)),                  mock.patch.object(cb.vb, "cmd_verify", return_value=0),                  mock.patch.object(cb.fc, "load_json_sha", side_effect=lambda p: ({"groups": ["compute"]}, "d" * 64, b"{}") if str(p) == str(plan_nv) else ({"regs": {"DSOV": 1}}, sha_a, b"{}")),                  mock.patch.object(cb.fc, "load_plan", return_value={"groups": ["compute"]}),                  mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}),                  mock.patch.object(cp, "run_fuseplan_export", return_value=("noop", b"", "")),                  mock.patch.object(cp, "snapshot_die_id_sha256", return_value=die_a),                  mock.patch("sys.stdout", io.StringIO()):
                ns_nv = argparse.Namespace(
                    profile="default", card="ca", plan=str(plan_nv), snapshot=str(pre_nv),
                    after=None, capture=True, bdf="0000:41:00.0", media_sweep=None, outdir="", json=False,
                )
                rc_nv = cb.cmd_verify(cimp_mod, ns_nv)
            self.assertEqual(rc_nv, 0)
            rec_nv = json.loads(meta_a.read_text(encoding="utf-8"))
            self.assertEqual(rec_nv.get("after_boot_id"), "boot-a2-cold2")

            # When cycled_boot_id is empty and armed_boot_id is set, CLI not-owed capture must NOT adopt armed_boot_id
            bs_only_arm = {"armed_boot_id": "boot-warm-armed", "cycled_boot_id": ""}
            with mock.patch.object(cp, "load_burnstate", return_value=bs_only_arm),                  mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "clear_verify_required", return_value=False),                  mock.patch.object(cimp_mod, "resolve", return_value=(eff, {}, {"ca": {"tag": "ca"}})),                  mock.patch.object(cimp_mod, "ensure_session_ssh_password"),                  mock.patch.object(cb, "_resolve_card_files", return_value=("ca", {"tag": "ca"}, str(plan_nv), str(pre_nv), "d" * 64, "e" * 64)),                  mock.patch.object(cb, "verify_core_pin", return_value=True),                  mock.patch.object(cp, "capture_cold_snapshot", return_value=str(snap_a)),                  mock.patch.object(cb.vb, "cmd_verify", return_value=0),                  mock.patch.object(cb.fc, "load_json_sha", side_effect=lambda p: ({"groups": ["compute"]}, "d" * 64, b"{}") if str(p) == str(plan_nv) else ({"regs": {"DSOV": 1}}, sha_a, b"{}")),                  mock.patch.object(cb.fc, "load_plan", return_value={"groups": ["compute"]}),                  mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}),                  mock.patch.object(cp, "run_fuseplan_export", return_value=("noop", b"", "")),                  mock.patch.object(cp, "snapshot_die_id_sha256", return_value=die_a),                  mock.patch("sys.stdout", io.StringIO()):
                cb.cmd_verify(cimp_mod, ns_nv)
            rec_no_arm = json.loads(meta_a.read_text(encoding="utf-8"))
            self.assertNotEqual(rec_no_arm.get("after_boot_id"), "boot-warm-armed")

        # CLI record root honors CIMP_CONFIG_DIR under special CIMP_CONFIG
        custom_cd = self.root / "cli_cfg_dir_c06"
        with mock.patch.dict(os.environ, {"CIMP_CONFIG": "/dev/null", "CIMP_CONFIG_DIR": str(custom_cd)}, clear=False):
            p_cli_c06 = cb._diag_verified_snap_meta_path_cli("default", "ca")
            self.assertTrue(os.path.normpath(p_cli_c06).startswith(os.path.normpath(str(custom_cd))))

        # 11. Cross-process CIMP_CONFIG=/dev/null persistence + zero leaked temp gen dirs + write_private symlink refusal
        dn_home = self.root / "dn_xproc_home"
        dn_tmp = self.root / "dn_xproc_tmp"
        dn_home.mkdir()
        dn_tmp.mkdir()
        dn_prof = dn_home / ".config" / "cimp" / "profiles" / "default"
        dn_prof.mkdir(parents=True)
        (dn_prof / "ssh_config").write_text("HostName keep-xproc.local\n", encoding="utf-8")
        dn_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(dn_home),
            "TMPDIR": str(dn_tmp),
            "CIMP_CONFIG": "/dev/null",
            "CIMP_BENCH_HOST": "192.0.2.30",
            "CIMP_BENCH_MAC": mac,
            "CIMP_BENCH_ID": "bench-xproc-dn",
            "PYTHONPATH": f"{REPO / 'tools'}:{REPO / 'tools' / 'cimp'}",
        }
        p1_code = "\n".join([
            "import os, stat, cimp, cimp_plan as cp",
            "eff, _, cards = cimp.resolve('default')",
            "gen = cimp.generate('default', eff, cards)",
            "gd = os.path.dirname(os.path.dirname(os.path.dirname(gen['ssh_config'])))",
            "assert stat.S_IMODE(os.lstat(gd).st_mode) == 0o700",
            "assert 'cimp-gen-' in os.path.basename(gd)",
            "cp.mark_boot_armed(cimp, 'default', 'cA', 'boot-xproc-1', 'burn', plan_sha256='a'*64, snapshot_sha256='b'*64, plan_path='/tmp/p', snapshot_path='/tmp/s', cfg=eff)",
        ])
        with subprocess.Popen([sys.executable, "-c", p1_code], env=dn_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc1:
            _o1, _e1 = proc1.communicate(timeout=30)
            self.assertEqual(proc1.returncode, 0, _e1)
        self.assertEqual(list(dn_tmp.iterdir()), [], "Special config temp gen dir must be cleaned up on exit!")
        self.assertEqual((dn_prof / "ssh_config").read_text(encoding="utf-8"), "HostName keep-xproc.local\n")
        p2_code = "\n".join([
            "import cimp, cimp_plan as cp",
            "eff, _, _ = cimp.resolve('default')",
            "vr = cp.get_verify_required(cimp, 'default', 'cA', cfg=eff)",
            "assert vr is not None and vr.get('burn_boot_id') == 'boot-xproc-1', vr",
        ])
        with subprocess.Popen([sys.executable, "-c", p2_code], env=dn_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc2:
            _o2, _e2 = proc2.communicate(timeout=30)
            self.assertEqual(proc2.returncode, 0, _e2)

        vict = self.root / "wp_victim.txt"
        vict.write_text("SAFE\n", encoding="utf-8")
        sym_wp = self.root / "wp_symlink"
        sym_wp.symlink_to(vict)
        with self.assertRaises(PermissionError):
            cimp_mod.write_private(str(sym_wp), "BAD\n", 0o600)
        self.assertEqual(vict.read_text(encoding="utf-8"), "SAFE\n")


    def test_diag_refusal_rollback_top_fold_sync_marker_and_cli_not_owed_boot_id(self) -> None:
        """Verify refusal rollback restores prev_last_burn (not last_verified) and pops cards with no prior burn,
        top-level last_burn folds into per-card maps, per-card last_burn rejects stale records, synced_top requires
        sync_at match or legacy no-map state, CLI not-owed capture prefers cycled_boot_id over stale armed_boot_id,
        and per-card monotonic verify floors preserve top-level and per-card timestamps."""
        import argparse
        import hashlib
        import types
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import cimp_ui as ui

        cfg_p = self.root / "cfg_mut_diag" / "config.json"
        cfg_p.parent.mkdir(parents=True, exist_ok=True)
        cfg_p.write_text(json.dumps({
            "profiles": {
                "default": {
                    "bench_id": "bench-mut-d",
                    "bench_id_anchored": 1,
                    "bench_mac": "00:00:5e:00:53:07",
                }
            }
        }), encoding="utf-8")
        old_cfg = os.environ.get("CIMP_CONFIG")
        old_cfg_dir = os.environ.get("CIMP_CONFIG_DIR")
        os.environ["CIMP_CONFIG"] = str(cfg_p)
        os.environ.pop("CIMP_CONFIG_DIR", None)
        try:
            eff, _, _ = cimp_mod.resolve("default")

            # 1. Refusal rollback: restores prev_last_burn_boot_id (NOT last_verified_burn_boot_id)
            cp.mark_boot_armed(
                cimp_mod, "default", "cA", "boot-p1", "burn",
                plan_sha256="1" * 64, snapshot_sha256="2" * 64,
                plan_path="/tmp/p1.json", snapshot_path="/tmp/s1.json", cfg=eff,
            )
            cp.record_cold_cycle(cimp_mod, "default", "boot-cold1", cfg=eff, cycled_live_macs=["00:00:5e:00:53:07"])
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "default", "cA", 0,
                plan_sha256="1" * 64, snapshot_sha256="2" * 64,
                after_boot_id="boot-cold1", cfg=eff,
            ))
            cp.mark_boot_armed(
                cimp_mod, "default", "cA", "boot-p2", "burn",
                plan_sha256="3" * 64, snapshot_sha256="4" * 64,
                plan_path="/tmp/p2.json", snapshot_path="/tmp/s2.json", cfg=eff,
            )
            cp.record_cold_cycle(cimp_mod, "default", "boot-cold2", cfg=eff, cycled_live_macs=["00:00:5e:00:53:07"])
            cp.mark_boot_armed(
                cimp_mod, "default", "cA", "boot-refused-a", "burn",
                plan_sha256="5" * 64, snapshot_sha256="6" * 64,
                plan_path="/tmp/p3.json", snapshot_path="/tmp/s3.json", cfg=eff,
            )
            self.assertTrue(cp.clear_pending_verify_on_clean_refusal(
                cimp_mod, "default", "cA", "boot-refused-a", cfg=eff,
            ))
            bs_after_f02 = cp.load_burnstate(cimp_mod, "default", "cA", cfg=eff)
            self.assertEqual(bs_after_f02.get("last_burn_boot_id"), "boot-p2")
            self.assertEqual(bs_after_f02.get("last_burn_by_card", {}).get("cA", {}).get("boot_id"), "boot-p2")

            # 2. Refusal rollback for a brand-new card cB with no prior burn pops cB from last_burn_by_card
            cp.mark_boot_armed(
                cimp_mod, "default", "cB", "boot-refused-b", "burn",
                plan_sha256="7" * 64, snapshot_sha256="8" * 64,
                plan_path="/tmp/pb.json", snapshot_path="/tmp/sb.json", cfg=eff,
            )
            self.assertTrue(cp.clear_pending_verify_on_clean_refusal(
                cimp_mod, "default", "cB", "boot-refused-b", cfg=eff,
            ))
            bs_after_r04 = cp.load_burnstate(cimp_mod, "default", "cB", cfg=eff)
            self.assertNotIn("cB", bs_after_r04.get("last_burn_by_card") or {})

            # 3. _extract_card_binding_maps folds top-level last_burn_boot_id into lb_map
            lb_top, _lv_top, _u_top = cp._extract_card_binding_maps({
                "last_burn_boot_id": "boot-top-only",
                "last_burn_card": "cTop",
                "ts": "2026-12-18T12:00:00Z",
            })
            self.assertEqual(lb_top.get("cTop", {}).get("boot_id"), "boot-top-only")

            # 4. _select_post_burn_diag_snapshot rejects via per-card last_burn_by_card even when
            #    top-level belongs to another card and last_verified_by_card matches the stale record
            snap_u11 = self.root / "snap_u11.json"
            snap_u11.write_text(json.dumps({
                "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"},
                "per_gpc": {"tpc_disable": ["0x00"] * 8},
                "rows": [0x22334455 + i for i in range(32)],
            }), encoding="utf-8")
            sha_u11 = hashlib.sha256(snap_u11.read_bytes()).hexdigest()
            die_u11 = cp.snapshot_die_id_sha256(str(snap_u11))
            bs_u11 = {
                "last_burn_card": "cOther",
                "last_burn_boot_id": "boot-other",
                "last_verified_card": "cOther",
                "last_verified_burn_boot_id": "boot-other",
                "last_verified_at": "2026-12-18T12:05:00Z",
                "last_verified_sync_at": "2026-12-18T12:05:00Z",
                "last_verified_by_card": {
                    "cA": {
                        "at": "2026-12-18T12:00:00Z",
                        "burn_boot_id": "boot-a-p1",
                        "plan_sha256": "a" * 64,
                        "after_boot_id": "boot-a-cold1",
                    },
                    "cOther": {
                        "at": "2026-12-18T12:05:00Z",
                        "burn_boot_id": "boot-other",
                        "plan_sha256": "b" * 64,
                        "after_boot_id": "boot-other-cold",
                    },
                },
                "last_burn_by_card": {
                    "cA": {"boot_id": "boot-a-p2", "plan_sha256": "c" * 64, "ts": "2026-12-18T12:02:00Z"},
                    "cOther": {"boot_id": "boot-other", "plan_sha256": "b" * 64, "ts": "2026-12-18T12:04:00Z"},
                },
            }
            bs_u11["writer_stamp"] = cp._compute_writer_stamp(bs_u11)
            meta_u11 = Path(ui._diag_verified_snap_meta_path("default", "cA"))
            meta_u11.parent.mkdir(parents=True, exist_ok=True)
            meta_u11.write_text(json.dumps({
                "status": "verified",
                "card_label": "cA",
                "path": str(snap_u11),
                "sha256": sha_u11,
                "die_id_sha256": die_u11,
                "burn_plan_sha256": "a" * 64,
                "burn_boot_id": "boot-a-p1",
                "after_boot_id": "boot-a-cold1",
                "last_verified_at": "2026-12-18T12:00:00Z",
            }), encoding="utf-8")
            st_u11 = types.SimpleNamespace(
                profile="default", card="cA", card_label="cA", cimp=cimp_mod,
                info=None, after_info=None, eff=eff, cards={"cA": {"bdf": "0000:41:00.0"}},
                after_snap_path="", snap_path="", snap_die_sha="", verify_rc=0,
                last_verify_rc=0, plan_sha="", burn_boot_id="", after_boot_id="",
                last_verified_at="", log=lambda _m: None,
            )
            with mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "get_suspect", return_value=None),                  mock.patch.object(cp, "get_replan_required", return_value=[]),                  mock.patch.object(ui, "_load_burnstate_safe", return_value=bs_u11):
                self.assertEqual(ui._select_post_burn_diag_snapshot(st_u11), "")
            # Positive control: once card cA last_burn_by_card matches boot-a-p1, record is accepted
            bs_u11_ok = dict(bs_u11)
            bs_u11_ok["last_burn_by_card"] = dict(bs_u11["last_burn_by_card"])
            bs_u11_ok["last_burn_by_card"]["cA"] = {"boot_id": "boot-a-p1", "plan_sha256": "a" * 64, "ts": "2026-12-18T11:59:00Z"}
            with mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "get_suspect", return_value=None),                  mock.patch.object(cp, "get_replan_required", return_value=[]),                  mock.patch.object(ui, "_load_burnstate_safe", return_value=bs_u11_ok):
                self.assertEqual(ui._select_post_burn_diag_snapshot(st_u11), str(snap_u11))

            # 5. _extract_card_binding_maps synced_top guards:
            #    (a) mismatched sync_at must NOT fold top-level last_verified_* into lv_map
            #    (b) missing sync_at when raw last_verified_by_card exists must NOT fold into lv_map
            base_s = {
                "last_verified_card": "cA",
                "last_verified_at": "2026-12-18T12:00:00Z",
                "last_verified_burn_boot_id": "boot-foreign",
                "last_verified_plan_sha256": "f" * 64,
                "last_verified_after_boot_id": "boot-foreign-cold",
                "last_verified_by_card": {
                    "cA": {
                        "at": "2026-12-18T10:00:00Z",
                        "burn_boot_id": "boot-orig",
                        "plan_sha256": "1" * 64,
                        "after_boot_id": "boot-orig-cold",
                    }
                },
            }
            d_s1 = dict(base_s, last_verified_sync_at="2026-12-18T10:00:00Z")
            d_s1["writer_stamp"] = cp._compute_writer_stamp(d_s1)
            _lb1, lv1, u1 = cp._extract_card_binding_maps(d_s1)
            self.assertEqual(lv1["cA"]["burn_boot_id"], "boot-orig")
            self.assertEqual(u1, "2026-12-18T12:00:00Z")

            d_s3 = dict(base_s)  # no last_verified_sync_at, but has_raw_lv is True
            d_s3["writer_stamp"] = cp._compute_writer_stamp(d_s3)
            _lb3, lv3, u3 = cp._extract_card_binding_maps(d_s3)
            self.assertEqual(lv3["cA"]["burn_boot_id"], "boot-orig")
            self.assertEqual(u3, "2026-12-18T12:00:00Z")

            # 6. CLI not-owed verify --capture uses cycled_boot_id, NEVER stale armed_boot_id
            plan_c4 = self.root / "plan_c4.json"
            snap_c4 = self.root / "snap_c4.json"
            after_c4 = self.root / "after_c4.json"
            plan_c4.write_text(json.dumps({"groups": ["compute"], "records": []}), encoding="utf-8")
            snap_c4.write_text(json.dumps({"regs": {"DSOV": 1}}), encoding="utf-8")
            after_c4.write_text(json.dumps({"regs": {"DSOV": 1}}), encoding="utf-8")
            bs_c4_data = {
                "armed_boot_id": "boot-stale-armed-c4",
                "cycled_boot_id": "boot-real-cycled-c4",
                "burnstate_format": 2, "verify_required_list": [],
            }
            bs_c4_data["writer_stamp"] = cp._compute_writer_stamp(bs_c4_data)
            captured_after_bids: list[str] = []

            def _rec_clear(*args, **kwargs):
                captured_after_bids.append(str(kwargs.get("after_boot_id") or ""))
                return False

            a_c4 = argparse.Namespace(
                profile="default", card="cA", plan=str(plan_c4), snapshot=str(snap_c4),
                after=str(after_c4), out="", outdir="", capture=True, bdf="", ext=False,
                allow_group=[], media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None,
                media_sweep="",
            )
            with mock.patch.object(cb, "verify_core_pin", return_value=True),                  mock.patch.object(cp, "check_unidentified_owed_records", return_value=(True, "")),                  mock.patch.object(cp, "check_no_extended_state", return_value=(True, "")),                  mock.patch.object(cimp_mod, "ensure_session_ssh_password", lambda *a, **k: None),                  mock.patch.object(cp, "capture_cold_snapshot", return_value=str(after_c4)),                  mock.patch.object(cb.vb, "cmd_verify", return_value=0),                  mock.patch.object(cb.fc, "load_plan", return_value={"groups": ["compute"], "records": []}),                  mock.patch.object(cb.fc, "load_snapshot", return_value={"regs": {"DSOV": 1}}),                  mock.patch.object(cp, "run_fuseplan_export", return_value=("noop", b"", "")),                  mock.patch.object(cp, "get_verify_required", return_value=None),                  mock.patch.object(cp, "load_burnstate", return_value=bs_c4_data),                  mock.patch.object(cp, "clear_verify_required", side_effect=_rec_clear):
                rc_c4 = cb.cmd_verify(cimp_mod, a_c4)
            self.assertEqual(rc_c4, 0)
            self.assertEqual(captured_after_bids, ["boot-real-cycled-c4"])

            # 7. Per-card monotonic verify floors (both owed and not-owed) honor top-level lva and own lv at
            def _fresh_fl_env(tag: str) -> tuple[dict, str]:
                cfg_f = self.root / f"cfg_floor_{tag}" / "config.json"
                cfg_f.parent.mkdir(parents=True, exist_ok=True)
                cfg_f.write_text(json.dumps({
                    "profiles": {
                        "default": {"bench_id": f"bench-fl-{tag}", "bench_id_anchored": 1, "bench_mac": "00:00:5e:00:53:08"}
                    }
                }), encoding="utf-8")
                os.environ["CIMP_CONFIG"] = str(cfg_f)
                e_f, _, _ = cimp_mod.resolve("default")
                return e_f, cp.burnstate_path(cimp_mod, "default")

            # (a) Owed verify on cA with future own last_verified_by_card[cA].at -> bumped strictly after it
            eff_fl1, bs_fl1 = _fresh_fl_env("a")
            d_fl_owed = {
                "burnstate_format": 2, "verify_required_list": [{
                    "rc": 0, "card": "cA", "burn_boot_id": "boot-fl-1",
                    "plan_sha256": "a" * 64, "snapshot_sha256": "b" * 64,
                }],
                "last_verified_card": "cA",
                "last_verified_at": "2095-01-01T00:00:00Z",
                "last_verified_sync_at": "2095-01-01T00:00:00Z",
                "last_verified_by_card": {
                    "cA": {"at": "2096-01-01T00:00:00Z", "burn_boot_id": "boot-fl-0", "plan_sha256": "0" * 64, "after_boot_id": "boot-fl-c0"}
                },
            }
            d_fl_owed["writer_stamp"] = cp._compute_writer_stamp(d_fl_owed)
            Path(bs_fl1).parent.mkdir(parents=True, exist_ok=True)
            Path(bs_fl1).write_text(json.dumps(d_fl_owed), encoding="utf-8")
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "default", "cA", 0, plan_sha256="a" * 64, snapshot_sha256="b" * 64,
                after_boot_id="boot-fl-c1", cfg=eff_fl1,
            ))
            bs_fl_post = cp.load_burnstate(cimp_mod, "default", "cA", cfg=eff_fl1)
            self.assertTrue(cp._ts_after(bs_fl_post["last_verified_by_card"]["cA"]["at"], "2096-01-01T00:00:00Z"))

            # (b) Owed verify on cA when ONLY top-level last_verified_at is in the future (2097)
            eff_fl2, bs_fl2 = _fresh_fl_env("b")
            d_fl_top = {
                "burnstate_format": 2, "verify_required_list": [{
                    "rc": 0, "card": "cA", "burn_boot_id": "boot-fl-2",
                    "plan_sha256": "c" * 64, "snapshot_sha256": "d" * 64,
                }],
                "last_verified_card": "cA",
                "last_verified_at": "2097-01-01T00:00:00Z",
                "last_verified_sync_at": "2097-01-01T00:00:00Z",
                "last_verified_by_card": {
                    "cA": {"at": "2026-12-18T10:00:00Z", "burn_boot_id": "boot-fl-1", "plan_sha256": "a" * 64, "after_boot_id": "boot-fl-c1"}
                },
            }
            d_fl_top["writer_stamp"] = cp._compute_writer_stamp(d_fl_top)
            Path(bs_fl2).parent.mkdir(parents=True, exist_ok=True)
            Path(bs_fl2).write_text(json.dumps(d_fl_top), encoding="utf-8")
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "default", "cA", 0, plan_sha256="c" * 64, snapshot_sha256="d" * 64,
                after_boot_id="boot-fl-c2", cfg=eff_fl2,
            ))
            bs_fl_post2 = cp.load_burnstate(cimp_mod, "default", "cA", cfg=eff_fl2)
            self.assertTrue(cp._ts_after(bs_fl_post2["last_verified_by_card"]["cA"]["at"], "2097-01-01T00:00:00Z"))

            # (c) Not-owed verify on cA honors both own lv at (2098-06) and top-level last_verified_at (2098-09)
            eff_fl3, bs_fl3 = _fresh_fl_env("c")
            d_fl_nv1 = {
                "burnstate_format": 2, "verify_required_list": [],
                "cycled_boot_id": "boot-fl-c2",
                "last_verified_card": "cA",
                "last_verified_at": "2026-12-18T10:00:00Z",
                "last_verified_sync_at": "2026-12-18T10:00:00Z",
                "last_verified_by_card": {
                    "cA": {"at": "2098-06-01T00:00:00Z", "burn_boot_id": "boot-fl-2", "plan_sha256": "c" * 64, "after_boot_id": ""}
                },
            }
            d_fl_nv1["writer_stamp"] = cp._compute_writer_stamp(d_fl_nv1)
            Path(bs_fl3).parent.mkdir(parents=True, exist_ok=True)
            Path(bs_fl3).write_text(json.dumps(d_fl_nv1), encoding="utf-8")
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "default", "cA", 0, plan_sha256="c" * 64, snapshot_sha256="d" * 64,
                after_boot_id="boot-fl-c3", cfg=eff_fl3,
            ))
            bs_fl_post3 = cp.load_burnstate(cimp_mod, "default", "cA", cfg=eff_fl3)
            self.assertTrue(cp._ts_after(bs_fl_post3["last_verified_by_card"]["cA"]["at"], "2098-06-01T00:00:00Z"))

            eff_fl4, bs_fl4 = _fresh_fl_env("d")
            d_fl_nv2 = {
                "burnstate_format": 2, "verify_required_list": [],
                "cycled_boot_id": "boot-fl-c2",
                "last_verified_card": "cA",
                "last_verified_at": "2098-09-01T00:00:00Z",
                "last_verified_sync_at": "2098-09-01T00:00:00Z",
                "last_verified_by_card": {
                    "cA": {"at": "2026-12-18T10:00:00Z", "burn_boot_id": "boot-fl-2", "plan_sha256": "c" * 64, "after_boot_id": ""}
                },
            }
            d_fl_nv2["writer_stamp"] = cp._compute_writer_stamp(d_fl_nv2)
            Path(bs_fl4).parent.mkdir(parents=True, exist_ok=True)
            Path(bs_fl4).write_text(json.dumps(d_fl_nv2), encoding="utf-8")
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "default", "cA", 0, plan_sha256="c" * 64, snapshot_sha256="d" * 64,
                after_boot_id="boot-fl-c4", cfg=eff_fl4,
            ))
            bs_fl_post4 = cp.load_burnstate(cimp_mod, "default", "cA", cfg=eff_fl4)
            self.assertTrue(cp._ts_after(bs_fl_post4["last_verified_by_card"]["cA"]["at"], "2098-09-01T00:00:00Z"))

            # 8. CIMP_CONFIG_DIR under special CIMP_CONFIG=/dev/null routes both CLI and TUI verified record paths
            custom_dir = self.root / "custom_cfg_dir_c06"
            os.environ["CIMP_CONFIG"] = "/dev/null"
            os.environ["CIMP_CONFIG_DIR"] = str(custom_dir)
            self.assertTrue(cb._diag_verified_snap_meta_path_cli("default", "cA").startswith(str(custom_dir)))
            self.assertEqual(ui._diag_config_root(), str(custom_dir))
        finally:
            if old_cfg is None:
                os.environ.pop("CIMP_CONFIG", None)
            else:
                os.environ["CIMP_CONFIG"] = old_cfg
            if old_cfg_dir is None:
                os.environ.pop("CIMP_CONFIG_DIR", None)
            else:
                os.environ["CIMP_CONFIG_DIR"] = old_cfg_dir

if __name__ == "__main__":
    unittest.main()
