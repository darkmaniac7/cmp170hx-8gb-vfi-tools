#!/usr/bin/env python3
"""Offline execution & integration tests for GA100 media/ECC verifier, Stage 7 UI,
bootrun NOCYCLE=auto probe, adaptive_shots stall/boot-budget guards, and goldilocks_hunt."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import ast
import base64
import ctypes
import curses
import io
import json
import os
from pathlib import Path
import random
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
CIMP = TOOLS / "cimp"
BURN = TOOLS / "burn"
HUNTER = TOOLS / "hunter"
RUNNER = TOOLS / "runner"
for _p in (TOOLS, CIMP, BURN, HUNTER):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import cimp  # noqa: E402
import cimp_a100 as ca  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_media as cm  # noqa: E402
import cimp_plan as cp  # noqa: E402
import cimp_ui as ui  # noqa: E402
import goldilocks_hunt as gh  # noqa: E402
import vfi_burn as vb  # noqa: E402


def _good_report(
    *,
    bdf: str = "0000:0c:00.0",
    did: str = "0x20c2",
    include_ecc: bool = True,
    ecc_current: str = "Enabled",
) -> dict:
    rep = {
        "ok": True,
        "driver_not_loaded": False,
        "groups_requested": ["nvdec", "nvjpg_ofa"] + (["ecc"] if include_ecc else []),
        "gpu": {
            "index": 0,
            "uuid": "GPU-11111111-2222-3333-4444-555555555555",
            "bdf": bdf,
            "bdf_raw": bdf,
            "cuda_bdf": bdf,
            "name": "NVIDIA CMP 170HX",
            "pci_device_id": did,
            "pci_sub_device_id": "0x1585",
            "vbios": "92.00.62.00.01",
            "memory_mib": 81920,
            "temp_pre_c": 38,
            "ecc_current": ecc_current,
        },
        "dmesg_ok": True,
        "pre_xid_count": 0,
        "new_xid_count": 0,
        "new_xids": [],
        "nvdec": {
            "ok": True,
            "cuvid_loaded": True,
            "h264_supported": True,
            "num_nvdecs": 5,
            "caps": {"H264": {"rc": 0, "supported": True, "num_nvdecs": 5, "max_width": 4096, "max_height": 4096}},
            "decodes": [
                {"codec": "h264", "rc": 0, "frames_expected": 60, "frames_decoded": 60, "bit_exact": True, "stderr": ""},
                {"codec": "hevc", "rc": 0, "frames_expected": 60, "frames_decoded": 60, "bit_exact": True, "stderr": ""},
            ],
            "concurrent": {"ok": True, "total": 5, "passed": 5, "frames_decoded": 1200, "elapsed_s": 1.42, "errors": []},
            "bar0": {"sampled": True, "active_engines": 5, "engines": {}},
            "errors": [],
        },
        "nvjpg": {
            "ok": True,
            "lib_loaded": True,
            "lib_name": "libnvjpeg.so.12",
            "hw_backend_ok": True,
            "hw_backend_rc": 0,
            "cases": [
                {"name": "embedded_64x64_420", "width": 64, "height": 64, "iters": 20, "max_diff": 0, "mae": 0.0, "non_flat": True, "ok": True},
                {"name": "synth_640x360_420", "width": 640, "height": 360, "iters": 20, "max_diff": 1, "mae": 0.02, "non_flat": True, "ok": True},
            ],
            "errors": [],
        },
        "ofa": {
            "ok": True,
            "skipped": False,
            "lib_loaded": True,
            "api_version": "2.0",
            "cases": [
                {"shift": [6, 4], "iters": 10, "median": [6.0, 4.0], "err_px": 0.03, "ok": True},
                {"shift": [0, 0], "iters": 5, "median": [0.0, 0.0], "err_px": 0.0, "ok": True},
            ],
            "errors": [],
        },
        "post_health": {
            "ok": True,
            "bdf": bdf,
            "temp_post_c": 42,
            "ecc_current": ecc_current,
            "ecc_uncorr_dram_post": "0",
            "ecc_uncorr_sram_post": "0",
            "remapped_fail_post": "No",
        },
        "errors": [],
    }
    if include_ecc:
        rep["ecc"] = {
            "ok": True,
            "ecc_pre_ok": True,
            "ecc_post_ok": True,
            "ecc_current": ecc_current,
            "ecc_post_current": ecc_current,
            "ecc_pending": ecc_current,
            "allow_ecc_disabled": False,
            "bar0_hw_ecc": {
                "sampled": True,
                "feature_readout": "0xec8ff233" if str(ecc_current).strip().lower() == "enabled" else "0xec8ef233",
                "ecc_dram_enabled": (str(ecc_current).strip().lower() == "enabled"),
                "fbpa_ecc_ctrl": "0x00000041" if str(ecc_current).strip().lower() == "enabled" else "0x00000040",
                "fbpa_master_en": (str(ecc_current).strip().lower() == "enabled"),
                "fbpa_live_count": 20,
                "fbpa_enabled_count": 20 if str(ecc_current).strip().lower() == "enabled" else 0,
                "fbpa_disabled_units": [] if str(ecc_current).strip().lower() == "enabled" else list(range(20)),
                "hw_ecc_active": (str(ecc_current).strip().lower() == "enabled"),
                "reason": "",
            },
            "pre": {
                "ecc_current": ecc_current, "ecc_pending": ecc_current,
                "uncorr_dram": "0", "uncorr_sram": "0", "corr_dram": "0", "corr_sram": "0",
                "remapped_uncorr": "0", "remapped_corr": "0", "remapped_fail": "No",
            },
            "post": {
                "ecc_current": ecc_current, "ecc_pending": ecc_current,
                "uncorr_dram": "0", "uncorr_sram": "0", "corr_dram": "0", "corr_sram": "0",
                "remapped_uncorr": "0", "remapped_corr": "0", "remapped_fail": "No",
            },
            "sweep": {
                "gib_per_pattern": 75,
                "patterns": 4,
                "total_gib": 300,
                "elapsed_s": 0.42,
                "bandwidth_gibs": 1428.6,
                "verify_slices": 12,
                "verify_mismatches": 0,
            },
            "errors": [],
        }
    return rep


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)


def _make_bar0_file(path: Path, regs: dict[int, int], size: int = 0x1000000) -> None:
    with open(path, "wb") as fh:
        fh.truncate(size)
        for off, val in regs.items():
            fh.seek(off)
            fh.write(struct.pack("<I", val & 0xFFFFFFFF))


class _ScriptedScr:
    def __init__(self, keys: list[int], h: int = 36, w: int = 120):
        self._keys = list(keys)
        self.h = h
        self.w = w
        self.lines: list[str] = []

    def getmaxyx(self):
        return (self.h, self.w)

    def keypad(self, _flag):
        pass

    def timeout(self, _ms):
        pass

    def erase(self):
        self.lines = []

    def refresh(self):
        pass

    def addnstr(self, _y, _x, s, n, _attr=0):
        self.lines.append(str(s)[:n])

    def getch(self):
        return self._keys.pop(0) if self._keys else ord("q")


class TestTempDriverWrapperExecution(unittest.TestCase):
    """Execute TEMP_DRIVER_WRAPPER_SH under bash with mocked PATH commands and fake sysfs."""

    def _run_wrapper(
        self,
        td: Path,
        *,
        bdf: str = "0000:0c:00.0",
        did: str = "0x20c2",
        groups: str = "nvdec,nvjpg_ofa,ecc",
        preloaded_mods: str = "",
        proc_modules_override: str | None = None,
        orig_override: str = "",
        clear_override_on_insmod: bool = False,
        preflight_crash: bool = False,
        signal_on_sleep: str = "",
        xid_on_insmod: str = "",
        xid_on_rmmod: str = "",
        dmesg_fail_pre: bool = False,
        delete_prexid_on_probe: bool = False,
        dsov: int = 1,
        en_sw: int = 0,
        die_stage_dir: str = "",
        die_ref_sha: str = "",
        die_expect_id: str = "",
        die_tool_shas: str = "",
        use_real_flock: bool = False,
    ) -> tuple[subprocess.CompletedProcess, dict]:
        sysfs = td / "sysfs" / "bus" / "pci"
        dev = sysfs / "devices" / bdf
        stub_drv = sysfs / "drivers" / "pci-stub"
        nv_drv = sysfs / "drivers" / "nvidia"
        dev.mkdir(parents=True)
        stub_drv.mkdir(parents=True)
        nv_drv.mkdir(parents=True)
        (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev / "device").write_text(did + "\n", encoding="utf-8")
        (dev / "driver_override").write_text(orig_override, encoding="utf-8")
        _make_bar0_file(dev / "resource0", {0x820084: dsov, 0x820040: en_sw})
        os.symlink("../../drivers/pci-stub", dev / "driver")
        (stub_drv / bdf).write_text("", encoding="utf-8")
        (stub_drv / "unbind").write_text("", encoding="utf-8")
        (nv_drv / "unbind").write_text("", encoding="utf-8")
        (sysfs / "drivers_probe").write_text("", encoding="utf-8")

        drv_dir = td / "mods"
        drv_dir.mkdir()
        (drv_dir / "nvidia.ko").write_bytes(b"ELF")
        (drv_dir / "nvidia-uvm.ko").write_bytes(b"ELF")

        state_dir = td / "state"
        state_dir.mkdir()
        mods_file = state_dir / "lsmod.txt"
        mods_file.write_text(preloaded_mods, encoding="utf-8")
        dmesg_file = state_dir / "dmesg.txt"
        dmesg_file.write_text("2026-12-03T00:00:00,000000+00:00 kernel: boot clean\n", encoding="utf-8")
        events_file = state_dir / "events.log"
        events_file.write_text("", encoding="utf-8")
        probe_args_file = state_dir / "probe_args.json"

        fake_bin = td / "bin"
        fake_bin.mkdir()

        if not use_real_flock:
            _write_exec(fake_bin / "flock", "#!/bin/bash\necho \"flock $*\" >> \"$MOCK_EVENTS\"\nexit 0\n")
        _write_exec(
            fake_bin / "lsmod",
            "#!/bin/bash\n"
            "echo 'Module Size Used by'\n"
            "cat \"$MOCK_MODS\"\n",
        )
        _write_exec(
            fake_bin / "modprobe",
            "#!/bin/bash\n"
            "echo \"modprobe $*\" >> \"$MOCK_EVENTS\"\n"
            "if [ \"$1\" = \"pci-stub\" ]; then\n"
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "fi\n"
            "exit 0\n",
        )
        _write_exec(
            fake_bin / "insmod",
            "#!/bin/bash\n"
            "echo \"insmod $*\" >> \"$MOCK_EVENTS\"\n"
            "base=$(basename \"$1\")\n"
            "if [ \"$base\" = \"nvidia.ko\" ]; then\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "  if [ \"$MOCK_CLEAR_OV\" = \"1\" ]; then echo \"\" > \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver_override\"; fi\n"
            "  if [ -n \"$MOCK_XID_INSMOD\" ]; then echo \"$MOCK_XID_INSMOD\" >> \"$MOCK_DMESG\"; fi\n"
            "elif [ \"$base\" = \"nvidia-uvm.ko\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\n"
            "exit 0\n",
        )
        _write_exec(
            fake_bin / "rmmod",
            "#!/bin/bash\n"
            "echo \"rmmod $*\" >> \"$MOCK_EVENTS\"\n"
            "grep -vxE \"^$1 .*\" \"$MOCK_MODS\" > \"$MOCK_MODS.tmp\" || true\n"
            "mv \"$MOCK_MODS.tmp\" \"$MOCK_MODS\"\n"
            "if [ \"$1\" = \"nvidia\" ]; then\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\" \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  if [ -n \"$MOCK_XID_RMMOD\" ]; then echo \"$MOCK_XID_RMMOD\" >> \"$MOCK_DMESG\"; fi\n"
            "fi\n"
            "exit 0\n",
        )
        _write_exec(
            fake_bin / "dmesg",
            "#!/bin/bash\n"
            "if [ \"$MOCK_DMESG_FAIL\" = \"1\" ]; then exit 1; fi\n"
            "cat \"$MOCK_DMESG\"\n",
        )
        _write_exec(fake_bin / "lspci", "#!/bin/bash\necho 'Region 1: Memory at 1000000000 [size=128G]'\n")
        _write_exec(
            fake_bin / "sleep",
            "#!/bin/bash\n"
            "echo \"sleep $*\" >> \"$MOCK_EVENTS\"\n"
            "if [ -n \"$MOCK_SIGNAL_ON_SLEEP\" ]; then\n"
            "  kill -s \"$MOCK_SIGNAL_ON_SLEEP\" \"$PPID\"\n"
            "  /bin/sleep 2\n"
            "fi\n"
            "exit 0\n",
        )
        _write_exec(
            fake_bin / "python3",
            "#!/bin/bash\n"
            "if [ \"$MOCK_PREFLIGHT_CRASH\" = \"1\" ] && [ \"$1\" = \"-\" ] && [ \"$2\" = \"$MOCK_BDF\" ]; then\n"
            "  exit 1\n"
            "fi\n"
            "exec %r \"$@\"\n" % sys.executable,
        )

        dummy_probe = textwrap.dedent(
            """
            import glob, json, os, sys
            if os.environ.get("MOCK_DEL_PREXID") == "1":
                for pf in glob.glob("/tmp/cimp-media-prexid.*"):
                    try:
                        os.unlink(pf)
                    except OSError:
                        pass
            with open(os.environ["MOCK_PROBE_ARGS"], "w", encoding="utf-8") as fh:
                json.dump(sys.argv[1:], fh)
            print("__CIMP_MEDIA_PROBE_JSON__:" + json.dumps({"ok": True, "groups_seen": sys.argv[1]}))
            """
        ).strip()
        probe_b64 = base64.b64encode(dummy_probe.encode("utf-8")).decode("ascii")

        env = dict(os.environ)
        env.update({
            "PATH": "%s:%s" % (fake_bin, os.environ.get("PATH", "/usr/bin:/bin")),
            "CIMP_MEDIA_SYSFS_PCI": str(sysfs),
            "CIMP_MEDIA_PROC_MODULES": str(mods_file) if proc_modules_override is None else proc_modules_override,
            "VFI_PICO_LOCK": str(td / "pico.lock"),
            "MOCK_BDF": bdf,
            "MOCK_MODS": str(mods_file),
            "MOCK_DMESG": str(dmesg_file),
            "MOCK_EVENTS": str(events_file),
            "MOCK_PROBE_ARGS": str(probe_args_file),
            "MOCK_PREFLIGHT_CRASH": "1" if preflight_crash else "0",
            "MOCK_SIGNAL_ON_SLEEP": signal_on_sleep,
            "MOCK_XID_INSMOD": xid_on_insmod,
            "MOCK_XID_RMMOD": xid_on_rmmod,
            "MOCK_CLEAR_OV": "1" if clear_override_on_insmod else "0",
            "MOCK_DMESG_FAIL": "1" if dmesg_fail_pre else "0",
            "MOCK_DEL_PREXID": "1" if delete_prexid_on_probe else "0",
        })
        cmd = [
            "bash", "-s", "--",
            bdf, str(drv_dir), groups, "5", "2.00", "0", "1", "2", "0", "h264,hevc",
            cm.EMBEDDED_TEST_JPEG_B64, probe_b64,
        ]
        if die_stage_dir:
            cmd.extend([die_stage_dir, die_ref_sha, die_expect_id, sys.executable, die_tool_shas])
        def _reset_sig():
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            signal.signal(signal.SIGQUIT, signal.SIG_DFL)
        proc = subprocess.run(
            cmd, input=cm.TEMP_DRIVER_WRAPPER_SH, env=env, capture_output=True, text=True, timeout=30,
            preexec_fn=_reset_sig,
        )
        info = {
            "events": events_file.read_text(encoding="utf-8").splitlines(),
            "unbind_stub": (stub_drv / "unbind").read_text(encoding="utf-8").strip(),
            "drivers_probe": (sysfs / "drivers_probe").read_text(encoding="utf-8").strip(),
            "driver_override": (dev / "driver_override").read_text(encoding="utf-8").strip(),
            "probe_args": json.loads(probe_args_file.read_text(encoding="utf-8")) if probe_args_file.exists() else None,
            "probe_json": cm._extract_sentinel_json(proc.stdout, cm.PROBE_SENTINEL),
            "restore_json": cm._extract_sentinel_json(proc.stdout, cm.RESTORE_SENTINEL),
            "restore_count": proc.stdout.count(cm.RESTORE_SENTINEL),
        }
        return proc, info

    def test_wrapper_passes_test_groups_intact_and_restores_stub(self):
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_wrapper(Path(td), groups="nvdec,nvjpg_ofa,ecc")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIsNotNone(info["probe_args"])
            self.assertEqual(info["probe_args"][0], "nvdec,nvjpg_ofa,ecc")
            self.assertEqual(info["probe_json"]["groups_seen"], "nvdec,nvjpg_ofa,ecc")
            self.assertEqual(info["restore_count"], 1)
            self.assertTrue(info["restore_json"]["driver_restored"], info["restore_json"])
            self.assertTrue(info["restore_json"]["outer_dmesg_ok"])
            self.assertEqual(info["restore_json"]["outer_new_xid_count"], 0)
            self.assertEqual(info["drivers_probe"], "0000:0c:00.0")
            rmmods = [e for e in info["events"] if e.startswith("rmmod ")]
            self.assertEqual(rmmods, ["rmmod nvidia_uvm", "rmmod nvidia"])
            # The ECC helper module load goes through PATH (the fake modprobe), never an absolute path.
            self.assertIn("modprobe ecc", info["events"])

    def test_kernel_module_tools_are_called_by_name_so_tests_can_stub_them(self):
        """An absolute /sbin/modprobe, /usr/sbin/rmmod or kmod path would bypass every PATH stub in the tests
        and reach the host's real kernel module tools."""
        import re
        abs_kmod = re.compile(r"(?<![\w.-])/(?:usr/)?s?bin/(?:modprobe|insmod|rmmod|kmod)\b")
        srcs = [
            TOOLS / "cimp" / "cimp_media.py", TOOLS / "cimp" / "cimp_mem.py", TOOLS / "cimp" / "cimp_a100.py",
            TOOLS / "mem" / "mem_runner.py", TOOLS / "ten_gb" / "rir.py", TOOLS / "ten_gb" / "bar0.py",
        ]
        hits = []
        for src in srcs:
            for n, line in enumerate(src.read_text(encoding="utf-8").splitlines(), 1):
                if abs_kmod.search(line):
                    hits.append("%s:%d: %s" % (src.relative_to(REPO), n, line.strip()))
        self.assertEqual(hits, [])
        self.assertIn("modprobe ecc 2>/dev/null || true", cm.TEMP_DRIVER_WRAPPER_SH)

    def test_wrapper_crashed_python_preflight_exits_nonzero_before_unbind_insmod(self):
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_wrapper(Path(td), preflight_crash=True)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(info["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info["events"]), info["events"])
            self.assertIsNone(info["probe_args"])
            self.assertIsNotNone(info["probe_json"])
            self.assertTrue(info["probe_json"]["driver_not_loaded"])

    def test_wrapper_preexisting_nvidia_in_lsmod_exits_nonzero_before_unbind_insmod(self):
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_wrapper(Path(td), preloaded_mods="nvidia 9999 1\n")
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(info["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info["events"]), info["events"])
            self.assertIsNone(info["probe_args"])
            self.assertTrue(info["probe_json"]["driver_not_loaded"])

    def test_wrapper_sigterm_and_sigint_restore_once_without_invoking_probe(self):
        for sig_name, want_rc in (("TERM", 143), ("INT", 130)):
            with self.subTest(sig=sig_name):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_wrapper(Path(td), signal_on_sleep=sig_name)
                    self.assertEqual(proc.returncode, want_rc, proc.stdout + proc.stderr)
                    self.assertEqual(info["restore_count"], 1, proc.stdout)
                    self.assertIsNone(info["probe_args"], "probe must not run after signal")
                    self.assertTrue(info["restore_json"]["driver_restored"], info["restore_json"])
                    rmmods = [e for e in info["events"] if e.startswith("rmmod ")]
                    self.assertEqual(rmmods, ["rmmod nvidia_uvm", "rmmod nvidia"])

        # P2 #1: SIGTERM with orig_override="pci-stub" cleared mid-load still cleans up modules and restores driver_override
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            proc_c, info_c = self._run_wrapper(
                tdp, orig_override="pci-stub\n", clear_override_on_insmod=True, signal_on_sleep="TERM",
            )
            self.assertEqual(proc_c.returncode, 143, proc_c.stdout + proc_c.stderr)
            self.assertEqual(info_c["restore_count"], 1)
            self.assertTrue(info_c["restore_json"]["driver_restored"], info_c["restore_json"])
            self.assertEqual(info_c["driver_override"], "pci-stub")
            self.assertEqual(info_c["restore_json"]["driver_override"], "pci-stub")

    def test_wrapper_outer_dmesg_xid_during_load_or_restore_fails_closed(self):
        xid_line = "2026-12-03T00:01:00,000000+00:00 kernel: NVRM: Xid (PCI:0000:0c:00): 79, GPU has fallen off the bus."
        for phase, kw in (("load", {"xid_on_insmod": xid_line}), ("restore", {"xid_on_rmmod": xid_line})):
            with self.subTest(phase=phase):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_wrapper(Path(td), **kw)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    rest = info["restore_json"]
                    self.assertTrue(rest["outer_dmesg_ok"])
                    self.assertEqual(rest["outer_new_xid_count"], 1)
                    rep = _good_report(include_ecc=False)
                    rep.update({
                        "driver_restored": rest["driver_restored"],
                        "outer_dmesg_ok": rest["outer_dmesg_ok"],
                        "outer_new_xid_count": rest["outer_new_xid_count"],
                        "outer_new_xids": rest["outer_new_xids"],
                    })
                    ok, errs = cm.evaluate_media_test_report(rep, ["nvdec"], temp_driver_used=True)
                    self.assertFalse(ok)
                    self.assertTrue(any("outer_new_xid_count" in e for e in errs), errs)

    def test_wrapper_preserves_and_verifies_driver_override_and_fails_on_unreadable_proc_modules(self):
        # P2 #1: preserve exact driver_override="pci-stub" even if cleared mid-load
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_wrapper(
                Path(td), orig_override="pci-stub\n", clear_override_on_insmod=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(info["driver_override"], "pci-stub")
            self.assertTrue(info["restore_json"]["driver_restored"], info["restore_json"])
            self.assertEqual(info["restore_json"]["driver_override"], "pci-stub")
            self.assertEqual(info["restore_json"]["expected_driver_override"], "pci-stub")

        # P2 #1: "(null)" normalized cleanly to empty string on restore
        with tempfile.TemporaryDirectory() as td:
            proc_n, info_n = self._run_wrapper(Path(td), orig_override="(null)\n")
            self.assertEqual(proc_n.returncode, 0, proc_n.stdout + proc_n.stderr)
            self.assertTrue(info_n["restore_json"]["driver_restored"], info_n["restore_json"])
            self.assertEqual(info_n["restore_json"]["driver_override"], "")
            self.assertEqual(info_n["restore_json"]["expected_driver_override"], "")

        # P2 #1: unreadable /proc/modules refuses BEFORE mutating sysfs or loading driver
        with tempfile.TemporaryDirectory() as td:
            proc_u, info_u = self._run_wrapper(
                Path(td), proc_modules_override=str(Path(td) / "nonexistent-proc-modules"),
            )
            self.assertNotEqual(proc_u.returncode, 0, proc_u.stdout + proc_u.stderr)
            self.assertEqual(info_u["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info_u["events"]), info_u["events"])
            self.assertTrue(info_u["probe_json"]["driver_not_loaded"])

    def test_wrapper_outer_dmesg_baseline_failure_and_deleted_baseline_fail_closed(self):
        # P2 #2: dmesg baseline failure BEFORE driver load aborts without mutating drivers
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_wrapper(Path(td), dmesg_fail_pre=True)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(info["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info["events"]), info["events"])
            self.assertTrue(info["probe_json"]["driver_not_loaded"])
            self.assertFalse(info["restore_json"]["outer_dmesg_ok"])

        # P2 #2: deleted baseline file before restore MUST emit outer_dmesg_ok=False (never treat missing as empty!)
        with tempfile.TemporaryDirectory() as td:
            proc2, info2 = self._run_wrapper(Path(td), delete_prexid_on_probe=True)
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            rest2 = info2["restore_json"]
            self.assertFalse(rest2["outer_dmesg_ok"], rest2)
            self.assertIsNone(rest2["outer_new_xid_count"])
            rep = _good_report(include_ecc=False)
            rep.update({
                "driver_restored": rest2["driver_restored"],
                "outer_dmesg_ok": rest2["outer_dmesg_ok"],
                "outer_new_xid_count": rest2["outer_new_xid_count"],
            })
            ok, errs = cm.evaluate_media_test_report(rep, ["nvdec"], temp_driver_used=True)
            self.assertFalse(ok)
            self.assertTrue(any("outer_dmesg_ok" in e for e in errs), errs)

    def test_wrapper_live_die_check_runs_under_pico_lock_and_fails_on_mismatch_or_missing_cardlock(self):
        # P1 #6: live vfi_snap.py die check runs INSIDE TEMP_DRIVER_WRAPPER_SH under real flock BEFORE unbind/insmod
        import hashlib as _hashlib

        def _make_stage(tdp: Path, *, match: bool = True, include_cardlock: bool = True):
            stage = tdp / "die_stage"
            stage.mkdir(mode=0o700)
            rows = [0] * 512
            rows[8] = 0x11223344
            rows[9] = 0x55667788
            ref_bytes = (json.dumps({"rows": rows, "rows_match": True}) + "\n").encode("utf-8")
            (stage / "ref_snapshot.json").write_bytes(ref_bytes)
            ref_sha = _hashlib.sha256(ref_bytes).hexdigest()
            die_mat = ",".join("%08x" % rows[r] for r in range(8, 16)).encode("utf-8")
            die_sha = _hashlib.sha256(die_mat).hexdigest()[:16]
            (stage / "vfi_common.py").write_text("TAG = 'ok'\n", encoding="utf-8")
            if include_cardlock:
                (stage / "cardlock.py").write_text("LOCK_PATH = '/tmp/unused'\n", encoding="utf-8")
            snap_code = textwrap.dedent(
                """
                import fcntl, os, sys
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                import cardlock, vfi_common
                lock_p = os.environ["VFI_PICO_LOCK"]
                fd = os.open(lock_p, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        print("ERROR: pico lock was NOT held during vfi_snap.py!")
                        sys.exit(9)
                    except BlockingIOError:
                        pass
                finally:
                    os.close(fd)
                with open(os.environ["MOCK_EVENTS"], "a", encoding="utf-8") as ef:
                    ef.write("VFI_SNAP_UNDER_LOCK\\n")
                if %s:
                    print("  die ID (fuse rows 8-15): match")
                    sys.exit(0)
                print("  die ID (fuse rows 8-15): MISMATCH rows [8]")
                sys.exit(5)
                """
            ).strip() % ("True" if match else "False")
            (stage / "vfi_snap.py").write_text(snap_code + "\n", encoding="utf-8")
            shas = {}
            for fn in ("vfi_snap.py", "vfi_common.py", "cardlock.py"):
                fp = stage / fn
                if fp.exists():
                    shas[fn] = _hashlib.sha256(fp.read_bytes()).hexdigest()
            tool_shas = ",".join("%s=%s" % (k, v) for k, v in shas.items()) if len(shas) == 3 else ""
            return stage, ref_sha, die_sha, tool_shas

        # 1. Matching die under real Pico lock -> succeeds BEFORE insmod and emits live_die_verified=True
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            stage, ref_sha, die_sha, tool_shas = _make_stage(tdp, match=True, include_cardlock=True)
            proc, info = self._run_wrapper(
                tdp, use_real_flock=True,
                die_stage_dir=str(stage), die_ref_sha=ref_sha, die_expect_id=die_sha, die_tool_shas=tool_shas,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("VFI_SNAP_UNDER_LOCK", info["events"])
            snap_i = info["events"].index("VFI_SNAP_UNDER_LOCK")
            ins_i = next(i for i, e in enumerate(info["events"]) if e.startswith("insmod "))
            self.assertLess(snap_i, ins_i, "vfi_snap.py must run BEFORE insmod")
            self.assertTrue(info["restore_json"]["live_die_verified"], info["restore_json"])
            self.assertEqual(info["restore_json"]["live_die_id_sha256"], die_sha)
            self.assertEqual(info["restore_json"]["ref_snapshot_sha256"], ref_sha)

        # 2. Mismatched die -> aborts BEFORE unbind/insmod, live_die_verified=False
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            stage, ref_sha, die_sha, tool_shas = _make_stage(tdp, match=False, include_cardlock=True)
            proc2, info2 = self._run_wrapper(
                tdp, use_real_flock=True,
                die_stage_dir=str(stage), die_ref_sha=ref_sha, die_expect_id=die_sha, die_tool_shas=tool_shas,
            )
            self.assertNotEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertEqual(info2["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info2["events"]), info2["events"])
            self.assertFalse(info2["restore_json"]["live_die_verified"])
            self.assertTrue(info2["probe_json"]["driver_not_loaded"])

        # 3. Missing cardlock.py -> aborts BEFORE unbind/insmod, live_die_verified=False
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            stage, ref_sha, die_sha, _ = _make_stage(tdp, match=True, include_cardlock=False)
            proc3, info3 = self._run_wrapper(
                tdp, use_real_flock=True,
                die_stage_dir=str(stage), die_ref_sha=ref_sha, die_expect_id=die_sha,
            )
            self.assertNotEqual(proc3.returncode, 0, proc3.stdout + proc3.stderr)
            self.assertEqual(info3["unbind_stub"], "")
            self.assertFalse(any(e.startswith("insmod ") for e in info3["events"]), info3["events"])
            self.assertFalse(info3["restore_json"]["live_die_verified"])
            self.assertIn("cardlock.py", " ".join(info3["probe_json"]["errors"]))

    def test_run_media_test_temp_driver_enforces_bench_gate_and_single_atomic_die_bundle(self):
        # P1 #5 + P1 #6 controller path verification
        import io as _io
        import tarfile as _tarfile

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            rows = [0] * 512
            rows[8] = 0xA1B2C3D4
            rows[9] = 0x11223344
            snap_p = tdp / "ref.json"
            snap_bytes = (json.dumps({"rows": rows, "rows_match": True}) + "\n").encode("utf-8")
            snap_p.write_bytes(snap_bytes)
            _, ref_sha, die_sha = cm._parse_ref_snapshot_bytes(str(snap_p))

            fake_cimp = mock.MagicMock()
            fake_cimp.bench_env.return_value = (None, {}, ["-o", "BatchMode=yes"])
            eff = {"bench_host": "bench.invalid", "bench_py": "/opt/vfi/venv/bin/python", "card": "t1"}

            # 1. enforce_bench_gate returns ok=False -> refuses BEFORE probe_target_driver_state or bench_locked
            with mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": False, "error": "REFUSED: wrong bench MAC", "live_macs": []}) as m_gate, \
                 mock.patch.object(cm, "probe_target_driver_state") as m_probe, \
                 mock.patch.object(cp, "bench_locked") as m_lock:
                res_fail = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], temp_driver=True,
                    eff=eff, cards={}, snapshot_path=str(snap_p),
                )
            self.assertFalse(res_fail["pass"])
            self.assertTrue(res_fail["driver_not_loaded"])
            self.assertIn("wrong bench MAC", " ".join(res_fail["errors"]))
            self.assertEqual(m_gate.call_count, 1)
            self.assertEqual(m_gate.call_args.kwargs["action"], "media-test")
            self.assertFalse(m_gate.call_args.kwargs["allow_cached"])
            self.assertTrue(m_gate.call_args.kwargs["require_reach"])
            self.assertEqual(m_probe.call_count, 0, "must NOT touch bench when enforce_bench_gate fails")
            self.assertEqual(m_lock.call_count, 0, "must NOT take bench lock when enforce_bench_gate fails")

            # 1b. enforce_bench_gate raising BenchIdentityConflictError fails closed BEFORE bench probe
            with mock.patch.object(cp, "enforce_bench_gate", side_effect=cp.BenchIdentityConflictError("split NIC conflict", profiles=["default", "p2"], profile="default")), \
                 mock.patch.object(cm, "probe_target_driver_state") as m_probe_c:
                res_conf = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], temp_driver=True,
                    eff=eff, cards={}, snapshot_path=str(snap_p),
                )
            self.assertFalse(res_conf["pass"])
            self.assertIn("split NIC conflict", " ".join(res_conf["errors"]))
            self.assertEqual(m_probe_c.call_count, 0)

            # 2. enforce_bench_gate returns ok=True with empty live_macs -> STILL refuses fail-closed
            with mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "error": "", "live_macs": []}), \
                 mock.patch.object(cm, "probe_target_driver_state") as m_probe2:
                res_empty = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], temp_driver=True,
                    eff=eff, cards={}, snapshot_path=str(snap_p),
                )
            self.assertFalse(res_empty["pass"])
            self.assertEqual(m_probe2.call_count, 0)

            # 3. Happy path: enforce_bench_gate passes -> single atomic tar.gz contains all 3 pinned tools + immutable ref_bytes
            ds_ok = {
                "ok": True, "bdf": "0000:0c:00.0", "pci_did": "0x20c2",
                "bound_driver": "pci-stub", "nvidia_loaded": False, "nvidia_modules": [],
                "staged_driver_dir": "/opt/cimp-media-mods", "system_nvidia_available": False,
            }
            captured_tar = []
            captured_wrap_cmds = []

            def _fake_subproc_run(cmd, **kw):
                cmd_s = " ".join(str(x) for x in cmd)
                if "tar -xzf -" in cmd_s:
                    captured_tar.append(kw.get("input"))
                    # Mutate snapshot_path AFTER transfer starts to prove ref_bytes was read once and never reopened
                    snap_p.write_text('{"corrupt": true}', encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"/tmp/cimp-media-die.TEST1\n", stderr=b"")
                captured_wrap_cmds.append(cmd_s)
                rep = _good_report(include_ecc=False)
                rest = {
                    "driver_restored": True, "bound_driver": "pci-stub",
                    "driver_override": "pci-stub", "expected_driver_override": "pci-stub",
                    "nvidia_still_loaded": False, "error": "",
                    "outer_dmesg_ok": True, "outer_new_xid_count": 0, "outer_new_xids": [],
                    "live_die_verified": True, "live_die_id_sha256": die_sha, "ref_snapshot_sha256": ref_sha,
                }
                out_txt = (
                    cm.PROBE_SENTINEL + json.dumps(rep) + "\n"
                    + cm.RESTORE_SENTINEL + json.dumps(rest) + "\n"
                )
                return subprocess.CompletedProcess(cmd, 0, stdout=out_txt, stderr="")

            with mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "error": "", "live_macs": ["00:00:5e:00:53:01"]}), \
                 mock.patch.object(cm, "probe_target_driver_state", return_value=ds_ok), \
                 mock.patch.object(cp, "bench_locked"), \
                 mock.patch.object(cm, "_check_temp_driver_controller_gates", return_value=(True, "")), \
                 mock.patch.object(cm.subprocess, "run", side_effect=_fake_subproc_run):
                res_ok = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], temp_driver=True,
                    eff=eff, cards={}, snapshot_path=str(snap_p),
                )
            self.assertTrue(res_ok["pass"], res_ok["errors"])
            self.assertTrue(res_ok["live_die_verified"])
            self.assertEqual(res_ok["die_id_sha256"], die_sha)
            self.assertEqual(len(captured_tar), 1, "must transfer pinned tools + ref_bytes in ONE atomic tar.gz")
            with _tarfile.open(fileobj=_io.BytesIO(captured_tar[0]), mode="r:gz") as tf:
                names = set(tf.getnames())
                self.assertEqual(names, {"vfi_snap.py", "vfi_common.py", "cardlock.py", "ref_snapshot.json"})
                self.assertEqual(tf.extractfile("ref_snapshot.json").read(), snap_bytes)
            self.assertEqual(len(captured_wrap_cmds), 1)
            self.assertIn("/tmp/cimp-media-die.TEST1", captured_wrap_cmds[0])


class TestPassiveProbeExecution(unittest.TestCase):
    """Execute MEDIA_PROBE_PY passively and confirm nvidia-smi is never invoked when driver absent."""

    def _run_passive_probe(self, td: Path, *, proc_modules_text: str, bound_driver: str | None) -> tuple[dict, bool]:
        fake_bin = td / "bin"
        fake_bin.mkdir()
        smi_marker = td / "smi_called"
        _write_exec(
            fake_bin / "nvidia-smi",
            "#!/bin/bash\n"
            "echo called > %r\n"
            "exit 99\n" % str(smi_marker),
        )
        proc_mods = td / "proc_modules"
        proc_mods.write_text(proc_modules_text, encoding="utf-8")

        sysfs = td / "sysfs" / "bus" / "pci"
        dev = sysfs / "devices" / "0000:0c:00.0"
        dev.mkdir(parents=True)
        (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev / "device").write_text("0x20c2\n", encoding="utf-8")
        if bound_driver is not None:
            drv_dir = sysfs / "drivers" / bound_driver
            drv_dir.mkdir(parents=True)
            os.symlink("../../drivers/" + bound_driver, dev / "driver")

        env = dict(os.environ)
        env.update({
            "PATH": "%s:%s" % (fake_bin, os.environ.get("PATH", "/usr/bin:/bin")),
            "CIMP_MEDIA_PROC_MODULES": str(proc_mods),
            "CIMP_MEDIA_SYSFS_PCI": str(sysfs),
        })
        p = subprocess.run(
            [
                sys.executable, "-c", cm.MEDIA_PROBE_PY,
                "nvdec", "0000:0c:00.0", "5", "2.00", "0", "0", "4", "0", "h264,hevc", cm.EMBEDDED_TEST_JPEG_B64,
            ],
            env=env, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        data = cm._extract_sentinel_json(p.stdout, cm.PROBE_SENTINEL)
        self.assertIsNotNone(data, p.stdout)
        return data, smi_marker.exists()

    def test_absent_from_proc_modules_never_calls_nvidia_smi(self):
        with tempfile.TemporaryDirectory() as td:
            data, called = self._run_passive_probe(Path(td), proc_modules_text="ext4 100 1\n", bound_driver="nvidia")
            self.assertTrue(data["driver_not_loaded"])
            self.assertFalse(data["ok"])
            self.assertFalse(called, "nvidia-smi must never be invoked when nvidia not in /proc/modules")

    def test_pci_stub_binding_never_calls_nvidia_smi(self):
        with tempfile.TemporaryDirectory() as td:
            data, called = self._run_passive_probe(Path(td), proc_modules_text="nvidia 1000 0\n", bound_driver="pci-stub")
            self.assertTrue(data["driver_not_loaded"])
            self.assertFalse(data["ok"])
            self.assertFalse(called, "nvidia-smi must never be invoked when GPU is bound to pci-stub")


class TestNvjpgOfaAndHbmSweep(unittest.TestCase):
    """Exercise compare_rgb_buffers, OFA v2.0 ctypes ABI layout, evaluator fail-closed rules, and HBM sweep."""

    def test_compare_rgb_buffers_on_ctypes_ubyte_arrays(self):
        n = 64 * 64 * 3
        a = (ctypes.c_ubyte * n)(*[(i * 7) % 256 for i in range(n)])
        b = (ctypes.c_ubyte * n)(*[(i * 7) % 256 for i in range(n)])
        md, mae, nf = cm.compare_rgb_buffers(a, b)
        self.assertEqual((md, mae, nf), (0, 0.0, True))

        b[10] = (b[10] + 2) % 256
        md2, mae2, nf2 = cm.compare_rgb_buffers(a, b)
        self.assertEqual(md2, 2)
        self.assertGreater(mae2, 0.0)
        self.assertTrue(nf2)

        flat_a = (ctypes.c_ubyte * 96)(*([128] * 96))
        flat_b = (ctypes.c_ubyte * 96)(*([128] * 96))
        _, _, nf_flat = cm.compare_rgb_buffers(flat_a, flat_b)
        self.assertFalse(nf_flat)

        with self.assertRaises(ValueError):
            cm.compare_rgb_buffers((ctypes.c_ubyte * 12)(), (ctypes.c_ubyte * 15)())

    def test_ofa_v2_and_cuda_memcpy2d_ctypes_sizes_and_offsets(self):
        tree = ast.parse(cm.MEDIA_PROBE_PY)
        wanted_classes = set(cm.OFA_V2_EXPECTED_SIZES.keys()) | {"NV_OF_BUFFER_STRIDE"}
        ns: dict = {"ctypes": ctypes}
        stmts: list[ast.stmt] = []

        def _collect(nodes):
            for node in nodes:
                if isinstance(node, ast.ClassDef) and node.name in wanted_classes:
                    stmts.append(node)
                elif isinstance(node, ast.Assign):
                    if any(isinstance(t, ast.Name) and t.id.startswith("PFN_") for t in node.targets):
                        stmts.append(node)
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.If, ast.Try, ast.With, ast.For)):
                        _collect(getattr(child, "body", []))
                        _collect(getattr(child, "orelse", []))
                        _collect(getattr(child, "finalbody", []))
                        for h in getattr(child, "handlers", []):
                            _collect(h.body)

        _collect(tree.body)
        mod = ast.Module(body=stmts, type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, "<media_probe_abi>", "exec"), ns)

        for cname, exp_sz in cm.OFA_V2_EXPECTED_SIZES.items():
            cls = ns[cname]
            self.assertEqual(ctypes.sizeof(cls), exp_sz, "%s size mismatch" % cname)

        init_cls = ns["NV_OF_INIT_PARAMS"]
        self.assertEqual(init_cls.width.offset, 0)
        self.assertEqual(init_cls.height.offset, 4)
        self.assertEqual(init_cls.outGridSize.offset, 8)
        self.assertEqual(init_cls.enableOutputCost.offset, 28)
        self.assertEqual(init_cls.hPrivData.offset, 32)
        self.assertEqual(init_cls.disparityRange.offset, 40)
        self.assertEqual(init_cls.enableRoi.offset, 44)

        in_cls = ns["NV_OF_EXECUTE_INPUT_PARAMS"]
        self.assertEqual(in_cls.inputFrame.offset, 0)
        self.assertEqual(in_cls.referenceFrame.offset, 8)
        self.assertEqual(in_cls.externalHints.offset, 16)
        self.assertEqual(in_cls.disableTemporalHints.offset, 24)
        self.assertEqual(in_cls.hPrivData.offset, 32)
        self.assertEqual(in_cls.numRois.offset, 44)
        self.assertEqual(in_cls.roiData.offset, 48)

        out_cls = ns["NV_OF_EXECUTE_OUTPUT_PARAMS"]
        self.assertEqual(out_cls.outputBuffer.offset, 0)
        self.assertEqual(out_cls.outputCostBuffer.offset, 8)
        self.assertEqual(out_cls.hPrivData.offset, 16)

        stride_cls = ns["NV_OF_CUDA_BUFFER_STRIDE_INFO"]
        self.assertEqual(stride_cls.strideInfo.offset, 0)
        self.assertEqual(stride_cls.numPlanes.offset, 24)

        fn_cls = ns["NV_OF_CUDA_API_FUNCTION_LIST"]
        self.assertEqual(fn_cls.nvCreateOpticalFlowCuda.offset, 0)
        self.assertEqual(fn_cls.nvOFExecute.offset, 56)
        self.assertEqual(fn_cls.nvOFGetCaps.offset, 88)

        mc_cls = ns["CUDA_MEMCPY2D"]
        self.assertEqual(mc_cls.srcHost.offset, 24)
        self.assertEqual(mc_cls.dstHost.offset, 80)
        self.assertEqual(mc_cls.Height.offset, 120)

    def test_embedded_jpeg_validators_and_evaluator_fail_closed_matrix(self):
        raw = base64.b64decode(cm.EMBEDDED_TEST_JPEG_B64)
        self.assertTrue(raw.startswith(b"\xff\xd8") and raw.endswith(b"\xff\xd9") and b"\xff\xc0" in raw)

        self.assertEqual(cm.parse_groups("all"), ["nvdec", "nvjpg_ofa", "ecc"])
        self.assertEqual(cm.parse_groups("media"), ["nvdec", "nvjpg_ofa"])
        self.assertEqual(cm.parse_groups("nvjpg,col_ecc"), ["nvjpg_ofa", "ecc"])
        for bad_g in ("mig", ""):
            with self.assertRaises(ValueError):
                cm.parse_groups(bad_g)
        for bad_h in ("-oProxyCommand=evil", "host;rm -rf /"):
            with self.assertRaises(ValueError):
                cm.validate_host_arg(bad_h)
        for bad_d in ("relative/dir", "/opt/../etc"):
            with self.assertRaises(ValueError):
                cm.validate_driver_dir(bad_d)

        ok0, errs0 = cm.evaluate_media_test_report(
            _good_report(include_ecc=True),
            ["nvdec", "nvjpg_ofa", "ecc"],
            expect_bdf="0000:0c:00.0",
            expect_min_nvdec=5,
            required_codecs=("h264", "hevc"),
        )
        self.assertTrue(ok0, errs0)

        cases = [
            ("top_ok_false", ["nvdec", "nvjpg_ofa", "ecc"], {}, lambda d: d.update({"ok": False})),
            ("missing_cuda_bdf", ["nvdec"], {}, lambda d: d["gpu"].update({"cuda_bdf": ""})),
            ("cuda_bdf_mismatch", ["nvdec"], {}, lambda d: d["gpu"].update({"cuda_bdf": "0000:41:00.0"})),
            ("post_sweep_ecc_disabled", ["ecc"], {}, lambda d: d["ecc"]["post"].update({"ecc_current": "Disabled"})),
            ("remapped_fail_na", ["ecc"], {}, lambda d: d["ecc"]["post"].update({"remapped_fail": "N/A"})),
            ("remapped_fail_bracket_na", ["ecc"], {}, lambda d: d["ecc"]["post"].update({"remapped_fail": "[N/A]"})),
            ("remapped_fail_yes", ["ecc"], {}, lambda d: d["ecc"]["post"].update({"remapped_fail": "Yes"})),
            ("media_only_nonzero_post_health_dram", ["nvdec"], {}, lambda d: d["post_health"].update({"ecc_uncorr_dram_post": "1"})),
            ("media_only_nonzero_post_health_sram", ["nvdec"], {}, lambda d: d["post_health"].update({"ecc_uncorr_sram_post": "1"})),
            ("reduced_nvdec_engines", ["nvdec"], {"expect_min_nvdec": 5}, lambda d: d["nvdec"].update({"num_nvdecs": 3})),
            ("reduced_nvdec_streams", ["nvdec"], {"expect_min_nvdec": 5}, lambda d: d["nvdec"]["concurrent"].update({"total": 3, "passed": 3})),
            ("missing_hevc_codec", ["nvdec"], {"required_codecs": ("h264", "hevc")}, lambda d: d["nvdec"].update({"decodes": [d["nvdec"]["decodes"][0]]})),
            ("dmesg_unreadable", ["nvdec"], {}, lambda d: d.update({"dmesg_ok": False})),
            ("new_xid", ["nvdec"], {}, lambda d: d.update({"new_xid_count": 1})),
            ("nvjpg_hw_fail", ["nvjpg_ofa"], {}, lambda d: d["nvjpg"].update({"hw_backend_ok": False})),
            ("ofa_skipped_required", ["nvjpg_ofa"], {"require_ofa": True}, lambda d: d["ofa"].update({"skipped": True})),
            ("temp_driver_no_outer_dmesg", ["nvdec"], {"temp_driver_used": True}, lambda d: d.update({"driver_restored": True, "outer_dmesg_ok": False, "outer_new_xid_count": None})),
            ("temp_driver_outer_xid", ["nvdec"], {"temp_driver_used": True}, lambda d: d.update({"driver_restored": True, "outer_dmesg_ok": True, "outer_new_xid_count": 1})),
            # P1 #8: strict pre-sweep ECC, post_health, counter decreases, and mode consistency
            ("pre_sweep_remapped_fail_yes", ["ecc"], {}, lambda d: d["ecc"]["pre"].update({"remapped_fail": "Yes"})),
            ("pre_sweep_remapped_fail_na", ["ecc"], {}, lambda d: d["ecc"]["pre"].update({"remapped_fail": "N/A"})),
            ("pre_sweep_uncorr_dram", ["ecc"], {}, lambda d: d["ecc"]["pre"].update({"uncorr_dram": "1"})),
            ("pre_sweep_uncorr_sram", ["ecc"], {}, lambda d: d["ecc"]["pre"].update({"uncorr_sram": "1"})),
            ("media_only_unreadable_post_health_ecc_mode", ["nvdec"], {}, lambda d: d["post_health"].update({"ecc_current": "N/A"})),
            ("media_only_missing_post_health_ecc_mode", ["nvdec"], {}, lambda d: d["post_health"].update({"ecc_current": ""})),
            ("media_only_disabled_ecc_with_uncorr_dram", ["nvdec"], {}, lambda d: d["post_health"].update({"ecc_current": "Disabled", "ecc_uncorr_dram_post": "1"})),
            ("media_only_enabled_ecc_missing_remapped_fail", ["nvdec"], {}, lambda d: d["post_health"].pop("remapped_fail_post", None)),
            ("ecc_sweep_enabled_then_post_health_disabled", ["ecc"], {}, lambda d: d["post_health"].update({"ecc_current": "Disabled"})),
            ("ecc_corr_dram_counter_decrease", ["ecc"], {}, lambda d: (d["ecc"]["pre"].update({"corr_dram": "5"}), d["ecc"]["post"].update({"corr_dram": "4"}))),
            ("ecc_remapped_corr_counter_decrease", ["ecc"], {}, lambda d: (d["ecc"]["pre"].update({"remapped_corr": "3"}), d["ecc"]["post"].update({"remapped_corr": "2"}))),
            # P2 #3: OFA reversed signed motion (-dx, -dy) MUST be rejected even with forged err_px=0
            ("ofa_reversed_signed_motion", ["nvjpg_ofa"], {}, lambda d: d["ofa"]["cases"][0].update({"shift": [8, 4], "median": [-8.0, -4.0], "err_px": 0.0, "ok": True})),
        ]
        a100_strict_na_cases = {
            "remapped_fail_na",
            "remapped_fail_bracket_na",
            "pre_sweep_remapped_fail_na",
            "media_only_unreadable_post_health_ecc_mode",
        }
        for name, grps, kw, mut in cases:
            with self.subTest(case=name):
                d = _good_report(did="0x20b5" if name in a100_strict_na_cases else "0x20c2", include_ecc=True)
                mut(d)
                ok, errs = cm.evaluate_media_test_report(d, grps, expect_bdf="0000:0c:00.0", **kw)
                self.assertFalse(ok, "expected fail-closed for %s" % name)
                self.assertTrue(len(errs) >= 1)

        # P2 #3: OFA signed direction accepts (+8, +4) and rejects (-8, -4) in both probe source and evaluator
        self.assertNotIn("err_bwd", cm.MEDIA_PROBE_PY)
        # Execute the actual OFA signed error expression from MEDIA_PROBE_PY
        i_ofa0 = cm.MEDIA_PROBE_PY.rfind("\n", 0, cm.MEDIA_PROBE_PY.index("err_px = round(math.hypot(")) + 1
        i_ofa1 = cm.MEDIA_PROBE_PY.index("ofa_res[\"cases\"].append(", i_ofa0)
        ofa_expr_src = textwrap.dedent(cm.MEDIA_PROBE_PY[i_ofa0:i_ofa1])
        ns_fwd = {"math": __import__("math"), "sx": 8, "sy": 4, "med_x": 8.0, "med_y": 4.0}
        exec(ofa_expr_src, ns_fwd)
        self.assertTrue(ns_fwd["c_ok"], ns_fwd)
        self.assertEqual(ns_fwd["err_px"], 0.0)
        ns_rev = {"math": __import__("math"), "sx": 8, "sy": 4, "med_x": -8.0, "med_y": -4.0}
        exec(ofa_expr_src, ns_rev)
        self.assertFalse(ns_rev["c_ok"], "reversed (-8, -4) must be REJECTED by MEDIA_PROBE_PY")
        self.assertGreater(ns_rev["err_px"], 17.0)
        self.assertEqual(cm.ofa_signed_displacement_error([8, 4], [8.0, 4.0]), 0.0)
        self.assertGreater(cm.ofa_signed_displacement_error([8, 4], [-8.0, -4.0]), 17.0)
        d_fwd = _good_report(include_ecc=False)
        d_fwd["ofa"]["cases"][0] = {"shift": [8, 4], "iters": 10, "median": [8.0, 4.0], "err_px": 0.0, "ok": True}
        ok_fwd, errs_fwd = cm.evaluate_media_test_report(d_fwd, ["nvjpg_ofa"], expect_bdf="0000:0c:00.0")
        self.assertTrue(ok_fwd, errs_fwd)
        d_rev = _good_report(include_ecc=False)
        d_rev["ofa"]["cases"][0] = {"shift": [8, 4], "iters": 10, "median": [-8.0, -4.0], "err_px": 0.0, "ok": True}
        ok_rev, errs_rev = cm.evaluate_media_test_report(d_rev, ["nvjpg_ofa"], expect_bdf="0000:0c:00.0")
        self.assertFalse(ok_rev)
        self.assertTrue(any("ofa:" in e for e in errs_rev), errs_rev)

    def test_hbm_sweep_initializes_dest_half_to_inverted_pattern(self):
        """Run the actual ECC sweep loop from MEDIA_PROBE_PY against an in-memory fake CUDA backend."""
        src = cm.MEDIA_PROBE_PY
        i0 = src.index("for pat in pats:")
        i1 = src.index("dt = max(1e-6, time.monotonic() - t0)", i0)
        loop_src = textwrap.dedent(src[i0:i1])

        def _run_sweep(*, skip_dtod: bool) -> tuple[list[tuple[int, int, int]], int, int]:
            nbytes = 32768
            half = nbytes // 2
            mem = bytearray(nbytes)
            base_ptr = 0x10000000
            memsets: list[tuple[int, int, int]] = []

            class _FakeCU:
                def cuMemsetD32_v2(self, ptr, val, count):
                    off = ptr - base_ptr
                    memsets.append((off, val & 0xFFFFFFFF, count))
                    chunk = struct.pack("<I", val & 0xFFFFFFFF) * count
                    mem[off:off + count * 4] = chunk
                    return 0

                def cuMemcpyDtoD_v2(self, dst, src_p, length):
                    if not skip_dtod:
                        d_off = dst - base_ptr
                        s_off = src_p - base_ptr
                        mem[d_off:d_off + length] = mem[s_off:s_off + length]
                    return 0

                def cuCtxSynchronize(self):
                    return 0

                def cuMemcpyDtoH_v2(self, host_buf, src_p, length):
                    s_off = src_p - base_ptr
                    ctypes.memmove(ctypes.addressof(host_buf), bytes(mem[s_off:s_off + length]), length)
                    return 0

            slice_words = 1024
            ns = {
                "pats": [0x55555555, 0xAAAAAAAA],
                "cu": _FakeCU(),
                "dptr": ctypes.c_uint64(base_ptr),
                "half": half,
                "nbytes": nbytes,
                "slice_bytes": slice_words * 4,
                "host_buf": (ctypes.c_uint32 * slice_words)(),
                "mismatches": 0,
                "slices_checked": 0,
            }
            exec(compile(loop_src, "<ecc_sweep>", "exec"), ns)
            return memsets, ns["slices_checked"], ns["mismatches"]

        memsets_ok, slices_ok, mism_ok = _run_sweep(skip_dtod=False)
        self.assertEqual(slices_ok, 6)
        self.assertEqual(mism_ok, 0)
        self.assertEqual(memsets_ok[0][0], 0)
        self.assertEqual(memsets_ok[0][1], 0x55555555)
        self.assertEqual(memsets_ok[1][0], 16384)
        self.assertEqual(memsets_ok[1][1], 0x55555555 ^ 0xFFFFFFFF)
        self.assertEqual(memsets_ok[2][1], 0xAAAAAAAA)
        self.assertEqual(memsets_ok[3][1], 0xAAAAAAAA ^ 0xFFFFFFFF)

        _, slices_bad, mism_bad = _run_sweep(skip_dtod=True)
        self.assertEqual(slices_bad, 6)
        self.assertEqual(mism_bad, 6)

    def test_cli_mock_json_and_0600_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            mock_p = Path(td) / "good.json"
            mock_p.write_text(json.dumps(_good_report(include_ecc=True)), encoding="utf-8")
            rcpt_p = Path(td) / "receipt.json"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cimp.main([
                    "media", "test", "--card", "a4", "--groups", "all",
                    "--mock-json", str(mock_p), "--save-receipt", str(rcpt_p), "--json",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            out = json.loads(buf.getvalue())
            self.assertTrue(out["pass"])
            self.assertFalse(out["live_die_verified"])
            self.assertEqual(stat.S_IMODE(os.stat(rcpt_p).st_mode), 0o600)
            saved = json.loads(rcpt_p.read_text(encoding="utf-8"))
            self.assertEqual(saved["die_id_sha256"], "")
            self.assertFalse(saved["live_die_verified"])


class TestStage7CursesLoopAndOwedGating(unittest.TestCase):
    """Drive real ui._curses_loop for Stage 7 [Y]/[N]/[T], Stage 2 [Y], and owed receipt gating."""

    def _setup_card_env(self, td: Path) -> dict:
        cfg_dir = td / "cfg"
        log_dir = td / "logs"
        cfg_dir.mkdir(mode=0o700)
        log_dir.mkdir(mode=0o700)
        rows = [0] * 512
        rows[8] = 0xC048EE89
        rows[9] = 0xC048EE89
        rows[10] = 0x00000168
        rows[11] = 0x00000168
        snap_p = log_dir / "t1-cold.json"
        after_p = log_dir / "t1-after.json"
        snap_doc = {
            "rows": rows,
            "rows_match": True,
            "regs": {"dsov": 1, "en_sw": 0, "nvdec_dis": 0, "nvjpg_dis": 0, "ofa_dis": 0},
        }
        snap_p.write_text(json.dumps(snap_doc), encoding="utf-8")
        after_p.write_text(json.dumps(snap_doc), encoding="utf-8")

        plan_p = log_dir / "t1-plan.json"
        plan_p.write_text(json.dumps({"groups": ["nvdec", "nvjpg_ofa", "col_ecc"]}), encoding="utf-8")
        plan_sha = ca.sha256_file(str(plan_p))

        unrelated_plan_p = log_dir / "other-nvdec-only.json"
        unrelated_plan_p.write_text(json.dumps({"groups": ["nvdec"]}), encoding="utf-8")

        die_sha = cp.verified_die_id_sha256(str(snap_p))
        return {
            "cfg_dir": cfg_dir, "log_dir": log_dir, "snap_p": snap_p, "after_p": after_p,
            "plan_p": plan_p, "plan_sha": plan_sha, "unrelated_plan_p": unrelated_plan_p, "die_sha": die_sha,
        }

    def _seed_profile_and_owed(self, env_info: dict):
        rc_cfg = cimp.main([
            "config", "--set", "bench_host=bench.invalid", "--set", "bench_mac=00:00:5e:00:53:55",
            "--set", "log_dir=%s" % env_info["log_dir"], "--set", "card.t1.bdf=0000:0c:00.0", "--yes",
        ])
        self.assertEqual(rc_cfg, 0)
        eff, _, _ = cimp.resolve("default")
        with cp.bench_locked(cimp, "default", cfg=eff):
            cp.clear_verify_required(
                cimp, "default", "t1", vb.RC_MEDIA_UNVERIFIED,
                after_boot_id="boot-after-1", cfg=eff,
                plan_sha256=env_info["plan_sha"],
                die_id_sha256=env_info["die_sha"],
                snapshot_path=str(env_info["snap_p"]),
                after_snapshot_path=str(env_info["after_p"]),
            )

    def _run_loop(self, scr, st, prompt_answers: list[str]):
        prompts_seen: list[str] = []

        def _fake_prompt(_scr, prompt, default="", title="", **_kw):
            prompts_seen.append(title or prompt)
            return prompt_answers.pop(0) if prompt_answers else ""

        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "flushinp"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_set_bracketed_paste"), \
             mock.patch.object(ui, "_call_prompt", side_effect=_fake_prompt):
            ui._curses_loop(scr, st)
        return prompts_seen

    def test_stage7_curses_loop_n_y_t_standalone_failed_retry_and_live_ack(self):
        with tempfile.TemporaryDirectory() as td:
            info = self._setup_card_env(Path(td))
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(info["cfg_dir"]), "HOME": td, "CIMP_PROFILE": "default"}):
                self._seed_profile_and_owed(info)
                st = ui.UIState(
                    cimp, "default", card_label="t1",
                    snap_path=str(info["snap_p"]), plan_path=str(info["plan_p"]), start_stage=7,
                )
                st.after_snap_path = str(info["after_p"])
                st.plan_sha = info["plan_sha"]
                st.media_test_offer_pending = True
                st.media_test_groups = ["nvdec", "nvjpg_ofa", "ecc"]
                self.assertTrue(st._is_media_functional_owed())

                # 1. Stage 7 [N] dismisses offer banner cleanly
                scr_n = _ScriptedScr([ord("n"), ord("q")])
                self._run_loop(scr_n, st, [])
                self.assertFalse(st.media_test_offer_pending)
                self.assertTrue(any("deferred" in ln for ln in st.activity), st.activity)

                # 2. Stage 7 [Y] with pending offer invokes media test flow -> standalone PASS does NOT offer MEDIA OK prompt
                st.media_test_offer_pending = True
                standalone_res = {
                    "pass": True, "driver_not_loaded": False, "live_die_verified": False,
                    "die_id_sha256": "", "plan_sha256": info["plan_sha"],
                    "groups": ["nvdec", "nvjpg_ofa"], "errors": [],
                    "report": _good_report(include_ecc=False), "receipt_path": "", "receipt_sha256": "",
                }
                with mock.patch.object(cm, "run_media_test", return_value=standalone_res) as m_run:
                    scr_y = _ScriptedScr([ord("y"), ord("q")])
                    prompts = self._run_loop(scr_y, st, ["nvdec,nvjpg_ofa", "bench", ""])
                self.assertEqual(m_run.call_count, 1)
                kw = m_run.call_args.kwargs
                self.assertEqual(kw["snapshot_path"], str(info["after_p"]))
                self.assertEqual(kw["plan_sha256"], info["plan_sha"])
                self.assertEqual(kw["expect_min_nvdec"], 5)
                self.assertEqual(st.media_test_result["die_id_sha256"], "", "must never overwrite die_id_sha256")
                self.assertFalse(st.media_test_covers_owed(standalone_res))
                self.assertFalse(any("Acknowledge & Clear" in p for p in prompts), prompts)
                self.assertTrue(st._is_media_functional_owed())
                self.assertTrue(any("[K]" in ln and "PASS" in ln for ln in st.activity), st.activity)

                # 3. Pre-seed a live-verified passing result, then run Stage 7 [T] with a FAILING retry:
                #    must immediately invalidate prior media_test_result and NEVER offer MEDIA OK prompt!
                rcpt_old = info["log_dir"] / "old-receipt.json"
                rcpt_old.write_text("{}", encoding="utf-8")
                live_pass_res = {
                    "pass": True, "driver_not_loaded": False, "live_die_verified": True,
                    "die_id_sha256": info["die_sha"], "plan_sha256": info["plan_sha"],
                    "groups": ["nvdec", "nvjpg_ofa"], "errors": [],
                    "report": _good_report(include_ecc=False),
                    "receipt_path": str(rcpt_old), "receipt_sha256": "a" * 64,
                }
                st.media_test_result = dict(live_pass_res)
                st.media_test_receipt_path = str(rcpt_old)
                st.media_test_receipt_sha256 = "a" * 64
                self.assertTrue(st.media_test_covers_owed())

                with mock.patch.object(cm, "run_media_test", side_effect=OSError("bench dropped")):
                    scr_fail = _ScriptedScr([ord("t"), ord("q")])
                    prompts_fail = self._run_loop(scr_fail, st, ["nvdec,nvjpg_ofa", "bench", ""])
                self.assertIsNone(st.media_test_result)
                self.assertEqual(st.media_test_receipt_path, "")
                self.assertEqual(st.media_test_receipt_sha256, "")
                self.assertFalse(st.media_test_covers_owed())
                self.assertFalse(any("Acknowledge & Clear" in p for p in prompts_fail), prompts_fail)

                # 4. Stage 7 [T] with live-verified PASS covering owed die + plan DOES offer MEDIA OK prompt & clears owed
                rcpt_new = info["log_dir"] / "live-receipt.json"
                rcpt_new.write_text('{"schema":"cimp-media-test-v1"}\n', encoding="utf-8")
                live_pass_new = dict(live_pass_res, receipt_path=str(rcpt_new), receipt_sha256="b" * 64)
                with mock.patch.object(cm, "run_media_test", return_value=live_pass_new):
                    scr_t = _ScriptedScr([ord("t"), ord("q")])
                    prompts_ok = self._run_loop(scr_t, st, ["nvdec,nvjpg_ofa", "bench", "", "MEDIA OK t1"])
                self.assertTrue(any("Acknowledge & Clear" in p for p in prompts_ok), prompts_ok)
                self.assertFalse(st._is_media_functional_owed())
                jfiles = list((info["cfg_dir"] / "profiles" / "default").glob("*.jsonl")) + list(info["cfg_dir"].rglob("*journal*"))
                self.assertTrue(
                    any(jf.is_file() and ("b" * 64) in jf.read_text(encoding="utf-8", errors="ignore") for jf in jfiles),
                    "expected live-verified receipt sha256 in burnstate journal",
                )

    def test_stage2_y_still_toggles_yellow_not_media_test(self):
        with tempfile.TemporaryDirectory() as td:
            info = self._setup_card_env(Path(td))
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(info["cfg_dir"]), "HOME": td, "CIMP_PROFILE": "default"}):
                cimp.main([
                    "config", "--set", "bench_host=bench.invalid", "--set", "bench_mac=00:00:5e:00:53:55",
                    "--set", "log_dir=%s" % info["log_dir"], "--yes",
                ])
                st = ui.UIState(cimp, "default", card_label="t1", snap_path=str(info["snap_p"]), start_stage=2)
                st.media_test_offer_pending = True
                called_yellow = []
                with mock.patch.object(st, "yellow_all_ready", side_effect=lambda: (called_yellow.append(1) or False, "yellow-check-hit")), \
                     mock.patch.object(st, "run_media_functional_test") as m_media:
                    scr = _ScriptedScr([ord("y"), ord("q")])
                    self._run_loop(scr, st, [])
                self.assertEqual(called_yellow, [1], "Stage 2 [Y] must still trigger Yellow toggle")
                self.assertEqual(m_media.call_count, 0, "Stage 2 [Y] must NOT launch Stage 7 media test")
                self.assertTrue(any("yellow-check-hit" in ln for ln in st.activity), st.activity)

    def test_media_test_covers_owed_rejects_plan_mismatch_unrelated_self_plan_and_unverified_die(self):
        with tempfile.TemporaryDirectory() as td:
            info = self._setup_card_env(Path(td))
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(info["cfg_dir"]), "HOME": td, "CIMP_PROFILE": "default"}):
                self._seed_profile_and_owed(info)
                st = ui.UIState(
                    cimp, "default", card_label="t1",
                    snap_path=str(info["snap_p"]), plan_path=str(info["plan_p"]), start_stage=7,
                )
                good = {
                    "pass": True, "driver_not_loaded": False, "live_die_verified": True,
                    "die_id_sha256": info["die_sha"], "plan_sha256": info["plan_sha"],
                    "groups": ["nvdec", "nvjpg_ofa"], "errors": [],
                }
                self.assertTrue(st.media_test_covers_owed(good))

                self.assertFalse(st.media_test_covers_owed(dict(good, live_die_verified=False)))
                self.assertFalse(st.media_test_covers_owed(dict(good, plan_sha256="f" * 64)))
                self.assertFalse(st.media_test_covers_owed(dict(good, die_id_sha256="e" * 64)))
                st.media_test_result = dict(good)
                self.assertFalse(st.media_test_covers_owed(None))
                self.assertFalse(st.media_test_covers_owed(dict(good, **{"pass": False})))

                # P1 #7: corrupting or deleting the owed plan file MUST make media_test_covers_owed() return False
                orig_plan_bytes = info["plan_p"].read_bytes()
                info["plan_p"].write_bytes(orig_plan_bytes + b" ")
                self.assertFalse(st.media_test_covers_owed(good), "corrupted owed plan file must NOT verify")
                os.unlink(info["plan_p"])
                st.plan_path = str(info["unrelated_plan_p"])
                st.plan_sha = ca.sha256_file(str(info["unrelated_plan_p"]))
                nvdec_only = dict(good, groups=["nvdec"])
                self.assertFalse(st.media_test_covers_owed(nvdec_only))
                self.assertFalse(st.media_test_covers_owed(good), "deleted owed plan file must NOT verify via defaults")

                # Deleting owed plan file forces run_media_functional_test() into diagnostic-only mode
                diag_res = {
                    "pass": True, "driver_not_loaded": False, "live_die_verified": True,
                    "die_id_sha256": info["die_sha"], "plan_sha256": "",
                    "groups": ["nvdec", "nvjpg_ofa"], "errors": [],
                    "report": _good_report(include_ecc=False), "receipt_path": "", "receipt_sha256": "",
                }
                with mock.patch.object(cm, "run_media_test", return_value=diag_res) as m_diag:
                    res_diag = st.run_media_functional_test(groups=["nvdec", "nvjpg_ofa"], target="bench")
                self.assertEqual(m_diag.call_args.kwargs["plan_sha256"], "", "must NOT copy mf_plan_sha without verified plan bytes")
                self.assertEqual(res_diag["plan_sha256"], "")
                self.assertFalse(res_diag["plan_bytes_verified"])
                self.assertFalse(st.media_test_covers_owed(res_diag))

                # Restore exact verified plan bytes -> derives plan_sha256, groups, and expect_min_nvdec end-to-end
                info["plan_p"].write_bytes(orig_plan_bytes)
                st.plan_path = str(info["plan_p"])
                st.plan_sha = info["plan_sha"]
                live_ok = dict(good, report=_good_report(include_ecc=False), receipt_path="", receipt_sha256="")
                with mock.patch.object(cm, "run_media_test", return_value=live_ok) as m_ok:
                    res_v = st.run_media_functional_test(groups=None, target="bench")
                self.assertEqual(m_ok.call_args.kwargs["plan_sha256"], info["plan_sha"])
                self.assertEqual(m_ok.call_args.kwargs["expect_min_nvdec"], 5)
                self.assertTrue(res_v["plan_bytes_verified"])
                self.assertTrue(st.media_test_covers_owed(res_v))


class TestBootrunNocycleAutoExecution(unittest.TestCase):
    """Execute real tools/runner/bootrun.sh with stubbed SSH running the actual HPY probe against fake sysfs/proc."""

    def _run_bootrun_auto(
        self,
        td: Path,
        *,
        card_bdf: str = "0000:05:00.0",
        did: str = "0x20c2",
        bound_driver: str = "pci-stub",
        modules_text: str = "ext4 100 1\n",
        lockdown_text: str = "[none] integrity confidentiality\n",
        probe_boot_id: str = "boot-aaa-111",
        followup_boot_id: str | None = "boot-aaa-111",
        followup_bid_rc: int = 0,
        uptime_s: int = 5000,
        bar0_regs: dict[int, int] | None = None,
        probe_ssh_rc: int = 0,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str, dict]:
        fake_root = td / "fake_root"
        (fake_root / "proc" / "sys" / "kernel" / "random").mkdir(parents=True)
        (fake_root / "sys" / "kernel" / "security").mkdir(parents=True)
        dev_dir = fake_root / "sys" / "bus" / "pci" / "devices" / card_bdf
        dev_dir.mkdir(parents=True)
        (fake_root / "proc" / "modules").write_text(modules_text, encoding="utf-8")
        (fake_root / "proc" / "cmdline").write_text("BOOT_IMAGE=/vmlinuz vfi_glitch\n", encoding="utf-8")
        (fake_root / "proc" / "sys" / "kernel" / "random" / "boot_id").write_text(probe_boot_id + "\n", encoding="utf-8")
        (fake_root / "sys" / "kernel" / "security" / "lockdown").write_text(lockdown_text, encoding="utf-8")
        (dev_dir / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev_dir / "device").write_text(did + "\n", encoding="utf-8")
        (dev_dir / "config").write_bytes(b"\xde\x10\xc2\x20\x06\x00\x00\x00")
        if bound_driver:
            drv_d = fake_root / "sys" / "bus" / "pci" / "drivers" / bound_driver
            drv_d.mkdir(parents=True)
            os.symlink("../../drivers/" + bound_driver, dev_dir / "driver")
        regs = {
            0x820000: 0xE0040000,
            0x820040: 0x00000000,
            0x820084: 0x00000001,
            0x118234: 0x000003FF,
            0x820070: 0x00000055,
            0x8200FC: 0xFFFFFFFF,
            0x820410: 0x00000001,
        }
        if bar0_regs:
            regs.update(bar0_regs)
        _make_bar0_file(dev_dir / "resource0", regs)

        bar0_log = td / "bar0_reads.log"
        cycle_marker = td / "power_cycled"
        remote_args_log = td / "remote.args"

        probe_runner = td / "run_hpy.py"
        probe_runner.write_text(
            textwrap.dedent(
                """
                import builtins, glob as _glob, mmap as _mmap, os as _os, struct as _struct, sys
                FAKE_ROOT = sys.argv[1]
                BAR0_LOG = sys.argv[2]
                code = sys.stdin.read()
                sys.argv = ["-"] + sys.argv[3:]

                def _map(p):
                    s = str(p)
                    if s.startswith(("/proc/", "/sys/")):
                        return FAKE_ROOT + s
                    return s

                _real_open = builtins.open
                _real_os_open = _os.open
                _real_exists = _os.path.exists
                _real_lexists = _os.path.lexists
                _real_isdir = _os.path.isdir
                _real_islink = _os.path.islink
                _real_readlink = _os.readlink
                _real_glob = _glob.glob
                _real_unpack = _struct.unpack_from

                def _f_open(p, *a, **kw):
                    return _real_open(_map(p), *a, **kw)

                def _f_os_open(p, *a, **kw):
                    if str(p).endswith("/resource0"):
                        with _real_open(BAR0_LOG, "a") as lf:
                            lf.write("OPEN_BAR0\\n")
                    return _real_os_open(_map(p), *a, **kw)

                def _f_unpack(fmt, buf, off=0):
                    with _real_open(BAR0_LOG, "a") as lf:
                        lf.write("RD 0x%x\\n" % off)
                    return _real_unpack(fmt, buf, off)

                builtins.open = _f_open
                _os.open = _f_os_open
                _os.path.exists = lambda p: _real_exists(_map(p))
                _os.path.lexists = lambda p: _real_lexists(_map(p))
                _os.path.isdir = lambda p: _real_isdir(_map(p))
                _os.path.islink = lambda p: _real_islink(_map(p))
                _os.readlink = lambda p: _real_readlink(_map(p))
                _glob.glob = lambda pat: [x[len(FAKE_ROOT):] if x.startswith(FAKE_ROOT) else x for x in _real_glob(_map(pat))]
                _struct.unpack_from = _f_unpack
                exec(compile(code, "<bootrun_hpy>", "exec"), {"__name__": "__main__"})
                """
            ).strip() + "\n",
            encoding="utf-8",
        )

        fake_bin = td / "bin"
        fake_bin.mkdir()
        _write_exec(fake_bin / "sleep", "#!/bin/bash\nexit 0\n")
        _write_exec(fake_bin / "ping", "#!/bin/bash\nexit 0\n")
        _write_exec(fake_bin / "scp", "#!/bin/bash\nexit 0\n")
        pwr_state = td / "pwr_state"
        pwr_state.write_text("on", encoding="utf-8")
        _write_exec(
            fake_bin / "ipmitool",
            "#!/bin/bash\n"
            "echo \"$*\" >> %r\n"
            "case \"$*\" in\n"
            "  *'chassis power off'*) echo off > %r ;;\n"
            "  *'chassis power on'*) echo on > %r ;;\n"
            "  *'chassis power status'*) echo \"Chassis Power is $(cat %r 2>/dev/null || echo on)\" ;;\n"
            "esac\n"
            "exit 0\n" % (str(cycle_marker), str(pwr_state), str(pwr_state), str(pwr_state)),
        )
        _write_exec(
            fake_bin / "ssh",
            textwrap.dedent(
                """\
                #!/bin/bash
                while [ $# -gt 0 ]; do
                  case "$1" in
                    -o|-i|-p|-J) shift 2 ;;
                    -*) shift ;;
                    *) shift; break ;;
                  esac
                done
                cmd="$*"
                if [[ "$cmd" == python3\\ -I\\ -* ]]; then
                  if [ "$MOCK_PROBE_SSH_RC" != "0" ]; then
                    exit "$MOCK_PROBE_SSH_RC"
                  fi
                  eval "set -- ${cmd#python3 -I - }"
                  exec %r %r %r %r "$@"
                fi
                if [[ "$cmd" == *"cat /proc/sys/kernel/random/boot_id"* ]]; then
                  if [ -f %r ]; then
                    echo "boot-after-cycle"
                    exit 0
                  fi
                  if [ "$MOCK_FOLLOWUP_BID_RC" != "0" ]; then
                    exit "$MOCK_FOLLOWUP_BID_RC"
                  fi
                  printf '%%s\\n' "$MOCK_FOLLOWUP_BID"
                  exit 0
                fi
                if [[ "$cmd" == *"/proc/uptime"* ]]; then
                  if [ -f %r ]; then
                    echo "15"
                  else
                    echo "$MOCK_UPTIME"
                  fi
                  exit 0
                fi
                if [[ "$cmd" == *"poweroff"* ]] || [[ "$cmd" == *"systemctl poweroff"* ]]; then
                  echo "poweroff" >> %r
                  echo off > %r
                  exit 0
                fi
                if [[ "$cmd" == rm\\ -f* ]]; then
                  echo "$cmd" >> "$MOCK_RM_LOG"
                  exit 0
                fi
                if [[ "$cmd" == bash\\ -s\\ --* ]]; then
                  printf '%%s\\n' "$cmd" > %r
                  cat >/dev/null
                  echo "sequence exhausted, no hold (1 shots)"
                  exit 0
                fi
                exit 0
                """
            ) % (
                sys.executable, str(probe_runner), str(fake_root), str(bar0_log),
                str(cycle_marker), str(cycle_marker), str(cycle_marker), str(pwr_state), str(remote_args_log),
            ),
        )

        (td / "ipmi.pass").write_text("secret\n", encoding="utf-8")
        conf = td / "bench.conf"
        conf.write_text(
            textwrap.dedent(
                """\
                BENCH_SSH=root@bench.invalid
                BENCH_DIR=/opt/vfi
                BENCH_PY=/opt/vfi/venv/bin/python
                BENCH_STAGE_DIR=/opt/vfi/burn-test
                LOG_DIR=%s
                POWER=ipmi
                IPMI_HOST=192.0.2.10
                IPMI_USER=admin
                IPMI_PASSFILE=%s
                OFFWAIT=0
                FRESH_MAX=900
                card_t() {
                  TAG="card t"
                  GPC="0x1"
                  SMC="SM=128"
                  CARD_BDF=%s
                  SENTINEL_EXPECT=0x1
                }
                """
            ) % (td / "logs", td / "ipmi.pass", card_bdf),
            encoding="utf-8",
        )

        env = dict(os.environ)
        rm_log = td / "rm_cmds.log"
        budget_file = td / "boot-budget.json"
        env.update({
            "PATH": "%s:%s" % (fake_bin, os.environ.get("PATH", "/usr/bin:/bin")),
            "BENCH_CONF": str(conf),
            "NOCYCLE": "auto",
            "CIMP_BOOT_BUDGET_PATH": str(budget_file),
            "MOCK_RM_LOG": str(rm_log),
            "MOCK_PROBE_SSH_RC": str(probe_ssh_rc),
            "MOCK_FOLLOWUP_BID": "" if followup_boot_id is None else followup_boot_id,
            "MOCK_FOLLOWUP_BID_RC": str(followup_bid_rc),
            "MOCK_UPTIME": str(uptime_s),
        })
        if extra_env:
            env.update(extra_env)

        p = subprocess.run(
            ["bash", str(RUNNER / "bootrun.sh"), "t", "[[350,-60,3,80]]"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        info = {
            "cycled": cycle_marker.exists(),
            "bar0_reads": bar0_log.read_text(encoding="utf-8").splitlines() if bar0_log.exists() else [],
            "remote_args": remote_args_log.read_text(encoding="utf-8") if remote_args_log.exists() else "",
            "rm_cmds": rm_log.read_text(encoding="utf-8").splitlines() if rm_log.exists() else [],
            "budget_file": budget_file,
        }
        return p.returncode, p.stdout + p.stderr, info

    def test_healthy_reuse_skips_power_cycle_and_forwards_stall_reset_max(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, info = self._run_bootrun_auto(Path(td), uptime_s=5000, extra_env={"STALL_RESET_MAX": "0"})
            self.assertEqual(rc, 0, out)
            self.assertFalse(info["cycled"], "healthy GPU with matching boot_id must skip power_cycle")
            self.assertIn("skipping power cycle", out)
            self.assertIn("STALL_RESET_MAX=0", info["remote_args"])
            self.assertEqual(
                info["bar0_reads"],
                [
                    "OPEN_BAR0", "RD 0x820000", "RD 0x820040", "RD 0x820084",
                    "RD 0x118234", "RD 0x820070", "RD 0x8200fc", "RD 0x820410",
                    "RD 0x820a40", "RD 0x820a44", "RD 0x820a48", "RD 0x820a4c",
                    "RD 0x820a50", "RD 0x820a54", "RD 0x820a58", "RD 0x820a5c",
                ],
            )

    def test_bad_register_or_poison_short_circuits_and_forces_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, info = self._run_bootrun_auto(Path(td), bar0_regs={0x820000: 0xBADF1701})
            self.assertEqual(rc, 0, out)
            self.assertTrue(info["cycled"], "poisoned FUSECTRL must force power_cycle")
            self.assertIn("poison_FUSECTRL", out)
            self.assertEqual(info["bar0_reads"], ["OPEN_BAR0", "RD 0x820000"], "must short-circuit immediately on poison")

        with tempfile.TemporaryDirectory() as td:
            rc2, out2, info2 = self._run_bootrun_auto(Path(td), bar0_regs={0x820070: 0x75})
            self.assertEqual(rc2, 0, out2)
            self.assertTrue(info2["cycled"], "disturbed CRC must force power_cycle")
            self.assertIn("CRC=0x00000075", out2)

    def test_disallowed_did_with_explicit_bdf_stops_without_bar0_or_cycle(self):
        for bad_did in ("0x2684", "0x20f1"):
            with self.subTest(did=bad_did):
                with tempfile.TemporaryDirectory() as td:
                    rc, out, info = self._run_bootrun_auto(Path(td), card_bdf="0000:05:00.0", did=bad_did)
                    self.assertEqual(rc, 3, out)
                    self.assertFalse(info["cycled"])
                    self.assertEqual(info["bar0_reads"], [], "must never touch BAR0 on disallowed DID")
                    self.assertIn("disallowed_did", out)

    def test_nonzero_ssh_rc_driver_bound_and_lockdown_stop_without_power_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, info = self._run_bootrun_auto(Path(td), probe_ssh_rc=255)
            self.assertEqual(rc, 3, out)
            self.assertFalse(info["cycled"])
            self.assertIn("probe SSH failed", out)

        with tempfile.TemporaryDirectory() as td:
            rc2, out2, info2 = self._run_bootrun_auto(Path(td), bound_driver="vfio-pci")
            self.assertEqual(rc2, 3, out2)
            self.assertFalse(info2["cycled"])
            self.assertEqual(info2["bar0_reads"], [])

        with tempfile.TemporaryDirectory() as td:
            rc3, out3, info3 = self._run_bootrun_auto(Path(td), lockdown_text="none [integrity] confidentiality\n")
            self.assertEqual(rc3, 3, out3)
            self.assertFalse(info3["cycled"])
            self.assertEqual(info3["bar0_reads"], [])

    def test_mismatched_or_unreadable_followup_boot_id_does_not_waive_fresh_max(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, info = self._run_bootrun_auto(
                Path(td), probe_boot_id="boot-aaa-111", followup_boot_id="boot-bbb-222", uptime_s=5000,
            )
            self.assertEqual(rc, 6, out)
            self.assertFalse(info["cycled"])
            self.assertIn("NOT A FRESH BOOT", out)

        with tempfile.TemporaryDirectory() as td:
            rc2, out2, info2 = self._run_bootrun_auto(
                Path(td), probe_boot_id="boot-aaa-111", followup_boot_id="", followup_bid_rc=1, uptime_s=5000,
            )
            self.assertEqual(rc2, 6, out2)
            self.assertFalse(info2["cycled"])
            self.assertIn("NOT A FRESH BOOT", out2)

        # P1 #1: failed or mismatched follow-up boot_id on reuse path MUST refuse even when uptime is 30s (< FRESH_MAX)!
        with tempfile.TemporaryDirectory() as td:
            rc3, out3, info3 = self._run_bootrun_auto(
                Path(td), probe_boot_id="boot-aaa-111", followup_boot_id="", followup_bid_rc=1, uptime_s=30,
            )
            self.assertEqual(rc3, 6, out3)
            self.assertFalse(info3["cycled"])
            self.assertEqual(info3["remote_args"], "", "must NEVER fall back to uptime and dispatch runner")

        with tempfile.TemporaryDirectory() as td:
            rc4, out4, info4 = self._run_bootrun_auto(
                Path(td), probe_boot_id="boot-aaa-111", followup_boot_id="boot-ccc-333", followup_bid_rc=0, uptime_s=30,
            )
            self.assertEqual(rc4, 6, out4)
            self.assertFalse(info4["cycled"])
            self.assertEqual(info4["remote_args"], "")

    def test_dsov0_with_nonready_gfw_and_ensw1_emit_hold_without_power_cycle(self):
        # P1 #1: non-ready GFW (0x00 or 0x01) with DSOV=0 MUST return HOLD:DSOV=0 and NEVER call power_cycle
        for gfw_val in (0x00000000, 0x00000301):
            with self.subTest(gfw=hex(gfw_val)):
                with tempfile.TemporaryDirectory() as td:
                    rc, out, info = self._run_bootrun_auto(
                        Path(td), bar0_regs={0x118234: gfw_val, 0x820084: 0},
                    )
                    self.assertEqual(rc, 3, out)
                    self.assertFalse(info["cycled"], "DSOV=0 MUST NEVER call power_cycle")
                    self.assertIn("HOLD:DSOV=0", out)
                    self.assertEqual(
                        info["bar0_reads"],
                        ["OPEN_BAR0", "RD 0x820000", "RD 0x820040", "RD 0x820084"],
                        "must check DSOV BEFORE reading GFW",
                    )

        # P1 #1: EN_SW=1 MUST return HOLD:EN_SW and NEVER call power_cycle
        with tempfile.TemporaryDirectory() as td:
            rc2, out2, info2 = self._run_bootrun_auto(Path(td), bar0_regs={0x820040: 1})
            self.assertEqual(rc2, 3, out2)
            self.assertFalse(info2["cycled"], "EN_SW=1 MUST NEVER call power_cycle")
            self.assertIn("HOLD:EN_SW=0x00000001", out2)
            self.assertEqual(info2["bar0_reads"], ["OPEN_BAR0", "RD 0x820000", "RD 0x820040"])

    def test_post_temp_driver_reconfig_override_or_taint_marker_forces_cold_cycle_never_breaks_hold(self):
        # Loading nvidia.ko (--temp-driver memtest/media) writes RECONFIG_OVERRIDE=0xff across GPCs,
        # shifting TPC_STATUS/SM count and tainting the boot. NOCYCLE=auto MUST cold-cycle when DSOV=1/EN_SW=0,
        # while STILL refusing power_cycle (HOLD:DSOV=0) if a hold window is active.
        with tempfile.TemporaryDirectory() as td:
            rc, out, info = self._run_bootrun_auto(Path(td), bar0_regs={0x820A40: 0x000000FF})
            self.assertEqual(rc, 0, out)
            self.assertTrue(info["cycled"], "dirty RECONFIG_OVERRIDE must force cold power_cycle")
            self.assertIn("RECONFIG_OVERRIDE_DIRTY", out)

        with tempfile.TemporaryDirectory() as td:
            rc_h, out_h, info_h = self._run_bootrun_auto(
                Path(td), bar0_regs={0x820084: 0, 0x820A40: 0x000000FF},
            )
            self.assertEqual(rc_h, 3, out_h)
            self.assertFalse(info_h["cycled"], "DSOV=0 HOLD must NEVER power-cycle even if RECONFIG_OVERRIDE is non-zero")
            self.assertIn("HOLD:DSOV=0", out_h)

        with tempfile.TemporaryDirectory() as td:
            taint_f = Path(td) / "taint.boot_id"
            taint_f.write_text("boot-tainted-123\n", encoding="utf-8")
            rc_t, out_t, info_t = self._run_bootrun_auto(
                Path(td),
                probe_boot_id="boot-tainted-123",
                extra_env={"CIMP_TEMP_DRIVER_TAINT_FILE": str(taint_f)},
            )
            self.assertEqual(rc_t, 0, out_t)
            self.assertTrue(info_t["cycled"], "matching temp-driver taint marker must force cold power_cycle")
            self.assertIn("TEMP_DRIVER_TAINTED", out_t)

        with tempfile.TemporaryDirectory() as td:
            taint_f = Path(td) / "taint.boot_id"
            taint_f.write_text("older-boot-id\n", encoding="utf-8")
            rc_s, out_s, info_s = self._run_bootrun_auto(
                Path(td),
                probe_boot_id="fresh-boot-id",
                followup_boot_id="fresh-boot-id",
                extra_env={"CIMP_TEMP_DRIVER_TAINT_FILE": str(taint_f)},
            )
            self.assertEqual(rc_s, 0, out_s)
            self.assertFalse(info_s["cycled"], "stale taint marker from a prior boot must allow clean reuse")
            self.assertIn("skipping power cycle", out_s)

    def test_boot_budget_ledger_corrupt_stops_exhausted_cycles_and_never_deleted(self):
        # P1 #1 + P1 #4: corrupted ledger refuses reuse AND does NOT power-cycle
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "boot-budget.json").write_text("{corrupt", encoding="utf-8")
            rc, out, info = self._run_bootrun_auto(tdp)
            self.assertEqual(rc, 3, out)
            self.assertFalse(info["cycled"], "corrupt budget ledger must NOT power-cycle")
            self.assertIn("STOP:BUDGET_CORRUPT", out)

        # Exhausted ledger on matching boot_id forces a real power cycle
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "boot-budget.json").write_text(
                json.dumps({"schema": "cimp-boot-budget-v1", "boot_id": "boot-aaa-111", "bdf": "0000:05:00.0", "shots_reserved": 10}),
                encoding="utf-8",
            )
            rc2, out2, info2 = self._run_bootrun_auto(tdp, extra_env={"SHOTCAP": "10"})
            self.assertEqual(rc2, 0, out2)
            self.assertTrue(info2["cycled"], "exhausted budget ledger must force power_cycle")
            self.assertIn("BUDGET_EXHAUSTED", out2)

        # Under SHOTCAP with adaptive_shots.py: reuses boot, forwards CIMP_BOOT_BUDGET_PATH, NEVER deletes ledger
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bp = tdp / "boot-budget.json"
            bp.write_text(
                json.dumps({"schema": "cimp-boot-budget-v1", "boot_id": "boot-aaa-111", "bdf": "0000:05:00.0", "shots_reserved": 2}),
                encoding="utf-8",
            )
            rc3, out3, info3 = self._run_bootrun_auto(
                tdp,
                extra_env={"RUNNER": str(RUNNER / "adaptive_shots.py"), "SHOTCAP": "10"},
            )
            self.assertEqual(rc3, 0, out3)
            self.assertFalse(info3["cycled"])
            self.assertTrue(bp.exists(), "bootrun.sh must NEVER delete independent budget ledger")
            self.assertFalse(any("boot-budget.json" in c for c in info3["rm_cmds"]), info3["rm_cmds"])
            self.assertIn(str(bp), info3["remote_args"])


class TestAdaptiveAndHunterHardening(unittest.TestCase):
    """Real execution tests of tools/runner/adaptive_shots.py and tools/hunter/goldilocks_hunt.py."""

    def _run_adaptive_scripted(
        self,
        td: Path,
        shots_spec: list[dict],
        *,
        cfg: dict | None = None,
        extra_env: dict[str, str] | None = None,
        signal_after_shot: int = 0,
        signal_in_park: bool = False,
        fail_budget_write: bool = False,
        nack_on_shot: int = 0,
    ) -> tuple[int, str, list[str], dict | None]:
        ev_log = td / "events.log"
        state_path = (extra_env or {}).get("ADAPT_STATE") or str(td / "adaptive-state.json")
        win_path = (extra_env or {}).get("ADAPT_WIN") or str(td / "adaptive-win.json")
        spec_path = td / "shots_spec.json"
        spec_path.write_text(json.dumps(shots_spec), encoding="utf-8")

        fake_pkg = td / "fake_pkg"
        gpkg = fake_pkg / "ga100vfi"
        gpkg.mkdir(parents=True, exist_ok=True)
        (gpkg / "__init__.py").write_text("", encoding="utf-8")
        (gpkg / "_state.py").write_text(
            textwrap.dedent(
                """
                import json, os, signal
                LOG = os.environ["MOCK_EV_LOG"]
                SPEC = json.load(open(os.environ["MOCK_SPEC_PATH"], encoding="utf-8"))
                SIG_AFTER = int(os.environ.get("MOCK_SIG_AFTER", "0"))
                HEALTHY = {0x820000: 0xE0040000, 0x118234: 0x3FF, 0x820084: 1, 0x820070: 0x55, 0x8200FC: 0xFFFFFFFF, 0x820410: 1}
                idx = [-1]
                reset_seen = [False]
                open_cards = [0]
                def log(s):
                    with open(LOG, "a", encoding="utf-8") as fh:
                        fh.write(s + "\\n")
                def cur_spec():
                    if idx[0] < 0:
                        return {}
                    return SPEC[min(idx[0], len(SPEC) - 1)]
                """
            ).strip() + "\n",
            encoding="utf-8",
        )
        (gpkg / "bar0.py").write_text(
            textwrap.dedent(
                """
                from . import _state as st
                def restore(bdf="0000:05:00.0", wait_s=0.25, settle_s=0.15):
                    st.log("RESTORE")
                    sp = st.cur_spec()
                    if st.reset_seen[0]:
                        return sp.get("recover_link", True)
                    return sp.get("link_up", True)
                class Bar0:
                    def __init__(self, bdf="0000:05:00.0", size=16 << 20):
                        pass
                    def rd32(self, off):
                        st.log("RD %06x" % off)
                        sp = st.cur_spec()
                        table = sp.get("after_reset_regs") if st.reset_seen[0] else sp.get("regs")
                        table = table or {}
                        key = "0x%x" % off
                        if key in table:
                            val = table[key]
                            if val == "ERR":
                                raise OSError("simulated BAR0 read error at %s" % key)
                            return int(val)
                        return st.HEALTHY[off]
                    def close(self): pass
                    def __enter__(self): return self
                    def __exit__(self, *a): pass
                """
            ).strip() + "\n",
            encoding="utf-8",
        )
        (gpkg / "glitch.py").write_text(
            textwrap.dedent(
                """
                import os, signal
                from dataclasses import dataclass
                from . import _state as st
                @dataclass
                class Attempt:
                    v_dip_mv: int = 350; t_dip_us: int = -60; v_restore_mv: int = 650; t_restore_us: int = -20
                    t_revert_us: int = 0; fast: int = 1; hold_ms: int = 0; pulses: int = 1
                    pw: int = 198; gap: int = 150; delay: int = 117; revert: int = 0
                @dataclass
                class Report:
                    pwd: bool; e1: int; nvvdd: float; writes_failed: int; raw: str
                class Card:
                    def __init__(self, port="/dev/ttyACM0", baud=115200):
                        st.open_cards[0] += 1
                    def close(self):
                        st.open_cards[0] -= 1
                    def status(self):
                        return "clk=400 MHz fw=lab-psr1-push2-debug"
                    def cmd(self, line, wait=0.3, total=3.0, until=None):
                        st.log("SER " + line)
                        if line == "u":
                            return "unlock MATCH wp=00 cfg=1229"
                        if line == "r":
                            st.reset_seen[0] = True
                            return "PEX_RST_BUF* low 100 ms\\r\\nreleased"
                        return "ok"
                    def read(self, addr, reg, n):
                        val = {0x79: 0x2C00, 0x8B: 713, 0x13: 0, 0x46: 0x1229, 0x7E: 8, 0x88: 0x2F00, 0x8D: 0x170}[reg]
                        return val.to_bytes(n, "little")
                    def attempt(self, a):
                        st.idx[0] += 1
                        st.reset_seen[0] = False
                        st.log("SHOT %d v=%d" % (st.idx[0], a.v_dip_mv))
                        if int(os.environ.get("MOCK_NACK_SHOT", "0")) == (st.idx[0] + 1):
                            raise IOError("simulated serial nack")
                        if st.SIG_AFTER and (st.idx[0] + 1) == st.SIG_AFTER:
                            os.kill(os.getpid(), signal.SIGTERM)
                        raw = "release_at=0 scheduled=0 via=alarm\\nglitch done pwd=1 e1=0xc2fa writes_failed=0"
                        return Report(True, 0xC2FA, 0.7, 0, raw)
                """
            ).strip() + "\n",
            encoding="utf-8",
        )
        driver = td / "run_adapt_driver.py"
        driver.write_text(
            textwrap.dedent(
                """
                import errno, os, runpy, signal, subprocess, sys, time
                sys.path.insert(0, os.environ["MOCK_FAKE_PKG"])
                from ga100vfi import _state as st
                if os.environ.get("MOCK_FAIL_BUDGET_WRITE") == "1":
                    _real_replace = os.replace
                    _bpath = os.environ.get("CIMP_BOOT_BUDGET_PATH", "")
                    def _fail_replace(src_p, dst_p):
                        if str(dst_p) == _bpath:
                            raise OSError(errno.ENOSPC, "simulated ENOSPC writing boot budget")
                        return _real_replace(src_p, dst_p)
                    os.replace = _fail_replace
                def _fake_run(cmd, *a, **kw):
                    if any(str(x).endswith("park.py") for x in cmd):
                        st.log("PARK")
                        if os.environ.get("MOCK_SIG_IN_PARK") == "1":
                            os.kill(os.getpid(), signal.SIGTERM)
                        return subprocess.CompletedProcess(cmd, int(os.environ.get("MOCK_PARK_RC", "0")), stdout="park: ok\\n", stderr="")
                    raise AssertionError("unexpected subprocess %r" % (cmd,))
                subprocess.run = _fake_run
                time.sleep = lambda _s: None
                runner = sys.argv[1]
                sys.argv = [runner] + sys.argv[2:]
                runpy.run_path(runner, run_name="__main__")
                """
            ).strip() + "\n",
            encoding="utf-8",
        )

        env = {
            k: v for k, v in os.environ.items()
            if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_", "STALL_", "SHOOT_"))
        }
        budget_path = (extra_env or {}).get("CIMP_BOOT_BUDGET_PATH") or str(td / "boot-budget.json")
        env.update({
            "MOCK_FAKE_PKG": str(fake_pkg),
            "MOCK_EV_LOG": str(ev_log),
            "MOCK_SPEC_PATH": str(spec_path),
            "MOCK_SIG_AFTER": str(signal_after_shot),
            "MOCK_SIG_IN_PARK": "1" if signal_in_park else "0",
            "MOCK_FAIL_BUDGET_WRITE": "1" if fail_budget_write else "0",
            "MOCK_NACK_SHOT": str(nack_on_shot),
            "VFI_BDF": "0000:05:00.0",
            "VFI_PORT": "/dev/null",
            "VFI_PICO_LOCK": str(td / "pico.lock"),
            "VFI_BOOT_ID": "test-boot-1",
            "CIMP_BOOT_BUDGET_PATH": str(budget_path),
            "FLOOR": "338",
            "SHOTCAP": "4",
            "GFW_WAIT": "0.01",
            "RESTORE_WAIT": "0.05",
            "ADAPT_STATE": state_path,
            "ADAPT_WIN": win_path,
        })
        if extra_env:
            env.update({k: str(v) for k, v in extra_env.items()})
        run_cfg = cfg or {"mode": "fast3d", "min_v": 338, "max_v": 406, "allow_overlap": False, "seed": 7}
        p = subprocess.run(
            [sys.executable, "-I", str(driver), str(RUNNER / "adaptive_shots.py"), "card A", json.dumps(run_cfg)],
            env=env, cwd=str(td), capture_output=True, text=True, timeout=30,
        )
        events = ev_log.read_text(encoding="utf-8").splitlines() if ev_log.exists() else []
        saved_state = json.loads(Path(state_path).read_text(encoding="utf-8")) if Path(state_path).exists() else None
        return p.returncode, p.stdout + p.stderr, events, saved_state

    def test_incomplete_stall_read_stops_and_refuses_pex_rst(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, evs, _ = self._run_adaptive_scripted(
                Path(td),
                [{"regs": {"0x118234": 0x0, "0x820084": 1, "0x820070": "ERR"}}],
                extra_env={"STALL_RESET_MAX": "4"},
            )
            self.assertEqual(rc, 11, out)
            self.assertIn("incomplete stall", out)
            self.assertNotIn("SER r", evs, "must NEVER issue PEX_RST on incomplete stall read")

    def test_dsov0_with_subsequent_read_failure_returns_possible_dsov0_hold_and_hunter_stops(self):
        for fail_val in ("ERR", 0xBADF1701, 0xFFFFFFFF):
            with self.subTest(crc_val=fail_val):
                with tempfile.TemporaryDirectory() as td:
                    rc, out, evs, _ = self._run_adaptive_scripted(
                        Path(td),
                        [{"regs": {"0x118234": 0x0, "0x820084": 0, "0x820070": fail_val}}],
                        extra_env={"STALL_RESET_MAX": "4"},
                    )
                    self.assertEqual(rc, 19, out)
                    self.assertIn("POSSIBLE_DSOV0_HOLD", out)
                    self.assertNotIn("SER r", evs, "must NEVER PEX_RST on dsov0_unconfirmed")
                    self.assertNotIn("PARK", evs, "must NEVER park on POSSIBLE_DSOV0_HOLD")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fake_br = tdp / "bootrun.sh"
            calls = tdp / "calls.txt"
            _write_exec(
                fake_br,
                "#!/bin/bash\n"
                "echo \"${NOCYCLE:-unset}\" >> %r\n"
                "echo 'POSSIBLE_DSOV0_HOLD: DSOV=0 observed with incomplete follow-up; operator review required'\n"
                "exit 19\n" % str(calls),
            )
            plan_p = tdp / "plan.json"
            plan_p.write_text(json.dumps({
                "phase": "adaptive", "label": "adaptive turbo",
                "adaptive": {"adaptive": True, "mode": "turbo", "min_v": 338, "max_v": 406, "seed_delay": 117, "seed_pw": 198, "budget": 50},
                "env": {"FLOOR": 338, "SHOTCAP": 50},
            }), encoding="utf-8")
            p = subprocess.run(
                [sys.executable, "-I", str(HUNTER / "goldilocks_hunt.py"), "run", str(plan_p),
                 "--card", "t", "--execute", "--bootrun", str(fake_br), "--log-dir", str(tdp / "logs")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
            self.assertIn("POSSIBLE_DSOV0_HOLD", p.stdout)
            self.assertEqual(calls.read_text(encoding="utf-8").splitlines(), ["auto"], "hunter must NOT power-cycle after POSSIBLE_DSOV0_HOLD")

    def test_unresolved_gfw_stalls_never_issue_pex_rst_and_stop_cleanly_rc11(self):
        # P1 #3: BOTH GFW=0x01 AND non-0x01 unresolved stalls NEVER call recovery_reset(), even if STALL_RESET_MAX=4
        for gfw_val in (0x00000301, 0x00000000):
            with self.subTest(gfw=hex(gfw_val)):
                with tempfile.TemporaryDirectory() as td:
                    rc, out, evs, _ = self._run_adaptive_scripted(
                        Path(td),
                        [{"regs": {"0x118234": gfw_val, "0x820084": 1, "0x820070": 0x75, "0x820410": 0}}],
                        extra_env={"SHOTCAP": "3", "STALL_RESET_MAX": "4"},
                    )
                    self.assertEqual(rc, 11, out)
                    self.assertNotIn("SER r", evs, "must NEVER issue un-interlocked PEX_RST on unresolved stall")
                    self.assertIn("refusing in-boot PEX_RST", out)

    def test_poison_recorded_as_over_in_planner(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, _evs, _st = self._run_adaptive_scripted(
                Path(td),
                [
                    {"regs": {}},
                    {"regs": {"0x820000": 0xBADF510E}, "after_reset_regs": {}},
                    {"regs": {}},
                ],
                extra_env={"SHOTCAP": "3", "POISON_RESET": "1", "POISON_STREAK": "4"},
            )
            self.assertEqual(rc, 0, out)
            self.assertIn("outcome=over", out)

    def test_stop_flag_and_skipped_park_never_return_clean_done(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, evs, _ = self._run_adaptive_scripted(
                Path(td),
                [{"regs": {}}, {"regs": {}}, {"regs": {}}],
                extra_env={"SHOTCAP": "3"},
                signal_after_shot=1,
            )
            self.assertEqual(rc, 17, out)
            self.assertIn("STOPPED:", out)
            self.assertNotIn("sequence exhausted", out)
            self.assertIn("PARK", evs)

        with tempfile.TemporaryDirectory() as td:
            rc2, out2, evs2, _ = self._run_adaptive_scripted(
                Path(td),
                [{"regs": {"0x118234": 0x0, "0x820084": 1, "0x820070": 0x75, "0x820410": 0}}],
                extra_env={"SHOTCAP": "1", "SHOOT_THROUGH_STALLS": "1", "STALLRUN": "5"},
            )
            self.assertEqual(rc2, 18, out2)
            self.assertNotIn("sequence exhausted", out2)
            self.assertNotIn("PARK", evs2)

        self.assertEqual(gh.classify_boot("STOPPED: signal received\n", 17)[0], "stopped")
        self.assertEqual(gh.classify_boot("STOP: park skipped\n", 18)[0], "unparked")

    def test_signal_delivered_inside_final_park_returns_rc17_and_stops_hunter(self):
        # P1 #2: SIGTERM arriving during final park() MUST return rc=17 STOPPED (NEVER sequence exhausted / 0)
        with tempfile.TemporaryDirectory() as td:
            rc, out, evs, _ = self._run_adaptive_scripted(
                Path(td),
                [{"regs": {}}],
                extra_env={"SHOTCAP": "1"},
                signal_in_park=True,
            )
            self.assertEqual(rc, 17, out)
            self.assertIn("STOPPED:", out)
            self.assertNotIn("sequence exhausted", out)
            self.assertIn("PARK", evs)
            self.assertEqual(gh.classify_boot(out, rc)[0], "stopped")

        # Verify goldilocks_hunt.py stops on rc=17 from park-phase SIGTERM and NEVER starts a second boot
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fake_br = tdp / "bootrun.sh"
            calls = tdp / "calls.txt"
            _write_exec(
                fake_br,
                "#!/bin/bash\n"
                "echo boot >> %r\n"
                "echo 'STOPPED: signal received (1 shots this invocation, 1/1 this boot, park_ok=1)'\n"
                "exit 17\n" % str(calls),
            )
            plan_p = tdp / "plan.json"
            plan_p.write_text(json.dumps({
                "phase": "adaptive", "label": "adaptive turbo",
                "adaptive": {"adaptive": True, "mode": "turbo", "min_v": 338, "max_v": 406, "seed_delay": 117, "seed_pw": 198, "budget": 50},
                "env": {"FLOOR": 338, "SHOTCAP": 50},
            }), encoding="utf-8")
            p = subprocess.run(
                [sys.executable, "-I", str(HUNTER / "goldilocks_hunt.py"), "run", str(plan_p),
                 "--card", "t", "--execute", "--bootrun", str(fake_br), "--log-dir", str(tdp / "logs")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            self.assertEqual(calls.read_text(encoding="utf-8").splitlines(), ["boot"])

    def test_independent_boot_budget_ledger_reserves_before_shot_survives_state_delete_and_fails_closed(self):
        # P1 #4: reserve BEFORE shot dispatch, survive adaptive-state.json deletion, abort on OSError/malformed/missing boot_id
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            state_f = tdp / "shared-state.json"
            budget_f = tdp / "independent-budget.json"
            bid_f = tdp / "boot_id"
            bid_f.write_text("boot-same-1\n", encoding="utf-8")

            # Run 1: fire 2 shots then stop on SIGTERM -> ledger records 2
            rc1, out1, evs1, st1 = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}, {"regs": {}}, {"regs": {}}],
                extra_env={
                    "ADAPT_STATE": str(state_f),
                    "CIMP_BOOT_BUDGET_PATH": str(budget_f),
                    "CIMP_BOOT_ID_PATH": str(bid_f),
                    "SHOTCAP": "4",
                },
                signal_after_shot=2,
            )
            self.assertEqual(rc1, 17, out1)
            self.assertEqual(len([e for e in evs1 if e.startswith("SHOT ")]), 2)
            self.assertEqual(json.loads(budget_f.read_text(encoding="utf-8"))["shots_reserved"], 2)

            # DELETE adaptive-state.json completely -> Run 2 on SAME boot_id MUST still only allow 2 more shots!
            state_f.unlink(missing_ok=True)
            (tdp / "events.log").unlink(missing_ok=True)
            rc2, out2, evs2, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}, {"regs": {}}, {"regs": {}}, {"regs": {}}],
                extra_env={
                    "ADAPT_STATE": str(state_f),
                    "CIMP_BOOT_BUDGET_PATH": str(budget_f),
                    "CIMP_BOOT_ID_PATH": str(bid_f),
                    "SHOTCAP": "4",
                },
            )
            self.assertEqual(rc2, 0, out2)
            self.assertEqual(len([e for e in evs2 if e.startswith("SHOT ")]), 2, "must enforce remaining 2 shots despite deleted state")
            self.assertEqual(json.loads(budget_f.read_text(encoding="utf-8"))["shots_reserved"], 4)

            # Run 3 on SAME boot_id at SHOTCAP -> aborts non-zero (rc=9) with 0 shots dispatched
            (tdp / "events.log").unlink(missing_ok=True)
            rc3, out3, evs3, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}],
                extra_env={
                    "ADAPT_STATE": str(state_f),
                    "CIMP_BOOT_BUDGET_PATH": str(budget_f),
                    "CIMP_BOOT_ID_PATH": str(bid_f),
                    "SHOTCAP": "4",
                },
            )
            self.assertEqual(rc3, 9, out3)
            self.assertEqual([e for e in evs3 if e.startswith("SHOT ")], [], "must fire 0 shots once budget exhausted")

            # New physical boot_id resets budget cleanly to 0 and reserves BEFORE nack
            bid_f.write_text("boot-new-2\n", encoding="utf-8")
            (tdp / "events.log").unlink(missing_ok=True)
            rc_nack, out_nack, evs_nack, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}],
                extra_env={
                    "ADAPT_STATE": str(state_f),
                    "CIMP_BOOT_BUDGET_PATH": str(budget_f),
                    "CIMP_BOOT_ID_PATH": str(bid_f),
                    "SHOTCAP": "4",
                },
                nack_on_shot=1,
            )
            self.assertEqual(rc_nack, 11, out_nack)
            self.assertEqual(json.loads(budget_f.read_text(encoding="utf-8"))["shots_reserved"], 1, "shot MUST be reserved BEFORE dispatch")

        # OSError during budget ledger write aborts BEFORE firing any shot
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            rc_io, out_io, evs_io, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}],
                extra_env={"SHOTCAP": "4"},
                fail_budget_write=True,
            )
            self.assertEqual(rc_io, 9, out_io)
            self.assertEqual([e for e in evs_io if e.startswith("SHOT ")], [], "must NOT fire shot if budget reservation fails")
            self.assertIn("failed to persist per-boot safety budget", out_io)

        # Malformed ledger JSON fails closed (0 shots, never resets to 0)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bad_b = tdp / "bad-budget.json"
            bad_b.write_text("{malformed", encoding="utf-8")
            rc_bad, out_bad, evs_bad, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}],
                extra_env={"CIMP_BOOT_BUDGET_PATH": str(bad_b), "SHOTCAP": "4"},
            )
            self.assertEqual(rc_bad, 9, out_bad)
            self.assertEqual([e for e in evs_bad if e.startswith("SHOT ")], [])
            self.assertIn("budget ledger error", out_bad)

        # Unreadable CIMP_BOOT_ID_PATH fails closed (0 shots)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            rc_nb, out_nb, evs_nb, _ = self._run_adaptive_scripted(
                tdp,
                [{"regs": {}}],
                extra_env={"CIMP_BOOT_ID_PATH": str(tdp / "missing-boot-id"), "SHOTCAP": "4"},
            )
            self.assertEqual(rc_nb, 9, out_nb)
            self.assertEqual([e for e in evs_nb if e.startswith("SHOT ")], [])
            self.assertIn("boot_id unreadable", out_nb)

    def test_hunter_boot2_after_done_forces_nocycle0_and_respects_force_cycle_and_stall_reset_max(self):
        def _drive_hunter(td: Path, boots: list[dict], extra_args: list[str] = (), extra_env: dict | None = None, plan_env: dict | None = None):
            fake_br = td / "bootrun.sh"
            calls = td / "calls.txt"
            boots_f = td / "boots.json"
            boots_f.write_text(json.dumps(boots), encoding="utf-8")
            _write_exec(
                fake_br,
                "#!/bin/bash\n"
                "n=$(cat \"$FAKE_DIR/n\" 2>/dev/null || echo 0); echo $((n+1)) > \"$FAKE_DIR/n\"\n"
                "echo \"${NOCYCLE:-unset} ${STALL_RESET_MAX:-unset} ${CIMP_CYCLE_CAUSE:-unset}\" >> \"$FAKE_DIR/calls.txt\"\n"
                "exec %r -c 'import json,sys; b=json.load(open(sys.argv[1]))[int(sys.argv[2])]; sys.stdout.write(b[\"out\"]); sys.exit(b[\"rc\"])' \"$FAKE_DIR/boots.json\" \"$n\"\n"
                % sys.executable,
            )
            pe = {"FLOOR": 338, "SHOTCAP": 50, "POISON_STREAK": 4}
            if plan_env:
                pe.update(plan_env)
            plan_p = td / "plan.json"
            plan_p.write_text(json.dumps({
                "phase": "adaptive", "label": "adaptive turbo",
                "adaptive": {"adaptive": True, "mode": "turbo", "min_v": 338, "max_v": 406, "seed_delay": 117, "seed_pw": 198, "budget": 50},
                "env": pe,
            }), encoding="utf-8")
            env = dict(os.environ, FAKE_DIR=str(td))
            if extra_env:
                env.update(extra_env)
            p = subprocess.run(
                [sys.executable, "-I", str(HUNTER / "goldilocks_hunt.py"), "run", str(plan_p),
                 "--card", "t", "--execute", "--bootrun", str(fake_br), "--log-dir", str(td / "logs")] + list(extra_args),
                env=env, capture_output=True, text=True, timeout=30,
            )
            got = [ln.split(" ") for ln in calls.read_text(encoding="utf-8").splitlines()] if calls.exists() else []
            return p.returncode, p.stdout + p.stderr, got

        boots_3 = [
            {"out": "sequence exhausted, no hold (50 shots)\nRESULT: sequence exhausted (runner rc 0)\n", "rc": 0},
            {"out": "TIPPED at step 0 shot 1 (v=350): lost (link not restored). Power cycle\nRESULT: TIPPED (runner rc 10)\n", "rc": 10},
            {"out": ">>> GOLDILOCKS HELD on card t at adaptive shot 2\n", "rc": 0},
        ]
        with tempfile.TemporaryDirectory() as td:
            rc, out, got = _drive_hunter(Path(td), boots_3, extra_env={"STALL_RESET_MAX": "8"}, plan_env={"STALL_RESET_MAX": 0})
            self.assertEqual(rc, 4, out)
            self.assertEqual([g[0] for g in got], ["auto", "0", "0"])
            self.assertEqual([g[1] for g in got], ["0", "0", "0"])
            self.assertEqual([g[2] for g in got[1:]], ["followup_policy", "followup_policy"])

        with tempfile.TemporaryDirectory() as td:
            rc2, out2, got2 = _drive_hunter(Path(td), boots_3[:1] + boots_3[2:], extra_args=["--force-cycle"])
            self.assertEqual(rc2, 4, out2)
            self.assertEqual([g[0] for g in got2], ["0", "0"])
            self.assertEqual([g[2] for g in got2], ["force_option", "followup_policy"])

        with tempfile.TemporaryDirectory() as td:
            rc3, out3, got3 = _drive_hunter(Path(td), boots_3[2:], extra_env={"NOCYCLE": "0"})
            self.assertEqual(rc3, 4, out3)
            self.assertEqual([g[0] for g in got3], ["0"])
            self.assertEqual(got3[0][2], "caller_setting")

        with tempfile.TemporaryDirectory() as td:
            rc, out, got = _drive_hunter(Path(td), boots_3[2:], plan_env={"NOCYCLE": "0"})
            self.assertEqual(rc, 4, out)
            self.assertEqual(got[0][2], "plan_setting")

        for bad_boot in (
            {"out": "STOPPED: signal received\n", "rc": 17},
            {"out": "STOP: park skipped\n", "rc": 18},
        ):
            with self.subTest(rc=bad_boot["rc"]):
                with tempfile.TemporaryDirectory() as td:
                    rc4, out4, got4 = _drive_hunter(Path(td), [bad_boot, boots_3[2]])
                    self.assertEqual(rc4, 3, out4)
                    self.assertEqual(len(got4), 1)


    def test_media_probe_and_wrapper_wake_pci_pm_before_bar0_and_after_unload(self):
        """Regression: fresh cold-booted native A100 0x20b5 (bound=none) leaves PCI runtime PM
        suspended so BAR0 reads 0xffffffff unless power/control=on, enable=1, and COMMAND|=0x6 are
        applied in both DRIVER_STATE_PY and TEMP_DRIVER_WRAPPER_SH."""
        self.assertIn("power/control", cm.DRIVER_STATE_PY)
        self.assertIn("COMMAND=0x0006:0x0006", cm.DRIVER_STATE_PY)
        self.assertIn("power/control", cm.TEMP_DRIVER_WRAPPER_SH)
        self.assertIn("COMMAND=0x0006:0x0006", cm.TEMP_DRIVER_WRAPPER_SH)
        # Guard sysfs enable write so repeated probes do not leak kernel PCI enable_cnt
        self.assertIn('read().strip() == "0"', cm.DRIVER_STATE_PY)
        self.assertIn('bound_driver", "") in ("", "pci-stub")', cm.DRIVER_STATE_PY)
        self.assertIn('= "0"', cm.TEMP_DRIVER_WRAPPER_SH)
        # Pre-load REFUSED errors display MEDIA / ECC TEST: REFUSED (not DRIVER NOT LOADED)
        ref_lines = cm.format_media_summary_lines({
            "pass": False, "driver_not_loaded": True,
            "errors": ["REFUSED: live bench die-ID check failed (rc=5)"], "report": {},
        })
        self.assertEqual(ref_lines[0], "MEDIA / ECC TEST: REFUSED")



class TestCmpFirmwareHwEccAndAutoFfmpeg(unittest.TestCase):
    """CMP firmware (0x20c2/0x2082) telemetry, older nvidia-smi fallback, BAR0 HW ECC, and static ffmpeg fetch."""

    def test_cmp_firmware_media_only_and_hw_ecc_matrix(self):
        for cmp_did in ("0x20c2", "0x2082"):
            with self.subTest(cmp_did=cmp_did, mode="media_only_na"):
                d = _good_report(did=cmp_did, include_ecc=False, ecc_current="[N/A]")
                d["post_health"]["ecc_current"] = "[N/A]"
                d["post_health"]["ecc_uncorr_dram_post"] = "[N/A]"
                d["post_health"]["ecc_uncorr_sram_post"] = "[N/A]"
                d["post_health"]["remapped_fail_post"] = "[N/A]"
                ok, errs = cm.evaluate_media_test_report(d, ["nvdec", "nvjpg_ofa"], expect_bdf="0000:0c:00.0", expect_min_nvdec=5)
                self.assertTrue(ok, errs)

            with self.subTest(cmp_did=cmp_did, mode="media_only_remap_yes"):
                d = _good_report(did=cmp_did, include_ecc=False, ecc_current="[N/A]")
                d["post_health"]["ecc_current"] = "[N/A]"
                d["post_health"]["remapped_fail_post"] = "Yes"
                ok, _ = cm.evaluate_media_test_report(d, ["nvdec", "nvjpg_ofa"], expect_bdf="0000:0c:00.0")
                self.assertFalse(ok)

            with self.subTest(cmp_did=cmp_did, mode="hw_ecc_enabled_cmp"):
                d = _good_report(did=cmp_did, include_ecc=True, ecc_current="Enabled")
                d["ecc"]["pre"]["remapped_fail"] = "[N/A]"
                d["ecc"]["pre"]["remapped_uncorr"] = "[N/A]"
                d["ecc"]["pre"]["remapped_corr"] = "[N/A]"
                d["ecc"]["post"]["remapped_fail"] = "[N/A]"
                d["ecc"]["post"]["remapped_uncorr"] = "[N/A]"
                d["ecc"]["post"]["remapped_corr"] = "[N/A]"
                d["post_health"]["remapped_fail_post"] = "[N/A]"
                d["ecc"]["bar0_hw_ecc"] = {
                    "sampled": True,
                    "feature_readout": "0xec8ff233",
                    "ecc_dram_enabled": True,
                    "fbpa_ecc_ctrl": "0x00000041",
                    "fbpa_master_en": True,
                    "hw_ecc_active": True,
                }
                ok, errs = cm.evaluate_media_test_report(d, ["nvdec", "nvjpg_ofa", "ecc"], expect_bdf="0000:0c:00.0", expect_min_nvdec=5)
                self.assertTrue(ok, errs)
                summary = "\n".join(cm.format_media_summary_lines({"pass": True, "report": d}))
                self.assertIn("BAR0_HW_ECC=DRAM:1/FBPA:1", summary)
                self.assertIn("remap_fail=N/A(CMP)", summary)

            with self.subTest(cmp_did=cmp_did, mode="bar0_hw_ecc_mismatch"):
                d = _good_report(did=cmp_did, include_ecc=True, ecc_current="Enabled")
                d["ecc"]["pre"]["remapped_fail"] = "[N/A]"
                d["ecc"]["post"]["remapped_fail"] = "[N/A]"
                d["post_health"]["remapped_fail_post"] = "[N/A]"
                d["ecc"]["bar0_hw_ecc"] = {
                    "sampled": True,
                    "feature_readout": "0xec8ef233",
                    "ecc_dram_enabled": False,
                    "fbpa_ecc_ctrl": "0x00000040",
                    "fbpa_master_en": False,
                    "hw_ecc_active": False,
                }
                ok, errs = cm.evaluate_media_test_report(d, ["ecc"], expect_bdf="0000:0c:00.0")
                self.assertFalse(ok)
                self.assertTrue(any("BAR0 HW ECC mismatch" in e for e in errs), errs)

            with self.subTest(cmp_did=cmp_did, mode="ecc_na_allow_disabled"):
                d = _good_report(did=cmp_did, include_ecc=True, ecc_current="[N/A]")
                d["ecc"]["ecc_current"] = "[N/A]"
                d["ecc"]["ecc_post_current"] = "[N/A]"
                for side in ("pre", "post"):
                    d["ecc"][side]["ecc_current"] = "[N/A]"
                    d["ecc"][side]["uncorr_dram"] = "[N/A]"
                    d["ecc"][side]["uncorr_sram"] = "[N/A]"
                    d["ecc"][side]["corr_dram"] = "[N/A]"
                    d["ecc"][side]["corr_sram"] = "[N/A]"
                    d["ecc"][side]["remapped_fail"] = "[N/A]"
                d["post_health"]["ecc_current"] = "[N/A]"
                d["post_health"]["ecc_uncorr_dram_post"] = "[N/A]"
                d["post_health"]["ecc_uncorr_sram_post"] = "[N/A]"
                d["post_health"]["remapped_fail_post"] = "[N/A]"
                ok_strict, _ = cm.evaluate_media_test_report(d, ["ecc"], expect_bdf="0000:0c:00.0", allow_ecc_disabled=False)
                self.assertFalse(ok_strict)
                ok_allow, errs_allow = cm.evaluate_media_test_report(d, ["ecc"], expect_bdf="0000:0c:00.0", allow_ecc_disabled=True)
                self.assertTrue(ok_allow, errs_allow)

        d_a100 = _good_report(did="0x20b5", include_ecc=True, ecc_current="[N/A]")
        d_a100["ecc"]["ecc_current"] = "[N/A]"
        d_a100["ecc"]["ecc_post_current"] = "[N/A]"
        d_a100["ecc"]["pre"]["ecc_current"] = "[N/A]"
        d_a100["ecc"]["post"]["ecc_current"] = "[N/A]"
        d_a100["post_health"]["ecc_current"] = "[N/A]"
        ok_a100, _ = cm.evaluate_media_test_report(d_a100, ["ecc"], expect_bdf="0000:0c:00.0", allow_ecc_disabled=True)
        self.assertFalse(ok_a100)

    def test_probe_older_nvidia_smi_fallback_and_monotonic_dmesg(self):
        self.assertIn('run_cmd(["dmesg"], timeout=15)', cm.MEDIA_PROBE_PY)
        self.assertIn('for cmd in (["dmesg"], ["dmesg", "--time-format", "iso"]):', cm.TEMP_DRIVER_WRAPPER_SH)

        ns = {"re": __import__("re"), "CMP_DIDS": {"0x20c2", "0x2082"}}
        m_start = cm.MEDIA_PROBE_PY.index("def is_na_telemetry(")
        m_end = cm.MEDIA_PROBE_PY.index("report = {")
        snippet = cm.MEDIA_PROBE_PY[m_start:m_end]

        def _fake_run_cmd(cmd, env=None, timeout=120):
            joined = " ".join(cmd)
            if "remapped_rows.failure" in joined:
                return 2, "", 'Field "remapped_rows.failure" is not a valid field to query.'
            if "--query-gpu=" in joined:
                return 0, "Enabled, Enabled, 0, 0, 0, 0\n", ""
            if "-q" in cmd:
                mode = ns.get("_q_mode")
                if mode == "cmp_na":
                    return 0, "    Remapped Rows                                      : N/A\n", ""
                if mode == "cmp_missing":
                    return 0, "    GPU 00000000:01:00.0\n    Product Name : NVIDIA CMP 170HX\n", ""
                if mode == "a100_ok":
                    return 0, (
                        "    Remapped Rows\n"
                        "        Correctable Error                              : 0\n"
                        "        Uncorrectable Error                            : 0\n"
                        "        Pending                                        : No\n"
                        "        Remapping Failure Occurred                     : No\n"
                    ), ""
                if mode == "a100_fail":
                    return 0, (
                        "    Remapped Rows\n"
                        "        Correctable Error                              : 0\n"
                        "        Uncorrectable Error                            : 4\n"
                        "        Pending                                        : No\n"
                        "        Remapping Failure Occurred                     : Yes\n"
                    ), ""
            return 1, "", "unexpected"

        ns["run_cmd"] = _fake_run_cmd
        exec(compile(snippet, "<probe_helpers>", "exec"), ns)

        ns["_q_mode"] = "cmp_na"
        ok1, d1, e1 = ns["query_ecc_snapshot"](0, "0x20c2")
        self.assertTrue(ok1, e1)
        self.assertEqual(d1["ecc_current"], "Enabled")
        self.assertEqual(d1["remapped_fail"], "N/A")
        self.assertEqual(d1["query_fallback"], "nvidia-smi -q")
        self.assertTrue(ns["is_healthy_remapped_fail"](d1["remapped_fail"], "0x20c2"))
        self.assertFalse(ns["is_healthy_remapped_fail"](d1["remapped_fail"], "0x20b5"))

        ns["_q_mode"] = "cmp_missing"
        ok1b, d1b, e1b = ns["query_ecc_snapshot"](0, "0x20c2")
        self.assertTrue(ok1b, e1b)
        self.assertEqual(d1b["remapped_fail"], "[N/A]")
        self.assertTrue(ns["is_healthy_remapped_fail"](d1b["remapped_fail"], "0x20c2"))
        ok1c, d1c, _ = ns["query_ecc_snapshot"](0, "0x20b5")
        self.assertTrue(ok1c)
        self.assertEqual(d1c["remapped_fail"], "")
        self.assertFalse(ns["is_healthy_remapped_fail"](d1c["remapped_fail"], "0x20b5"))

        ns["_q_mode"] = "a100_ok"
        ok2, d2, e2 = ns["query_ecc_snapshot"](0, "0x20b5")
        self.assertTrue(ok2, e2)
        self.assertEqual(d2["remapped_fail"], "No")
        self.assertTrue(ns["is_healthy_remapped_fail"](d2["remapped_fail"], "0x20b5"))

        ns["_q_mode"] = "a100_fail"
        ok3, d3, e3 = ns["query_ecc_snapshot"](0, "0x20b5")
        self.assertTrue(ok3, e3)
        self.assertEqual(d3["remapped_fail"], "Yes")
        self.assertFalse(ns["is_healthy_remapped_fail"](d3["remapped_fail"], "0x20b5"))

    def test_ffmpeg_fetch_verify_extract_security_and_bench_stage(self):
        import hashlib as _hashlib
        import tarfile as _tarfile

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            mirror = tdp / "mirror"
            cache = tdp / "cache"
            mirror.mkdir()

            elf_payload = b"\x7fELF" + b"\x02\x01\x01\x00" + (b"\x90" * 2048)
            arch_path = mirror / "ffmpeg-test-linux64-gpl.tar.xz"
            with _tarfile.open(arch_path, "w:xz") as tf:
                ti = _tarfile.TarInfo("ffmpeg-test-linux64-gpl/bin/ffmpeg")
                ti.size = len(elf_payload)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(elf_payload))
            arch_sha = _hashlib.sha256(arch_path.read_bytes()).hexdigest()
            (mirror / "checksums.sha256").write_text(
                f"{'0' * 64}  other-file.tar.xz\n{arch_sha}  ffmpeg-test-linux64-gpl.tar.xz\n",
                encoding="utf-8",
            )

            self.assertEqual(
                cm.parse_checksums_sha256((mirror / "checksums.sha256").read_text(), "ffmpeg-test-linux64-gpl.tar.xz"),
                arch_sha,
            )

            with self.assertRaises(ValueError):
                cm.ensure_ffmpeg(cache_dir=cache, url="http://example.com/ffmpeg.tar.xz", expected_sha256=arch_sha)

            with self.assertRaises(ValueError):
                cm.extract_ffmpeg_from_archive(arch_path, dest_dir=cache, expected_archive_sha256="a" * 64)

            evil_arch = mirror / "evil.tar.xz"
            with _tarfile.open(evil_arch, "w:xz") as tf:
                ti = _tarfile.TarInfo("../bin/ffmpeg")
                ti.size = len(elf_payload)
                tf.addfile(ti, io.BytesIO(elf_payload))
            evil_sha = _hashlib.sha256(evil_arch.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                cm.extract_ffmpeg_from_archive(evil_arch, dest_dir=cache, expected_archive_sha256=evil_sha)

            bad_elf = mirror / "badelf.tar.xz"
            with _tarfile.open(bad_elf, "w:xz") as tf:
                ti = _tarfile.TarInfo("ffmpeg-pkg/bin/ffmpeg")
                raw_txt = b"#!/bin/sh\necho not-elf\n" + (b"#" * 2048)
                ti.size = len(raw_txt)
                tf.addfile(ti, io.BytesIO(raw_txt))
            bad_sha = _hashlib.sha256(bad_elf.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                cm.extract_ffmpeg_from_archive(bad_elf, dest_dir=cache, expected_archive_sha256=bad_sha)

            meta1 = cm.ensure_ffmpeg(cache_dir=cache, url=arch_path.as_uri())
            self.assertFalse(meta1["cached"])
            self.assertEqual(meta1["sha256"], _hashlib.sha256(elf_payload).hexdigest())
            self.assertTrue(Path(meta1["path"]).is_file())
            self.assertEqual(stat.S_IMODE(Path(meta1["path"]).stat().st_mode), 0o755)

            meta2 = cm.ensure_ffmpeg(cache_dir=cache, url="https://unreachable.invalid/ffmpeg.tar.xz")
            self.assertTrue(meta2["cached"])
            self.assertEqual(meta2["path"], meta1["path"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cm.main(None, "default", ["fetch-ffmpeg", "--cache-dir", str(cache), "--json"])
            self.assertEqual(rc, 0)
            cli_out = json.loads(buf.getvalue())
            self.assertTrue(cli_out["ok"])
            self.assertTrue(cli_out["cached"])

            fake_cimp = mock.MagicMock()
            fake_cimp.bench_env.return_value = (None, {}, ["-o", "BatchMode=yes"])
            eff = {"bench_host": "bench.invalid", "bench_py": "/opt/vfi/venv/bin/python", "card": "t1"}
            ds_no_ff = {
                "ok": True, "bdf": "0000:0c:00.0", "pci_did": "0x20c2",
                "bound_driver": "nvidia", "nvidia_loaded": True, "nvidia_modules": ["nvidia"],
                "ffmpeg_path": "",
            }
            rep_ok = _good_report(did="0x20c2", include_ecc=False)
            fake_probe_out = cm.PROBE_SENTINEL + json.dumps(rep_ok) + "\n"

            # Default non-interactive run must NOT auto-download or stage ffmpeg silently
            with mock.patch.object(cm, "probe_target_driver_state", return_value=dict(ds_no_ff)), \
                 mock.patch.object(cm, "ensure_ffmpeg", return_value=meta1) as m_ens_def, \
                 mock.patch.object(cm, "stage_ffmpeg_to_bench", return_value=(True, "/opt/cimp-tools/ffmpeg", "")) as m_stg_def, \
                 mock.patch.object(cm.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fake_probe_out, stderr="")):
                res_def = cm.run_media_test(fake_cimp, "default", card_label="t1", groups=["nvdec"], eff=eff, cards={})
            self.assertTrue(res_def["pass"], res_def["errors"])
            self.assertEqual(m_ens_def.call_count, 0)
            self.assertEqual(m_stg_def.call_count, 0)

            # Interactive callback returning False declines download/staging
            with mock.patch.object(cm, "probe_target_driver_state", return_value=dict(ds_no_ff)), \
                 mock.patch.object(cm, "ensure_ffmpeg", return_value=meta1) as m_ens_no, \
                 mock.patch.object(cm, "stage_ffmpeg_to_bench", return_value=(True, "/opt/cimp-tools/ffmpeg", "")) as m_stg_no, \
                 mock.patch.object(cm.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fake_probe_out, stderr="")):
                res_no = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], eff=eff, cards={},
                    confirm_fetch_ffmpeg=lambda _t, _r: False,
                )
            self.assertTrue(res_no["pass"], res_no["errors"])
            self.assertEqual(m_ens_no.call_count, 0)
            self.assertEqual(m_stg_no.call_count, 0)

            # Interactive callback returning True downloads and stages
            with mock.patch.object(cm, "probe_target_driver_state", return_value=dict(ds_no_ff)), \
                 mock.patch.object(cm, "ensure_ffmpeg", return_value=meta1) as m_ens_yes, \
                 mock.patch.object(cm, "stage_ffmpeg_to_bench", return_value=(True, "/opt/cimp-tools/ffmpeg", "")) as m_stg_yes, \
                 mock.patch.object(cm.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fake_probe_out, stderr="")):
                res_yes = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], eff=eff, cards={},
                    confirm_fetch_ffmpeg=lambda _t, _r: True,
                )
            self.assertTrue(res_yes["pass"], res_yes["errors"])
            self.assertEqual(m_ens_yes.call_count, 1)
            self.assertEqual(m_stg_yes.call_count, 1)

            # Explicit --fetch-ffmpeg (auto_fetch_ffmpeg=True) downloads and stages without prompting
            with mock.patch.object(cm, "probe_target_driver_state", return_value=dict(ds_no_ff)), \
                 mock.patch.object(cm, "ensure_ffmpeg", return_value=meta1) as m_ens, \
                 mock.patch.object(cm, "stage_ffmpeg_to_bench", return_value=(True, "/opt/cimp-tools/ffmpeg", "")) as m_stg, \
                 mock.patch.object(cm.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fake_probe_out, stderr="")):
                res_stage = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], eff=eff, cards={},
                    auto_fetch_ffmpeg=True,
                )
            self.assertTrue(res_stage["pass"], res_stage["errors"])
            self.assertEqual(m_ens.call_count, 1)
            self.assertEqual(m_stg.call_count, 1)

            # CIMP_NO_FETCH_FFMPEG=1 blocks even when auto_fetch_ffmpeg=True
            with mock.patch.dict(os.environ, {"CIMP_NO_FETCH_FFMPEG": "1"}), \
                 mock.patch.object(cm, "probe_target_driver_state", return_value=dict(ds_no_ff)), \
                 mock.patch.object(cm, "ensure_ffmpeg", return_value=meta1) as m_ens_off, \
                 mock.patch.object(cm.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fake_probe_out, stderr="")):
                res_off = cm.run_media_test(
                    fake_cimp, "default", card_label="t1", groups=["nvdec"], eff=eff, cards={},
                    auto_fetch_ffmpeg=True,
                )
            self.assertTrue(res_off["pass"], res_off["errors"])
            self.assertEqual(m_ens_off.call_count, 0)

    def test_select_latest_btbn_archive_and_dynamic_fetch(self):
        import hashlib as _hashlib
        import tarfile as _tarfile

        manifest = "\n".join([
            "11" * 32 + "  ffmpeg-master-latest-linux64-gpl-shared.tar.xz",
            "22" * 32 + "  ffmpeg-master-latest-linux64-gpl.tar.xz",
            "33" * 32 + "  ffmpeg-n8.1-latest-linux64-gpl-8.1.tar.xz",
            "44" * 32 + "  ffmpeg-n9.1-latest-linux64-gpl-shared-9.1.tar.xz",
            "55" * 32 + "  ffmpeg-n9.1-latest-linux64-gpl-9.1.tar.xz",
            "66" * 32 + "  ffmpeg-n10.2-latest-linux64-lgpl-10.2.tar.xz",
        ]) + "\n"
        self.assertEqual(
            cm.select_latest_btbn_archive(manifest),
            ("ffmpeg-n9.1-latest-linux64-gpl-9.1.tar.xz", "55" * 32),
        )
        master_only = "22" * 32 + "  ffmpeg-master-latest-linux64-gpl.tar.xz\n"
        self.assertEqual(
            cm.select_latest_btbn_archive(master_only),
            ("ffmpeg-master-latest-linux64-gpl.tar.xz", "22" * 32),
        )
        with self.assertRaises(ValueError):
            cm.select_latest_btbn_archive("44" * 32 + "  ffmpeg-n9.1-latest-linux64-gpl-shared-9.1.tar.xz\n")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            mirror = tdp / "mirror"
            cache = tdp / "cache"
            mirror.mkdir()
            elf_payload = b"\x7fELF" + b"\x02\x01\x01\x00" + (b"\x90" * 2048)
            arch_n91 = mirror / "ffmpeg-n9.1-latest-linux64-gpl-9.1.tar.xz"
            with _tarfile.open(arch_n91, "w:xz") as tf:
                ti = _tarfile.TarInfo("ffmpeg-n9.1-latest-linux64-gpl-9.1/bin/ffmpeg")
                ti.size = len(elf_payload)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(elf_payload))
            sha_n91 = _hashlib.sha256(arch_n91.read_bytes()).hexdigest()
            cs_path = mirror / "checksums.sha256"
            cs_path.write_text(
                f"{'33' * 32}  ffmpeg-n8.1-latest-linux64-gpl-8.1.tar.xz\n"
                f"{sha_n91}  ffmpeg-n9.1-latest-linux64-gpl-9.1.tar.xz\n",
                encoding="utf-8",
            )
            meta = cm.ensure_ffmpeg(cache_dir=cache, checksums_url=cs_path.as_uri())
            self.assertFalse(meta["cached"])
            self.assertTrue(meta["source_url"].endswith("ffmpeg-n9.1-latest-linux64-gpl-9.1.tar.xz"))
            self.assertEqual(meta["archive_sha256"], sha_n91)

    def test_bar0_per_fbpa_unicast_scan_and_cmp_fail_closed(self):
        import mmap as _mmap
        import struct as _struct

        ns = {"mmap": _mmap, "os": os, "struct": _struct}
        p_start = cm.MEDIA_PROBE_PY.index("def probe_bar0_hw_ecc(")
        p_end = cm.MEDIA_PROBE_PY.index("def query_ecc_snapshot(")
        exec(cm.MEDIA_PROBE_PY[p_start:p_end], ns)

        with tempfile.TemporaryDirectory() as td:
            bdf = "0000:0c:00.0"
            dev_dir = Path(td) / "devices" / bdf
            dev_dir.mkdir(parents=True)
            res0 = dev_dir / "resource0"
            ns["SYSFS_PCI_ROOT"] = td

            def _write_bar0(ro0: int, fbpa_vals: list[int]):
                buf = bytearray(16 << 20)
                _struct.pack_into("<I", buf, 0x00823814, ro0)
                for idx, val in enumerate(fbpa_vals):
                    _struct.pack_into("<I", buf, 0x00900470 + idx * 0x4000, val)
                res0.write_bytes(buf)

            # Case 1: FBPA 0..3 floorswept (0xBADF2000), FBPA 4..23 live with MASTER_EN|SIDEBAND_EN (0x41)
            _write_bar0(0xEC8FF233, [0xBADF2000] * 4 + [0x00000041] * 20)
            r1 = ns["probe_bar0_hw_ecc"](bdf)
            self.assertTrue(r1["sampled"], r1)
            self.assertTrue(r1["hw_ecc_active"], r1)
            self.assertEqual(r1["fbpa_live_count"], 20)
            self.assertEqual(r1["fbpa_enabled_count"], 20)
            self.assertEqual(r1["fbpa_disabled_units"], [])

            # Case 2: One live FBPA (unit 12) missing bit 0 (0x40) -> hw_ecc_active MUST be False
            vals2 = [0xBADF2000] * 4 + [0x00000041] * 20
            vals2[12] = 0x00000040
            _write_bar0(0xEC8FF233, vals2)
            r2 = ns["probe_bar0_hw_ecc"](bdf)
            self.assertTrue(r2["sampled"], r2)
            self.assertFalse(r2["fbpa_master_en"])
            self.assertFalse(r2["hw_ecc_active"])
            self.assertEqual(r2["fbpa_live_count"], 20)
            self.assertEqual(r2["fbpa_enabled_count"], 19)
            self.assertEqual(r2["fbpa_disabled_units"], [12])

            # Case 3: All 24 FBPAs floorswept -> sampled=False
            _write_bar0(0xEC8FF233, [0xBADF2000] * 24)
            r3 = ns["probe_bar0_hw_ecc"](bdf)
            self.assertFalse(r3["sampled"])
            self.assertEqual(r3["reason"], "bar0_no_live_fbpa_units")

        for cmp_did in ("0x20c2", "0x2082"):
            for case_name, b0 in (
                ("floorswept_unsampled", {"sampled": False, "reason": "bar0_no_live_fbpa_units"}),
                ("eperm_unsampled", {"sampled": False, "reason": "[Errno 1] Operation not permitted"}),
                ("key_absent", None),
                ("partial_fbpa_disabled", {
                    "sampled": True, "feature_readout": "0xec8ff233", "ecc_dram_enabled": True,
                    "fbpa_ecc_ctrl": "0x00000040", "fbpa_master_en": True,
                    "fbpa_live_count": 20, "fbpa_enabled_count": 19, "fbpa_disabled_units": [12],
                    "hw_ecc_active": True,
                }),
            ):
                with self.subTest(cmp_did=cmp_did, case=case_name):
                    d = _good_report(did=cmp_did, include_ecc=True, ecc_current="Enabled")
                    for side in ("pre", "post"):
                        for k in ("remapped_fail", "remapped_uncorr", "remapped_corr"):
                            d["ecc"][side][k] = "[N/A]"
                    d["post_health"]["remapped_fail_post"] = "[N/A]"
                    if b0 is None:
                        d["ecc"].pop("bar0_hw_ecc", None)
                    else:
                        d["ecc"]["bar0_hw_ecc"] = b0
                    ok, errs = cm.evaluate_media_test_report(d, ["ecc"], expect_bdf="0000:0c:00.0")
                    self.assertFalse(ok, f"{cmp_did} {case_name} unexpectedly passed: {errs}")

    def test_temp_driver_refuses_0x2082_and_no_private_driver_option_hint(self):
        self.assertNotIn("0x2082", cm.TEMP_DRIVER_DIDS)
        self.assertNotIn('"0x2082"', cm.TEMP_DRIVER_WRAPPER_SH)
        self.assertNotIn("CmpEccEnable", cm.MEDIA_PROBE_PY)

        fake_cimp = mock.MagicMock()
        fake_cimp.bench_env.return_value = (None, {}, ["-o", "BatchMode=yes"])
        eff = {"bench_host": "bench.invalid", "bench_py": "/opt/vfi/venv/bin/python", "card": "t10g"}
        ds_2082 = {
            "ok": True, "bdf": "0000:0c:00.0", "pci_did": "0x2082",
            "bound_driver": "pci-stub", "nvidia_loaded": False, "nvidia_modules": [],
            "dsov": 1, "en_sw": 0, "staged_driver_dir": "/opt/a1-media-test/mods",
            "ffmpeg_path": "/usr/bin/ffmpeg",
        }
        with mock.patch.object(cp, "enforce_bench_gate", return_value={"ok": True, "error": "", "live_macs": ["00:00:5e:00:53:ff"]}), \
             mock.patch.object(cm, "probe_target_driver_state", return_value=ds_2082):
            res = cm.run_media_test(
                fake_cimp, "default", card_label="t10g", groups=["nvdec"],
                temp_driver=True, eff=eff, cards={},
            )
        self.assertFalse(res["pass"])
        self.assertTrue(any("REFUSED:" in e and "0x2082" in e for e in res["errors"]), res["errors"])


def _start_fuse_bar0_responder(res0_path: Path, row_map: dict[int, int] | None = None, *, flaky_row0: bool = False):
    """Background responder for synthetic GA100 BAR0 CMD_READ on rows 0..15 in tests."""
    import mmap as _mmap
    import threading as _threading
    import time as _time

    stop_ev = _threading.Event()
    rows = dict(row_map or {})
    r0_reads = [0]

    def _loop():
        fd = os.open(str(res0_path), os.O_RDWR)
        try:
            mm = _mmap.mmap(fd, 0x1000000, _mmap.MAP_SHARED, _mmap.PROT_READ | _mmap.PROT_WRITE)
            try:
                while not stop_ev.is_set():
                    fc = struct.unpack_from("<I", mm, 0x820000)[0]
                    if (fc & 3) == 1:
                        row = struct.unpack_from("<I", mm, 0x820004)[0]
                        val = rows.get(row, 0)
                        if flaky_row0 and row == 0:
                            r0_reads[0] += 1
                            if r0_reads[0] > 1:
                                val ^= 0x100
                        struct.pack_into("<I", mm, 0x820008, val & 0xFFFFFFFF)
                        struct.pack_into("<I", mm, 0x820000, (4 << 16))
                    _time.sleep(0.0005)
            finally:
                mm.close()
        finally:
            os.close(fd)

    th = _threading.Thread(target=_loop, daemon=True)
    th.start()
    return stop_ev, th


class TestB132U2ModuleBlacklistAndU3PermanentRirMedia(unittest.TestCase):
    """Tests for U2 (module_blacklist= and modprobe --show-depends) and U3 (10 GB permanent RIR DSOV=0) in cimp_media."""

    def test_kernel_module_blacklist_cmdline_semantics(self):
        # Exact names and quoted forms
        self.assertEqual(cm.kernel_module_blacklist_blocks("quiet module_blacklist=nvidia"), ["nvidia"])
        self.assertEqual(cm.kernel_module_blacklist_blocks("module_blacklist=nvidia_uvm"), ["nvidia_uvm"])
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nvidia,nvidia_uvm,nvidia_modeset,nvidia_drm,nouveau"),
            ["nvidia", "nvidia_uvm"],
        )
        self.assertEqual(cm.kernel_module_blacklist_blocks('module_blacklist="nvidia,nvidia_uvm"'), ["nvidia", "nvidia_uvm"])
        self.assertEqual(cm.kernel_module_blacklist_blocks('"module_blacklist=nvidia"'), ["nvidia"])
        self.assertEqual(cm.kernel_module_blacklist_blocks("module-blacklist=nvidia"), ["nvidia"])

        # Last option wins (and empty module_blacklist= clears prior options)
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nvidia,nvidia_uvm quiet module_blacklist=nouveau"),
            [],
        )
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nouveau module_blacklist=nvidia"),
            ["nvidia"],
        )
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nvidia module_blacklist="),
            [],
        )
        # Bare token without '=' does not overwrite previous value; '--' terminates kernel params
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nvidia module_blacklist"),
            ["nvidia"],
        )
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nouveau -- module_blacklist=nvidia"),
            [],
        )

        # Similar names and modeset/drm/nouveau-only must NOT block
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("module_blacklist=nvidiafb,nvidia_drm,nvidia_modeset,nouveau,nvidia_peermem"),
            [],
        )
        # modprobe.blacklist= is userspace-only and MUST NOT trigger kernel module_blacklist= refusal
        self.assertEqual(
            cm.kernel_module_blacklist_blocks("modprobe.blacklist=nvidia,nvidia_uvm,nvidia_modeset,nvidia_drm,nouveau"),
            [],
        )

    def _run_media_wrapper_custom(
        self,
        td: Path,
        *,
        did: str = "0x20c2",
        regs: dict[int, int] | None = None,
        bar0_size: int = 0x1000000,
        bar0_chmod: int | None = None,
        row_map: dict[int, int] | None = None,
        flaky_row0: bool = False,
        start_responder: bool = False,
        drv_dir_mode: str = "staged",
        cmdline: str = "quiet modprobe.blacklist=nvidia,nvidia_uvm,nouveau",
        modprobe_script: str | None = None,
    ):
        bdf = "0000:0c:00.0"
        sysfs = td / "sysfs"
        dev = sysfs / "devices" / bdf
        (sysfs / "drivers" / "pci-stub").mkdir(parents=True)
        (sysfs / "drivers" / "nvidia").mkdir(parents=True)
        dev.mkdir(parents=True)
        (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev / "device").write_text(did + "\n", encoding="utf-8")
        (dev / "driver_override").write_text("pci-stub\n", encoding="utf-8")
        os.symlink("../../drivers/pci-stub", dev / "driver")
        (sysfs / "drivers" / "pci-stub" / bdf).write_text("", encoding="utf-8")
        (sysfs / "drivers" / "pci-stub" / "unbind").write_text("", encoding="utf-8")
        (sysfs / "drivers" / "nvidia" / "unbind").write_text("", encoding="utf-8")
        (sysfs / "drivers_probe").write_text("", encoding="utf-8")

        res0 = dev / "resource0"
        _make_bar0_file(res0, regs if regs is not None else {0x820084: 1, 0x820040: 0}, size=bar0_size)
        if bar0_chmod is not None:
            os.chmod(res0, bar0_chmod)

        staged_dir = td / "mods"
        staged_dir.mkdir()
        (staged_dir / "nvidia.ko").write_bytes(b"ELF")
        (staged_dir / "nvidia-uvm.ko").write_bytes(b"ELF")
        drv_arg = "system" if drv_dir_mode == "system" else str(staged_dir)

        state_dir = td / "state"
        state_dir.mkdir()
        mods_file = state_dir / "lsmod.txt"
        mods_file.write_text("", encoding="utf-8")
        cmdline_file = state_dir / "cmdline"
        cmdline_file.write_text(cmdline + "\n", encoding="utf-8")
        taint_file = state_dir / "taint.boot_id"
        events_file = state_dir / "events.log"
        events_file.write_text("", encoding="utf-8")

        fake_bin = td / "bin"
        fake_bin.mkdir()
        _write_exec(fake_bin / "flock", "#!/bin/bash\necho \"flock $*\" >> \"$MOCK_EVENTS\"\nexit 0\n")
        _write_exec(fake_bin / "dmesg", "#!/bin/bash\necho 'kernel: clean'\n")
        _write_exec(fake_bin / "lspci", "#!/bin/bash\necho 'Region 1: Memory at 1000000000 [size=128G]'\n")
        _write_exec(fake_bin / "sleep", "#!/bin/bash\nexit 0\n")
        _write_exec(
            fake_bin / "insmod",
            "#!/bin/bash\n"
            "echo \"insmod $*\" >> \"$MOCK_EVENTS\"\n"
            "base=$(basename \"$1\")\n"
            "if [ \"$base\" = \"nvidia.ko\" ]; then\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$base\" = \"nvidia-uvm.ko\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n",
        )
        _write_exec(
            fake_bin / "rmmod",
            "#!/bin/bash\n"
            "echo \"rmmod $*\" >> \"$MOCK_EVENTS\"\n"
            "grep -vxE \"^$1 .*\" \"$MOCK_MODS\" > \"$MOCK_MODS.tmp\" || true\n"
            "mv \"$MOCK_MODS.tmp\" \"$MOCK_MODS\"\n"
            "if [ \"$1\" = \"nvidia\" ]; then\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\" \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "fi\nexit 0\n",
        )
        default_mp = (
            "#!/bin/bash\n"
            "echo \"modprobe $*\" >> \"$MOCK_EVENTS\"\n"
            "for a in \"$@\"; do\n"
            "  if [ \"$a\" = \"--show-depends\" ]; then\n"
            "    mod=\"${!#}\"\n"
            "    echo \"insmod /lib/modules/6.8/updates/${mod}.ko\"\n"
            "    exit 0\n"
            "  fi\n"
            "done\n"
            "mod=\"${!#}\"\n"
            "if [ \"$mod\" = \"pci-stub\" ]; then\n"
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        _write_exec(fake_bin / "modprobe", modprobe_script or default_mp)

        dummy_probe = "import json; print('__CIMP_MEDIA_PROBE_JSON__:' + json.dumps({'ok': True, 'groups': ['nvdec']}))"
        probe_b64 = base64.b64encode(dummy_probe.encode("utf-8")).decode("ascii")
        env = dict(os.environ)
        env.update({
            "PATH": "%s:%s" % (fake_bin, env.get("PATH", "/usr/bin:/bin")),
            "CIMP_MEDIA_SYSFS_PCI": str(sysfs),
            "CIMP_MEDIA_PROC_MODULES": str(mods_file),
            "CIMP_MEDIA_PROC_CMDLINE": str(cmdline_file),
            "CIMP_TEMP_DRIVER_TAINT_FILE": str(taint_file),
            "VFI_PICO_LOCK": str(state_dir / "pico.lock"),
            "VFI_BURN_LOCK": str(state_dir / "burn.lock"),
            "MOCK_EVENTS": str(events_file),
            "MOCK_MODS": str(mods_file),
            "MOCK_BDF": bdf,
        })
        cmd = [
            "bash", "-s", "--", bdf, drv_arg, "nvdec", "0", "1.0", "0", "0", "4", "0", "h264", "", probe_b64,
        ]
        stop_ev = th = None
        if start_responder:
            stop_ev, th = _start_fuse_bar0_responder(res0, row_map=row_map, flaky_row0=flaky_row0)
        try:
            proc = subprocess.run(cmd, input=cm.TEMP_DRIVER_WRAPPER_SH, env=env, capture_output=True, text=True, timeout=30)
        finally:
            if stop_ev is not None:
                stop_ev.set()
            if th is not None:
                th.join(timeout=2)
            if bar0_chmod is not None:
                try:
                    os.chmod(res0, 0o600)
                except OSError:
                    pass
        probe = cm._extract_sentinel_json(proc.stdout, cm.PROBE_SENTINEL)
        rest = cm._extract_sentinel_json(proc.stdout, cm.RESTORE_SENTINEL)
        return proc, {
            "probe": probe,
            "restore": rest,
            "events": events_file.read_text(encoding="utf-8"),
            "taint_exists": taint_file.exists(),
            "bound": os.path.basename(os.readlink(dev / "driver")) if os.path.islink(dev / "driver") else "",
            "override": (dev / "driver_override").read_text(encoding="utf-8").strip(),
            "unbind_written": (sysfs / "drivers" / "pci-stub" / "unbind").read_text(encoding="utf-8"),
            "res0": res0,
        }

    def test_u2_wrapper_module_blacklist_refuses_cleanly_system_and_staged(self):
        for drv_mode in ("system", "staged"):
            for cmdline, expect_mod in (
                ("quiet module_blacklist=nvidia,nouveau", "nvidia"),
                ("quiet module_blacklist=nvidia_uvm", "nvidia_uvm"),
                ("module_blacklist=nouveau module_blacklist=nvidia", "nvidia"),
            ):
                with self.subTest(drv_mode=drv_mode, cmdline=cmdline):
                    with tempfile.TemporaryDirectory() as td:
                        proc, info = self._run_media_wrapper_custom(
                            Path(td), drv_dir_mode=drv_mode, cmdline=cmdline,
                        )
                        self.assertNotEqual(proc.returncode, 0)
                        errs = " ".join((info["probe"] or {}).get("errors") or [])
                        self.assertIn("module_blacklist=", errs)
                        self.assertIn("modprobe.blacklist=", errs)
                        self.assertIn(expect_mod, errs)
                        self.assertFalse(info["taint_exists"], "taint file must remain untouched on refusal")
                        self.assertEqual(info["bound"], "pci-stub")
                        self.assertEqual(info["override"], "pci-stub")
                        self.assertEqual(info["unbind_written"], "")
                        self.assertNotIn("insmod", info["events"])
                        self.assertNotIn("modprobe nvidia", info["events"])

        # Last option wins and similar names / modeset-only / drm-only must NOT refuse
        for drv_mode in ("system", "staged"):
            for cmdline in (
                "module_blacklist=nvidia,nvidia_uvm module_blacklist=nouveau",
                "module_blacklist=nvidiafb,nvidia_drm,nvidia_modeset,nouveau",
            ):
                with self.subTest(allow_drv=drv_mode, cmdline=cmdline):
                    with tempfile.TemporaryDirectory() as td:
                        proc, info = self._run_media_wrapper_custom(
                            Path(td), drv_dir_mode=drv_mode, cmdline=cmdline,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                        self.assertTrue((info["probe"] or {}).get("ok"))
                        self.assertTrue((info["restore"] or {}).get("driver_restored"))

    def test_u2_wrapper_install_false_true_uses_ignore_install_and_preserves_custom_hooks(self):
        # 1. install nvidia /bin/false + install nvidia_uvm /bin/true -> uses --ignore-install for both
        mp_false_true = (
            "#!/bin/bash\n"
            "echo \"modprobe $*\" >> \"$MOCK_EVENTS\"\n"
            "ign=0; sd=0; mod=\"${!#}\"\n"
            "for a in \"$@\"; do\n"
            "  [ \"$a\" = \"--ignore-install\" ] && ign=1\n"
            "  [ \"$a\" = \"--show-depends\" ] && sd=1\n"
            "done\n"
            "if [ \"$sd\" = \"1\" ]; then\n"
            "  if [ \"$ign\" = \"0\" ]; then\n"
            "    [ \"$mod\" = \"nvidia\" ] && { echo 'install /bin/false '; exit 0; }\n"
            "    [ \"$mod\" = \"nvidia_uvm\" ] && { echo 'install /bin/true '; exit 0; }\n"
            "  else\n"
            "    echo \"insmod /lib/modules/6.8/updates/${mod}.ko\"\n"
            "    exit 0\n"
            "  fi\n"
            "fi\n"
            "if [ \"$mod\" = \"pci-stub\" ]; then\n"
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  [ \"$ign\" = \"1\" ] || exit 1\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  [ \"$ign\" = \"1\" ] || exit 1\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_media_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_false_true)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("modprobe --ignore-install nvidia\n", info["events"])
            self.assertIn("modprobe --ignore-install nvidia_uvm\n", info["events"])
            self.assertTrue((info["probe"] or {}).get("ok"))

        # 2. install nvidia /bin/false when nvidia.ko is NOT actually installed -> refuses before unbind/taint
        mp_false_missing = (
            "#!/bin/bash\n"
            "echo \"modprobe $*\" >> \"$MOCK_EVENTS\"\n"
            "ign=0; sd=0; mod=\"${!#}\"\n"
            "for a in \"$@\"; do\n"
            "  [ \"$a\" = \"--ignore-install\" ] && ign=1\n"
            "  [ \"$a\" = \"--show-depends\" ] && sd=1\n"
            "done\n"
            "if [ \"$sd\" = \"1\" ]; then\n"
            "  [ \"$ign\" = \"0\" ] && { echo 'install /bin/false '; exit 0; }\n"
            "  exit 1\n"
            "fi\nexit 1\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_media_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_false_missing)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(info["taint_exists"])
            self.assertEqual(info["bound"], "pci-stub")
            self.assertEqual(info["unbind_written"], "")

        # 3. Custom install hook -> must NOT pass --ignore-install
        mp_custom = (
            "#!/bin/bash\n"
            "echo \"modprobe $*\" >> \"$MOCK_EVENTS\"\n"
            "ign=0; sd=0; mod=\"${!#}\"\n"
            "for a in \"$@\"; do\n"
            "  [ \"$a\" = \"--ignore-install\" ] && ign=1\n"
            "  [ \"$a\" = \"--show-depends\" ] && sd=1\n"
            "done\n"
            "if [ \"$sd\" = \"1\" ]; then\n"
            "  [ \"$mod\" = \"nvidia\" ] && { echo 'install /usr/local/bin/custom-nv-hook'; exit 0; }\n"
            "  echo \"insmod /lib/modules/6.8/updates/${mod}.ko\"; exit 0\n"
            "fi\n"
            "if [ \"$mod\" = \"pci-stub\" ]; then\n"
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  [ \"$ign\" = \"0\" ] || exit 99\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEDIA_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEDIA_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEDIA_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_media_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_custom)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("modprobe nvidia\n", info["events"])
            self.assertNotIn("modprobe --ignore-install nvidia\n", info["events"])

    def test_u2_nontemp_driver_and_discovery_and_tui_stage7_early_refusal(self):
        # 1. MEDIA_PROBE_PY non-temp-driver (including 0x2082 manual route) reports module_blacklist=
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            mods_f = tdp / "modules"
            mods_f.write_text("", encoding="utf-8")
            cmd_f = tdp / "cmdline"
            cmd_f.write_text("quiet module_blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
            env = dict(os.environ, CIMP_MEDIA_PROC_MODULES=str(mods_f), CIMP_MEDIA_PROC_CMDLINE=str(cmd_f))
            p = subprocess.run(
                [sys.executable, "-c", cm.MEDIA_PROBE_PY, "nvdec", "0000:01:00.0"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            rep = cm._extract_sentinel_json(p.stdout, cm.PROBE_SENTINEL)
            self.assertIsNotNone(rep)
            self.assertTrue(rep["driver_not_loaded"])
            self.assertEqual(rep.get("cmdline_module_blacklist"), ["nvidia", "nvidia_uvm"])
            self.assertIn("module_blacklist=", " ".join(rep.get("errors") or []))
            self.assertIn("modprobe.blacklist=", " ".join(rep.get("errors") or []))

        # 2. Discovery DRIVER_STATE_PY reports module_blacklist= and permanent RIR state on 0x20f1
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bdf = "0000:01:00.0"
            sysfs = tdp / "sysfs"
            dev = sysfs / "devices" / bdf
            dev.mkdir(parents=True)
            (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
            (dev / "device").write_text("0x20f1\n", encoding="utf-8")
            res0 = dev / "resource0"
            _make_bar0_file(res0, {
                0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0,
                0x820000: (4 << 16), 0x8204D8: 0x20F1,
            })
            mods_f = tdp / "modules"
            mods_f.write_text("", encoding="utf-8")
            cmd_f = tdp / "cmdline"
            cmd_f.write_text("quiet module_blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
            env = dict(
                os.environ,
                CIMP_MEDIA_SYSFS_PCI=str(sysfs),
                CIMP_MEDIA_PROC_MODULES=str(mods_f),
                CIMP_MEDIA_PROC_CMDLINE=str(cmd_f),
            )
            stop_ev, th = _start_fuse_bar0_responder(res0, row_map={0: 0x53557C1D, 1: 0x53557C1D})
            try:
                p = subprocess.run([sys.executable, "-c", cm.DRIVER_STATE_PY, bdf], env=env, capture_output=True, text=True, timeout=15)
            finally:
                stop_ev.set()
                th.join(timeout=2)
            ds = json.loads(p.stdout.strip().splitlines()[-1])
            self.assertTrue(ds["ok"])
            self.assertTrue(ds["dsov_permanent_rir"])
            self.assertEqual(ds["cold_state"], "permanent_rir_unlock")
            self.assertEqual(ds["cmdline_module_blacklist"], ["nvidia", "nvidia_uvm"])
            self.assertIn("module_blacklist=", ds["cmdline_blacklist_error"])

        # 2a. Discovery DRIVER_STATE_PY refuses 0x20f1 DSOV=0 when bit 5 is still set in both rows or either row
        for lbl, rmap in (
            ("both_rows_bit5_set", {0: 0x53557C3D, 1: 0x53557C3D}),
            ("only_row0_bit5_set", {0: 0x53557C3D, 1: 0x53557C1D}),
            ("only_row1_bit5_set", {0: 0x53557C1D, 1: 0x53557C3D}),
        ):
            with self.subTest(discovery_bit5=lbl):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    bdf = "0000:01:00.0"
                    sysfs = tdp / "sysfs"
                    dev = sysfs / "devices" / bdf
                    dev.mkdir(parents=True)
                    (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
                    (dev / "device").write_text("0x20f1\n", encoding="utf-8")
                    res0 = dev / "resource0"
                    _make_bar0_file(res0, {
                        0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0,
                        0x820000: (4 << 16), 0x8204D8: 0x20F1,
                    })
                    mods_f = tdp / "modules"
                    mods_f.write_text("", encoding="utf-8")
                    cmd_f = tdp / "cmdline"
                    cmd_f.write_text("modprobe.blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
                    env = dict(
                        os.environ,
                        CIMP_MEDIA_SYSFS_PCI=str(sysfs),
                        CIMP_MEDIA_PROC_MODULES=str(mods_f),
                        CIMP_MEDIA_PROC_CMDLINE=str(cmd_f),
                    )
                    stop_ev, th = _start_fuse_bar0_responder(res0, row_map=rmap)
                    try:
                        p = subprocess.run([sys.executable, "-c", cm.DRIVER_STATE_PY, bdf], env=env, capture_output=True, text=True, timeout=15)
                    finally:
                        stop_ev.set()
                        th.join(timeout=2)
                    ds_bad = json.loads(p.stdout.strip().splitlines()[-1])
                    self.assertTrue(ds_bad["ok"])
                    self.assertFalse(ds_bad["dsov_permanent_rir"], ds_bad)
                    self.assertEqual(ds_bad["cold_state"], "live_hold_or_unverified", ds_bad)

        # 2b. Discovery DRIVER_STATE_PY checks modprobe --show-depends for install /bin/false (present vs missing)
        for case_lbl, mp_body, want_avail, want_ign in (
            ("install_false_present",
             "#!/bin/bash\nign=0; mod=\"${!#}\"; for a in \"$@\"; do [ \"$a\" = \"--ignore-install\" ] && ign=1; done\n"
             "if [ \"$ign\" = \"0\" ] && [ \"$mod\" = \"nvidia\" ]; then echo 'install /bin/false '; exit 0; fi\n"
             "echo \"insmod /lib/modules/6.8/${mod}.ko\"; exit 0\n",
             True, ["nvidia"]),
            ("install_false_missing",
             "#!/bin/bash\nign=0; for a in \"$@\"; do [ \"$a\" = \"--ignore-install\" ] && ign=1; done\n"
             "[ \"$ign\" = \"0\" ] && { echo 'install /bin/false '; exit 0; }\nexit 1\n",
             False, []),
            ("install_custom_hook",
             "#!/bin/bash\nmod=\"${!#}\"\n[ \"$mod\" = \"nvidia\" ] && { echo 'install /usr/local/bin/hook'; exit 0; }\n"
             "echo \"insmod /lib/modules/6.8/${mod}.ko\"; exit 0\n",
             True, []),
        ):
            with self.subTest(discovery_modprobe=case_lbl):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    bdf = "0000:01:00.0"
                    sysfs = tdp / "sysfs"
                    dev = sysfs / "devices" / bdf
                    dev.mkdir(parents=True)
                    (dev / "vendor").write_text("0x10de\n", encoding="utf-8")
                    (dev / "device").write_text("0x20c2\n", encoding="utf-8")
                    _make_bar0_file(dev / "resource0", {0x820084: 1, 0x820040: 0})
                    mods_f = tdp / "modules"
                    mods_f.write_text("", encoding="utf-8")
                    cmd_f = tdp / "cmdline"
                    cmd_f.write_text("modprobe.blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
                    fbin = tdp / "bin"
                    fbin.mkdir()
                    _write_exec(fbin / "modprobe", mp_body)
                    env = dict(
                        os.environ,
                        PATH="%s:%s" % (fbin, os.environ.get("PATH", "/usr/bin:/bin")),
                        CIMP_MEDIA_SYSFS_PCI=str(sysfs),
                        CIMP_MEDIA_PROC_MODULES=str(mods_f),
                        CIMP_MEDIA_PROC_CMDLINE=str(cmd_f),
                    )
                    p = subprocess.run([sys.executable, "-c", cm.DRIVER_STATE_PY, bdf], env=env, capture_output=True, text=True, timeout=15)
                    ds2 = json.loads(p.stdout.strip().splitlines()[-1])
                    self.assertTrue(ds2["ok"])
                    self.assertEqual(ds2["cmdline_module_blacklist"], [])
                    self.assertEqual(ds2["system_nvidia_available"], want_avail)
                    self.assertEqual(ds2["modprobe_ignore_install_mods"], want_ign)

        # 3. Stage 7 [T] refuses early without prompting TEMP DRIVER when module_blacklist= is active,
        #    and offers TEMP DRIVER with permanent RIR wording on unlocked 0x20f1 (never on held 8 GB 0x20c2)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg_dir = tdp / "cfg"
            log_dir = tdp / "logs"
            cfg_dir.mkdir()
            log_dir.mkdir()
            env_patch = {
                "CIMP_CONFIG": str(cfg_dir / "config.json"),
                "CIMP_BENCH_STATE_DIR": str(cfg_dir / "bench-state"),
            }
            with mock.patch.dict(os.environ, env_patch):
                rc_cfg = cimp.main([
                    "config", "--set", "bench_host=bench.invalid", "--set", "bench_mac=00:00:5e:00:53:66",
                    "--set", "log_dir=%s" % log_dir, "--set", "card.c10g.bdf=0000:01:00.0", "--yes",
                ])
                self.assertEqual(rc_cfg, 0)

                def _run_s7_t(ds_obj, extra_answers=()):
                    st = ui.UIState(cimp, "default", card_label="c10g", start_stage=7)
                    prompts = []
                    answers = ["nvdec", "bench"] + list(extra_answers) + [""]
                    def _fake_prompt(_scr, prompt, default="", title="", explain=None, **_kw):
                        prompts.append((title, prompt, list(explain or [])))
                        return answers.pop(0) if answers else ""
                    ret_res = {
                        "pass": False,
                        "driver_not_loaded": True,
                        "groups": ["nvdec"],
                        "errors": [ds_obj.get("cmdline_blacklist_error") or "driver not loaded"],
                        "report": {"driver_state": ds_obj},
                    }
                    scr = _ScriptedScr([ord("t"), ord("q")])
                    with mock.patch.object(curses, "noecho"), \
                         mock.patch.object(curses, "cbreak"), \
                         mock.patch.object(curses, "curs_set"), \
                         mock.patch.object(curses, "flushinp"), \
                         mock.patch.object(curses, "has_colors", return_value=False), \
                         mock.patch.object(ui, "_ui_tick"), \
                         mock.patch.object(ui, "_set_bracketed_paste"), \
                         mock.patch.object(ui, "_call_prompt", side_effect=_fake_prompt), \
                         mock.patch.object(cm, "run_media_test", return_value=ret_res):
                        ui._curses_loop(scr, st)
                    return prompts

                # 3a. module_blacklist= set -> NO TEMP DRIVER prompt
                prompts_bl = _run_s7_t({
                    "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20f1", "bound_driver": "pci-stub",
                    "dsov": 0, "en_sw": 0, "dsov_permanent_rir": True, "cold_state": "permanent_rir_unlock",
                    "system_nvidia_available": True, "cmdline_module_blacklist": ["nvidia"],
                    "cmdline_blacklist_error": cm.format_module_blacklist_error(["nvidia"], temp_driver=True),
                })
                self.assertFalse(any("TEMP DRIVER" in pr for _, pr, _ in prompts_bl), prompts_bl)
                self.assertTrue(any("module_blacklist=" in " ".join(ex) for _, _, ex in prompts_bl), prompts_bl)

                # 3b. Unlocked 10 GB 0x20f1 permanent RIR (DSOV=0) with clean cmdline -> prompts TEMP DRIVER with RIR wording
                prompts_rir = _run_s7_t({
                    "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20f1", "bound_driver": "pci-stub",
                    "dsov": 0, "en_sw": 0, "dsov_permanent_rir": True, "cold_state": "permanent_rir_unlock",
                    "system_nvidia_available": True, "cmdline_module_blacklist": [],
                }, extra_answers=[""])
                self.assertTrue(any("TEMP DRIVER" in pr and "RIR" in pr for _, pr, _ in prompts_rir), prompts_rir)
                self.assertTrue(any("not a live glitch hold" in " ".join(ex) for _, _, ex in prompts_rir), prompts_rir)

                # 3c. Held 8 GB 0x20c2 (DSOV=0) -> NEVER prompts TEMP DRIVER even if dsov_permanent_rir spoofed
                prompts_8g = _run_s7_t({
                    "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20c2", "bound_driver": "pci-stub",
                    "dsov": 0, "en_sw": 0, "dsov_permanent_rir": True, "cold_state": "live_hold_or_unverified",
                    "system_nvidia_available": True, "cmdline_module_blacklist": [],
                })
                self.assertFalse(any("TEMP DRIVER" in pr for _, pr, _ in prompts_8g), prompts_8g)

    def test_u3_media_wrapper_permanent_rir_accept_and_fail_closed_matrix(self):
        # 1. Unlocked 10 GB 0x20f1 (DSOV=0, EN_SW=0, CRC=0x55, DEBUGCTRL=0, FUSECTRL idle, row0/1 bit 5=0) -> ACCEPTED
        for devid_regs in (
            {0x8204D8: 0x20F1},
            {0x8204D8: 0x20B1, 0x82056C: 0x20F1},
        ):
            with self.subTest(devid_regs=devid_regs):
                with tempfile.TemporaryDirectory() as td:
                    regs = {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x820004: 7}
                    regs.update(devid_regs)
                    proc, info = self._run_media_wrapper_custom(
                        Path(td), did="0x20f1", regs=regs,
                        row_map={0: 0x53557C1D, 1: 0x53557C1D}, start_responder=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertTrue((info["probe"] or {}).get("ok"))
                    self.assertTrue((info["restore"] or {}).get("driver_restored"))
                    # Confirm FUSEADDR was restored
                    with open(info["res0"], "rb") as fh:
                        fh.seek(0x820004)
                        self.assertEqual(struct.unpack("<I", fh.read(4))[0], 7)

        # 2. Held 8 GB dies (0x20c2, 0x20b5) with DSOV=0 -> ALWAYS REFUSED even with row0/1 bit 5=0
        for did_8g in ("0x20c2", "0x20b5"):
            with self.subTest(held_8g=did_8g):
                with tempfile.TemporaryDirectory() as td:
                    regs = {
                        0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0,
                        0x820000: (4 << 16), 0x8204D8: int(did_8g, 16),
                    }
                    proc, info = self._run_media_wrapper_custom(
                        Path(td), did=did_8g, regs=regs,
                        row_map={0: 0x53557C1D, 1: 0x53557C1D}, start_responder=True,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["probe"] or {}).get("errors") or [])
                    self.assertIn("8 GB", errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")

        # 3. Refusal matrix on 0x20f1: no RIR record, partial RIR, EN_SW=1, bad CRC, DEBUGCTRL!=0, busy/timeout, poisoned, unstable, unreadable
        bad_cases = [
            ("no_rir_record", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C3D, 1: 0x53557C3D}, True, False, None),
            ("only_row0_cleared", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C3D}, True, False, None),
            ("en_sw_1", {0x820084: 0, 0x820040: 1, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, None),
            ("bad_crc", {0x820084: 0, 0x820040: 0, 0x820070: 0x00, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, None),
            ("debugctrl_nonzero", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 2, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, None),
            ("fusectrl_busy", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (1 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, False, False, None),
            ("devid_mismatch", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20C2}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, None),
            ("row_zero", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x0, 1: 0x53557C1D}, True, False, None),
            ("row_all_ones", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0xFFFFFFFF, 1: 0xFFFFFFFF}, True, False, None),
            ("unstable_readback", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, True, None),
            ("timeout_no_responder", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {}, False, False, None),
            ("unreadable_bar0_ro", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {}, False, False, 0o400),
        ]
        for label, regs, rmap, resp, flaky, mode in bad_cases:
            with self.subTest(case=label):
                if mode == 0o400 and os.geteuid() == 0:
                    # Root bypasses 0400 DAC; test truncated BAR0 unreadable path instead
                    with tempfile.TemporaryDirectory() as td:
                        proc, info = self._run_media_wrapper_custom(
                            Path(td), did="0x20f1", regs={0x820084: 0, 0x820040: 0}, bar0_size=0x820100,
                        )
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertFalse(info["taint_exists"])
                        self.assertEqual(info["unbind_written"], "")
                    continue
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_media_wrapper_custom(
                        Path(td), did="0x20f1", regs=regs, row_map=rmap,
                        start_responder=resp, flaky_row0=flaky, bar0_chmod=mode,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{label} unexpectedly passed")
                    self.assertFalse(info["taint_exists"], f"{label} must not write taint")
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")

        # 4. DSOV=1 with EN_SW=1 must be refused on both 8 GB (0x20c2) and 10 GB (0x20f1) with zero mutations
        for did_ensw in ("0x20c2", "0x20f1"):
            with self.subTest(dsov1_ensw1=did_ensw):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_media_wrapper_custom(
                        Path(td), did=did_ensw, regs={0x820084: 1, 0x820040: 1},
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["probe"] or {}).get("errors") or [])
                    self.assertIn("EN_SW=0x1", errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["override"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")
                    self.assertNotIn("modprobe nvidia", info["events"])
                    self.assertNotIn("insmod", info["events"])

        # 5. FUSECTRL not idle, bad CRC_STATUS, and nonzero DEBUGCTRL refuse with ZERO writes to 0x820000 or 0x820004
        for lbl, init_regs, want_err in (
            ("fusectrl_not_idle_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (1 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "FUSECTRL"),
            ("bad_crc_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x00, 0x820060: 0, 0x820000: (4 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "CRC_STATUS"),
            ("debugctrl_nonzero_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 2, 0x820000: (4 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "DEBUGCTRL"),
        ):
            with self.subTest(no_write_case=lbl):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_media_wrapper_custom(
                        Path(td), did="0x20f1", regs=init_regs, start_responder=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["probe"] or {}).get("errors") or [])
                    self.assertIn(want_err, errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["override"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")
                    with open(info["res0"], "rb") as fh:
                        fh.seek(0x820000)
                        got_fc = struct.unpack("<I", fh.read(4))[0]
                        got_fa = struct.unpack("<I", fh.read(4))[0]
                    self.assertEqual(got_fc, init_regs[0x820000], "0x820000 FUSECTRL must not be written")
                    self.assertEqual(got_fa, init_regs[0x820004], "0x820004 FUSEADDR must not be written")

if __name__ == "__main__":
    unittest.main()
