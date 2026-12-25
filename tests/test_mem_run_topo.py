"""Offline unit & integration tests for mem_runner.py, hbm_topo.py, cimp_mem.py, and HBM TUI bindings.

Zero GPU, zero driver, zero network, zero writes outside temp directories.
Covers:
- Pinned memtest_vulkan v0.5.0 SHA-256 verification (accepts pinned, rejects tampered, --allow-unpinned,
  safe atomic archive install 0755, path-traversal refusal).
- Headless Vulkan vk_egl_icd.json generation (libEGL_nvidia.so.0, api_version 1.4.351, env vars, auto-detect).
- PTY + process-group termination (Ctrl+C -> 2s grace -> os.killpg(SIGTERM) -> 3s grace -> os.killpg(SIGKILL)),
  explicitly testing a forked worker child that ignores SIGINT like real memtest_vulkan v0.5.0.
- Canonical lock ordering (/run/lock/vfi-burn.lock then /run/lock/vfi-pico.lock, O_NOFOLLOW|O_CLOEXEC, 0600)
  and temp-driver shell wrapper safety checks (loaded nvidia refusal, busy lock rc 75, trap cleanup, /dev nodes).
- E2E --mock-log capture + private 0600 receipt + ALL 6 IFTTT branches:
  UNLOCK_READY_RETEST_80GB, VERIFIED_CLEAN_80GB, RESET_TO_ACTIVATE_HW_REMAP,
  RETIRE_64K_PAGES, ITERATE_CAPTURE, FBP_FUSE_LAST_RESORT.
- GA100 6-stack HBM2e topology decoder across 0x852, 0x840, 0x009, 0x024, snapshot JSON, pair-rule warnings,
  ASCII + JSON output, and invalid mask refusal.
- TUI smoke tests for Stage 2 [M] [R] RunMemtest, [T] Topo, and IFTTT Next-Step banner rendering.
"""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(REPO, "tools")
MEM_DIR = os.path.join(TOOLS, "mem")
CIMP_DIR = os.path.join(TOOLS, "cimp")
CIMP_BIN = os.path.join(CIMP_DIR, "cimp.py")
SYNTH_SNAP = os.path.join(REPO, "tests", "burn_fixtures", "synth-snap.json")

for _p in (TOOLS, MEM_DIR, CIMP_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import badblk_plan as bp  # noqa: E402
import cimp as cimp_mod  # noqa: E402
import cimp_mem as cmem  # noqa: E402
import cimp_ui as ui  # noqa: E402
import hbm_topo as ht  # noqa: E402
import mem_runner as mr  # noqa: E402


def _make_tar_xz(out_path: str, member_name: str, payload: bytes) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=member_name)
        ti.size = len(payload)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(payload))
    with lzma.open(out_path, "wb") as xzf:
        xzf.write(buf.getvalue())


class _StubScreen:
    """Minimal curses screen double for HBM overlay rendering smoke tests."""

    def __init__(self, h: int = 44, w: int = 124, keys: list[int] | None = None):
        self.h = h
        self.w = w
        self.drawn: list[tuple[int, int, str]] = []
        self._keys = list(keys or [])

    def getmaxyx(self):
        return (self.h, self.w)

    def erase(self):
        self.drawn = []

    def addnstr(self, y, x, s, n, attr=0):
        self.drawn.append((y, x, s[:n]))

    def addstr(self, y, x, s, attr=0):
        self.drawn.append((y, x, s))

    def refresh(self):
        pass

    def timeout(self, ms):
        pass

    def keypad(self, flag):
        pass

    def getch(self):
        return self._keys.pop(0) if self._keys else 27


class MemRunnerVerificationAndIcdTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-mem-test-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def test_pinned_v050_constants(self):
        self.assertEqual(mr.MEMTEST_VULKAN_VERSION, "0.5.0")
        self.assertEqual(mr.MEMTEST_VULKAN_BIN_SHA256, "eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760")
        self.assertEqual(mr.MEMTEST_VULKAN_BIN_SIZE, 846136)
        self.assertEqual(mr.MEMTEST_VULKAN_ARCHIVE_SHA256, "0e058c28b9d0d6eb04f5edeebce73e8106f88c4ea307d46e98c715da61117d52")
        self.assertEqual(mr.MEMTEST_VULKAN_ARCHIVE_SIZE, 272336)
        self.assertIn("GpuZelenograd/memtest_vulkan/releases/download/v0.5.0/", mr.MEMTEST_VULKAN_URL)

    def test_verify_binary_pinned_tampered_and_allow_unpinned(self):
        payload = b"\x7fELF-synthetic-memtest-binary-v050"
        want_sha = hashlib.sha256(payload).hexdigest()
        bin_p = os.path.join(self.td, "memtest_vulkan")
        with open(bin_p, "wb") as fh:
            fh.write(payload)

        with mock.patch.object(mr, "MEMTEST_VULKAN_BIN_SHA256", want_sha), \
             mock.patch.object(mr, "MEMTEST_VULKAN_BIN_SIZE", len(payload)):
            ok_info = mr.verify_memtest_binary(bin_p)
            self.assertTrue(ok_info["ok"])
            self.assertTrue(ok_info["pinned_match"])
            self.assertEqual(ok_info["sha256"], want_sha)

            # Tamper 1 byte -> MUST refuse
            with open(bin_p, "wb") as fh:
                fh.write(payload + b"X")
            with self.assertRaises(ValueError) as ctx:
                mr.verify_memtest_binary(bin_p)
            self.assertIn("SHA-256/size mismatch", str(ctx.exception))

            # Explicit --allow-unpinned accepts it and flags pinned_match=False
            unp = mr.verify_memtest_binary(bin_p, allow_unpinned=True)
            self.assertTrue(unp["ok"])
            self.assertFalse(unp["pinned_match"])
            self.assertTrue(unp["allow_unpinned"])

    def test_atomic_archive_install_and_traversal_refusal(self):
        payload = b"\x7fELF-pinned-archive-payload"
        want_sha = hashlib.sha256(payload).hexdigest()
        arch_good = os.path.join(self.td, "good.tar.xz")
        _make_tar_xz(arch_good, "memtest_vulkan", payload)
        cache_dir = os.path.join(self.td, "cache")

        with mock.patch.object(mr, "MEMTEST_VULKAN_BIN_SHA256", want_sha), \
             mock.patch.object(mr, "MEMTEST_VULKAN_BIN_SIZE", len(payload)):
            res = mr.install_memtest_from_archive(arch_good, cache_dir=cache_dir)
            self.assertTrue(res["ok"])
            self.assertTrue(res["pinned_match"])
            self.assertEqual(os.stat(res["path"]).st_mode & 0o777, 0o755)
            self.assertEqual(os.stat(cache_dir).st_mode & 0o777, 0o700)

            # Tampered archive refused
            arch_bad = os.path.join(self.td, "bad.tar.xz")
            _make_tar_xz(arch_bad, "memtest_vulkan", payload + b"tamper")
            with self.assertRaises(ValueError):
                mr.install_memtest_from_archive(arch_bad, cache_dir=cache_dir)

            # Path traversal archive refused
            arch_trav = os.path.join(self.td, "trav.tar.xz")
            _make_tar_xz(arch_trav, "../memtest_vulkan", payload)
            with self.assertRaises(ValueError) as ctx:
                mr.install_memtest_from_archive(arch_trav, cache_dir=cache_dir)
            self.assertIn("path traversal", str(ctx.exception))

    def test_headless_vulkan_icd_generation_and_autodetect(self):
        drv_dir = os.path.join(self.td, "drv", "open615")
        vk_dir = os.path.join(self.td, "drv", "vk615")
        os.makedirs(drv_dir)
        os.makedirs(vk_dir)
        lib_egl = os.path.join(vk_dir, "libEGL_nvidia.so.0")
        with open(lib_egl, "wb") as fh:
            fh.write(b"\x7fELF")

        self.assertEqual(mr.detect_vk_dir(driver_dir=drv_dir), vk_dir)

        icd_out = os.path.join(self.td, "icd")
        built = mr.build_headless_vulkan_env(vk_dir, icd_out, base_env={"LD_LIBRARY_PATH": "/usr/lib"})
        self.assertEqual(built["vk_dir"], vk_dir)
        self.assertEqual(os.stat(built["icd_path"]).st_mode & 0o777, 0o600)
        with open(built["icd_path"], "r", encoding="utf-8") as fh:
            icd = json.load(fh)
        self.assertEqual(icd["file_format_version"], "1.0.1")
        self.assertEqual(icd["ICD"]["library_path"], lib_egl)
        self.assertEqual(icd["ICD"]["api_version"], "1.4.351")
        env = built["env"]
        self.assertEqual(env["VK_DRIVER_FILES"], built["icd_path"])
        self.assertEqual(env["VK_ICD_FILENAMES"], built["icd_path"])
        self.assertEqual(env["__EGL_VENDOR_LIBRARY_FILENAMES"], built["egl_vendor_path"])
        self.assertTrue(env["LD_LIBRARY_PATH"].startswith(vk_dir + ":"))


class PtyProcessGroupTerminationTest(unittest.TestCase):
    """Tests field-verified PTY Ctrl+C -> killpg(SIGTERM) -> killpg(SIGKILL) termination."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-pty-test-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _pid_alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def test_pty_ctrl_c_stops_cleanly_on_pass_banner(self):
        script = os.path.join(self.td, "fake_ctrlc.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent("""\
                import signal, sys, time
                signal.signal(signal.SIGINT, signal.default_int_handler)
                print("memtest_vulkan: testing 76000 MB", flush=True)
                print("Standard 5-minute test PASSed!", flush=True)
                try:
                    time.sleep(30)
                except KeyboardInterrupt:
                    sys.exit(0)
            """))
        res = mr.run_memtest_pty(
            [sys.executable, script],
            timeout=10.0,
            stop_on_pass=True,
            sigint_grace=1.5,
            sigterm_grace=1.5,
        )
        self.assertTrue(res["passed_banner_seen"])
        self.assertFalse(res["timed_out"])
        self.assertTrue(res["ctrl_c_sent"])
        self.assertEqual(res["termination_stage"], "ctrl_c")

    def test_pty_escalates_to_killpg_sigterm_killing_forked_worker_ignoring_sigint(self):
        """Reproduces real memtest_vulkan v0.5.0: ignores Ctrl+C/SIGINT and has a forked worker in same pgid."""
        worker_pid_file = os.path.join(self.td, "worker.pid")
        script = os.path.join(self.td, "fake_fork_worker.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(f"""\
                import os, signal, subprocess, sys, time
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                # Spawn a worker child in the SAME process group that also ignores SIGINT
                w = subprocess.Popen([
                    sys.executable, "-c",
                    "import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); time.sleep(60)"
                ])
                with open({worker_pid_file!r}, "w") as pf:
                    pf.write(str(w.pid))
                print("memtest_vulkan: testing 80766 MB", flush=True)
                print("Standard 5-minute test PASSed!", flush=True)
                print("Continuing extended test...", flush=True)
                while True:
                    time.sleep(0.2)
            """))
        res = mr.run_memtest_pty(
            [sys.executable, script],
            timeout=10.0,
            stop_on_pass=True,
            sigint_grace=0.4,
            sigterm_grace=2.0,
        )
        self.assertTrue(res["passed_banner_seen"])
        self.assertTrue(res["ctrl_c_sent"])
        self.assertTrue(res["sigterm_pg_sent"])
        self.assertEqual(res["termination_stage"], "sigterm_pg")
        self.assertTrue(os.path.isfile(worker_pid_file))
        wpid = int(open(worker_pid_file).read().strip())
        # Give kernel a tiny moment to reap if needed, then assert worker is completely dead
        time.sleep(0.1)
        self.assertFalse(self._pid_alive(wpid), "forked worker pid %d survived killpg(SIGTERM)" % wpid)

    def test_pty_escalates_to_killpg_sigkill_when_both_sigint_and_sigterm_ignored(self):
        worker_pid_file = os.path.join(self.td, "stubborn_worker.pid")
        script = os.path.join(self.td, "fake_stubborn.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(f"""\
                import signal, subprocess, sys, time
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                w = subprocess.Popen([
                    sys.executable, "-c",
                    "import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
                ])
                with open({worker_pid_file!r}, "w") as pf:
                    pf.write(str(w.pid))
                print("memtest_vulkan: testing 64000 MB", flush=True)
                while True:
                    time.sleep(0.2)
            """))
        res = mr.run_memtest_pty(
            [sys.executable, script],
            timeout=0.5,
            stop_on_pass=True,
            sigint_grace=0.25,
            sigterm_grace=0.25,
        )
        self.assertTrue(res["timed_out"])
        self.assertTrue(res["ctrl_c_sent"])
        self.assertTrue(res["sigterm_pg_sent"])
        self.assertTrue(res["sigkill_pg_sent"])
        self.assertEqual(res["termination_stage"], "sigkill_pg")
        wpid = int(open(worker_pid_file).read().strip())
        time.sleep(0.1)
        self.assertFalse(self._pid_alive(wpid), "stubborn worker pid %d survived killpg(SIGKILL)" % wpid)


class LocksAndTempDriverWrapperTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-lock-test-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def test_canonical_locks_order_permissions_and_symlink_refusal(self):
        b_lock = os.path.join(self.td, "vfi-burn.lock")
        p_lock = os.path.join(self.td, "vfi-pico.lock")
        fds = mr.acquire_canonical_locks(b_lock, p_lock)
        try:
            self.assertEqual(os.stat(b_lock).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(p_lock).st_mode & 0o777, 0o600)
            # Second concurrent acquire fails busy
            with self.assertRaises(mr.LockBusyError):
                mr.acquire_canonical_locks(b_lock, p_lock)
        finally:
            mr.release_canonical_locks(fds)

        # Symlink lock refused (O_NOFOLLOW)
        sym_lock = os.path.join(self.td, "sym.lock")
        os.symlink(b_lock, sym_lock)
        with self.assertRaises(OSError):
            mr.acquire_canonical_locks(sym_lock, p_lock)

    def test_temp_driver_wrapper_safety_gates_and_cleanup(self):
        sh_src = mr.TEMP_DRIVER_MEM_WRAPPER_SH
        self.assertIn("vfi-burn.lock", sh_src)
        self.assertIn("vfi-pico.lock", sh_src)
        self.assertLess(sh_src.index("lock_one(burn_lock)"), sh_src.index("lock_one(pico_lock)"))
        self.assertIn("O_NOFOLLOW", sh_src)
        self.assertIn("O_CLOEXEC", sh_src)
        self.assertIn("trap restore_stub EXIT", sh_src)
        self.assertIn("/dev/nvidiactl", sh_src)
        self.assertIn("/dev/nvidia0", sh_src)
        self.assertIn("/dev/nvidia-modeset", sh_src)
        self.assertIn("/dev/nvidia-uvm", sh_src)
        self.assertIn("1.4.351", sh_src)
        self.assertIn("os.killpg(pgid, signal.SIGTERM)", mr.REMOTE_PTY_EXEC_PY)
        self.assertIn("os.killpg(pgid, signal.SIGKILL)", mr.REMOTE_PTY_EXEC_PY)

        # Live dry execution of TEMP_DRIVER_MEM_WRAPPER_SH against fake /proc/modules with nvidia loaded
        wrap_p = os.path.join(self.td, "wrap.sh")
        with open(wrap_p, "w", encoding="utf-8") as fh:
            fh.write(sh_src)
        os.chmod(wrap_p, 0o700)

        fake_mods = os.path.join(self.td, "proc_modules")
        with open(fake_mods, "w", encoding="utf-8") as fh:
            fh.write("nvidia 12345 0 - Live 0x0\n")

        b_lock = os.path.join(self.td, "b.lock")
        p_lock = os.path.join(self.td, "p.lock")
        env = dict(os.environ)
        env["CIMP_MEM_PROC_MODULES"] = fake_mods
        env["VFI_BURN_LOCK"] = b_lock
        env["VFI_PICO_LOCK"] = p_lock
        p = subprocess.run(
            ["bash", wrap_p, "0000:05:00.0", "system", "", "/bin/true", "5", "0", "0", "", ""],
            env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(p.returncode, 0)
        run_obj = mr._extract_sentinel_json(p.stdout, mr.RUN_SENTINEL)
        rst_obj = mr._extract_sentinel_json(p.stdout, mr.RESTORE_SENTINEL)
        self.assertIsNotNone(run_obj)
        self.assertFalse(run_obj["ok"])
        self.assertTrue(any("already loaded" in e for e in run_obj["errors"]), run_obj)
        self.assertIsNotNone(rst_obj)

        # Busy canonical burn lock fails with rc 75 before touching anything
        held = mr.acquire_canonical_locks(b_lock, p_lock)
        try:
            p2 = subprocess.run(
                ["bash", wrap_p, "0000:05:00.0", "system", "", "/bin/true", "5", "0", "0", "", ""],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p2.returncode, 75)
            run_obj2 = mr._extract_sentinel_json(p2.stdout, mr.RUN_SENTINEL)
            self.assertIsNotNone(run_obj2)
            self.assertTrue(any("lock busy" in e for e in run_obj2["errors"]), run_obj2)
        finally:
            mr.release_canonical_locks(held)


class IftttAndMockE2ETest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-ifttt-test-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str) -> str:
        p = os.path.join(self.td, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        return p

    def test_all_six_ifttt_branches_and_mock_e2e_cli_receipt(self):
        # 1. UNLOCK_READY_RETEST_80GB (clean 64 GiB pass via CLI --mock-log + --save-receipt + --snapshot)
        log64 = self._write("pass64.log", "memtest_vulkan: testing 62000 MB\nStandard 5-minute test PASSed!\n")
        nsmi64 = self._write("nsmi64.txt", textwrap.dedent("""\
            GPU 00000000:05:00.0
                GPU UUID                              : GPU-11111111-2222-3333-4444-555555555555
                FB Memory Usage
                    Total                             : 65536 MiB
                ECC Mode
                    Current                           : Disabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        with open(SYNTH_SNAP, "r", encoding="utf-8") as _sfh:
            _snap5 = json.load(_sfh)
        _snap5["bdf"] = "0000:05:00.0"
        _snap5["gpu_uuid"] = "GPU-11111111-2222-3333-4444-555555555555"
        snap5_p = self._write("snap5.json", json.dumps(_snap5))
        dm_clean = self._write("dmesg_clean.txt", "[ 10.0] kernel: clean\n")
        rcpt64 = os.path.join(self.td, "card-64g.receipt.json")
        p = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run",
                "--card", "t1", "--bdf", "0000:05:00.0",
                "--snapshot", snap5_p,
                "--mock-log", log64, "--mock-nsmi", nsmi64, "--mock-dmesg", dm_clean,
                "--save-receipt", rcpt64, "--json",
            ],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["ifttt"]["code"], "UNLOCK_READY_RETEST_80GB")
        self.assertEqual(data["report"]["verdict"], "CLEAN")
        self.assertEqual(os.stat(rcpt64).st_mode & 0o777, 0o600)
        saved = bp.load_receipt(rcpt64)
        self.assertEqual(saved["card_identity"]["card_label"], "t1")
        self.assertEqual(saved["card_identity"]["bdf"], "0000:05:00.0")
        self.assertEqual(saved["card_identity"]["gpu_uuid"], "GPU-11111111-2222-3333-4444-555555555555")
        self.assertEqual(len(saved["card_identity"]["die_id_sha256"]), 16)
        import cimp_plan as _cp
        self.assertEqual(saved["card_identity"]["die_id_sha256"], _cp.snapshot_die_id_sha256(SYNTH_SNAP))
        self.assertEqual(saved["runtime_context"]["ecc_mode"], "OFF")
        self.assertEqual(saved["ifttt"]["code"], "UNLOCK_READY_RETEST_80GB")

        # 2. VERIFIED_CLEAN_80GB (clean 80 GiB pass with clean nvidia-smi health telemetry)
        log80 = self._write("pass80.log", "memtest_vulkan: testing 79000 MB\nStandard 5-minute test PASSed!\n")
        nsmi80_clean = self._write("nsmi80_clean.txt", textwrap.dedent("""\
            GPU 00000000:05:00.0
                GPU UUID                              : GPU-11111111-2222-3333-4444-555555555555
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        res80 = mr.run_mem_e2e(mock_log=log80, mock_nsmi=nsmi80_clean, mock_dmesg=dm_clean, bdf="0000:05:00.0", vram_gib=80.0)
        self.assertEqual(res80["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

        # 3. RESET_TO_ACTIVATE_HW_REMAP (clean 80 GiB pass + Remapped Rows Pending: Yes, Failure: No, Uncorr: 0)
        nsmi_pend = self._write("nsmi_pend.txt", textwrap.dedent("""\
            GPU 00000000:05:00.0
                GPU UUID                              : GPU-11111111-2222-3333-4444-555555555555
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 1
                    Uncorrectable Error               : 0
                    Pending                           : Yes
                    Remapping Failure Occurred        : No
        """))
        res_pend = mr.run_mem_e2e(mock_log=log80, mock_nsmi=nsmi_pend, bdf="0000:05:00.0")
        self.assertEqual(res_pend["report"]["verdict"], "CLEAN")
        self.assertEqual(res_pend["ifttt"]["code"], "RESET_TO_ACTIVATE_HW_REMAP")
        self.assertEqual(res_pend["ifttt"]["stage"], "hw_remap_reset")
        self.assertIn("spare row", res_pend["ifttt"]["headline"].lower())

        # 4. RETIRE_64K_PAGES (FIXED_SINGLE_BIT <= 512 pages)
        log_sbe = self._write("sbe.log", textwrap.dedent("""\
            memtest_vulkan: testing 62000 MB
            INITIAL_READ ERROR at 0x00000003d54e1200: expected 0x00000000, read 0x00000001
        """))
        res_sbe = mr.run_mem_e2e(mock_log=log_sbe, vram_gib=64.0)
        self.assertEqual(res_sbe["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res_sbe["ifttt"]["code"], "RETIRE_64K_PAGES")

        # 5. ITERATE_CAPTURE (INSUFFICIENT_EVIDENCE and NO_ADDRESSES_PARSED)
        log_inc = self._write("inc.log", "memtest_vulkan: testing 62000 MB\n")
        res_inc = mr.run_mem_e2e(mock_log=log_inc, vram_gib=64.0)
        self.assertEqual(res_inc["report"]["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(res_inc["ifttt"]["code"], "ITERATE_CAPTURE")

        log_noaddr = self._write("noaddr.log", "memtest_vulkan: testing 62000 MB\nERROR: unexpected memory failure\n")
        res_na = mr.run_mem_e2e(mock_log=log_noaddr, vram_gib=64.0)
        self.assertEqual(res_na["report"]["verdict"], "NO_ADDRESSES_PARSED")
        self.assertEqual(res_na["ifttt"]["code"], "ITERATE_CAPTURE")

        # 6. FBP_FUSE_LAST_RESORT (remap_failure=Yes AND >512 pages)
        nsmi_fail = self._write("nsmi_fail.txt", textwrap.dedent("""\
            GPU 00000000:05:00.0
                FB Memory Usage
                    Total                             : 81920 MiB
                Remapped Rows
                    Correctable Error                 : 8
                    Uncorrectable Error               : 1
                    Pending                           : No
                    Remapping Failure Occurred        : Yes
        """))
        res_rf = mr.run_mem_e2e(mock_log=log80, mock_nsmi=nsmi_fail, bdf="0000:05:00.0")
        self.assertEqual(res_rf["ifttt"]["code"], "FBP_FUSE_LAST_RESORT")

        over_rep = {
            "verdict": "LOCALIZED_CLUSTER",
            "address_space": "physical_mapped",
            "vram_gib": 80.0,
            "pass_evidence": False,
            "event_count": 600,
            "granularities": {"64k": {"unique_pages": 513}},
            "runtime_context": {},
        }
        self.assertEqual(mr.compute_ifttt_next_step(over_rep)["code"], "FBP_FUSE_LAST_RESORT")


class HbmTopologyDecoderTest(unittest.TestCase):
    def test_64g_stock_0x852_to_80g_0x840(self):
        topo = ht.decode_hbm_topology(
            fbp_disable="0x852",
            fbp_defective="0x840",
            fbpa_disable="0xc0330c",
            fbpa_defective="0xc03000",
            fbio_disable="0xc0330c",
            fbio_defective="0xc03000",
            rop_l2_disable="0xc0330c",
            rop_l2_defective="0xc03000",
        )
        s = topo["summary"]
        self.assertEqual(s["active_gib"], 64)
        self.assertEqual(s["unlock_ceiling_gib"], 80)
        self.assertEqual(s["unlockable_gib"], 16)
        self.assertEqual(s["harvested_fbps"], [1, 4])
        self.assertEqual(s["defective_fbps"], [6, 11])
        self.assertTrue(s["pair_rule_consistent"])
        self.assertTrue(s["even_odd_balanced_now"])
        self.assertTrue(s["unlock_eligible_80g"])
        self.assertEqual(topo["warnings"], [])

        by_site = {st["site"]: st["state"] for st in topo["stacks"]}
        self.assertEqual(by_site, {
            0: "ACTIVE",
            1: "HARVESTED_UNLOCKABLE",
            2: "ACTIVE",
            3: "ACTIVE",
            4: "DEFECTIVE",
            5: "ACTIVE",
        })

    def test_80g_masks_0x840_0x009_and_0x024(self):
        # 0x840: 5 full active stacks, Site 4 (6,11) defective
        t840 = ht.decode_hbm_topology(fbp_disable=0x840, fbp_defective=0x840)
        self.assertEqual(t840["summary"]["active_gib"], 80)
        self.assertEqual(t840["summary"]["unlock_ceiling_gib"], 80)
        self.assertEqual(t840["stacks"][4]["state"], "DEFECTIVE")
        self.assertEqual(sum(1 for st in t840["stacks"] if st["state"] == "ACTIVE"), 5)

        # 0x009 (FBPs 0, 3): Site 0 (0,2) and Site 2 (3,5) are PARTIAL_STACK
        t009 = ht.decode_hbm_topology(fbp_disable=0x009, fbp_defective=0x009)
        self.assertEqual(t009["summary"]["active_gib"], 80)
        self.assertEqual(t009["stacks"][0]["state"], "PARTIAL_STACK")
        self.assertEqual(t009["stacks"][2]["state"], "PARTIAL_STACK")
        self.assertEqual(t009["stacks"][0]["fbp_states"], {"0": "DEFECTIVE", "2": "ACTIVE"})
        self.assertEqual(t009["stacks"][2]["fbp_states"], {"3": "DEFECTIVE", "5": "ACTIVE"})
        self.assertTrue(t009["summary"]["even_odd_balanced_now"])

        # 0x024 (FBPs 2, 5): Site 0 (0,2) and Site 2 (3,5) are PARTIAL_STACK
        t024 = ht.decode_hbm_topology(fbp_disable=0x024, fbp_defective=0x024)
        self.assertEqual(t024["summary"]["active_gib"], 80)
        self.assertEqual(t024["stacks"][0]["state"], "PARTIAL_STACK")
        self.assertEqual(t024["stacks"][2]["state"], "PARTIAL_STACK")
        self.assertEqual(t024["stacks"][0]["fbp_states"], {"0": "ACTIVE", "2": "DEFECTIVE"})
        self.assertEqual(t024["stacks"][2]["fbp_states"], {"3": "ACTIVE", "5": "DEFECTIVE"})

    def test_snapshot_cli_ascii_and_invalid_mask_refusals(self):
        p = subprocess.run(
            [sys.executable, "-I", CIMP_BIN, "mem", "topo", SYNTH_SNAP, "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        topo = json.loads(p.stdout)
        self.assertEqual(topo["schema"], ht.TOPO_SCHEMA)
        self.assertEqual(topo["summary"]["active_gib"], 64)
        self.assertEqual(topo["summary"]["unlock_ceiling_gib"], 80)

        lines = ht.format_topo_lines(topo)
        txt = "\n".join(lines)
        self.assertIn("Physical Die Layout", txt)
        self.assertIn("Site 4", txt)
        self.assertNotIn("\u2014", txt)
        self.assertNotIn("\u2013", txt)

        # Invalid masks refused
        for bad_dis, bad_def in [(-1, 0), (0x1000, 0), (0, "nothex"), ("0x852", 0xFFFF)]:
            with self.assertRaises(ValueError):
                ht.decode_hbm_topology(fbp_disable=bad_dis, fbp_defective=bad_def)
        with self.assertRaises(ValueError):
            ht.decode_hbm_topology(fbp_disable=0x840, fbp_defective=0x840, fbpa_disable=0x1000000)

        # Pair mismatch warning emitted
        t_warn = ht.decode_hbm_topology(fbp_disable=0x840, fbp_defective=0x840, fbpa_disable=0x0)
        self.assertFalse(t_warn["summary"]["pair_rule_consistent"])
        self.assertTrue(any("disagrees with pair_expand" in w for w in t_warn["warnings"]))


class HbmOverlayTuiSmokeTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-tui-hbm-")
        self.addCleanup(shutil.rmtree, self.td, True)
        self.snap_copy = os.path.join(self.td, "snap.json")
        shutil.copyfile(SYNTH_SNAP, self.snap_copy)

    def _col(self):
        return {k: 0 for k in ("hdr", "bar", "dim", "title", "cyan", "green", "yellow", "red")}

    def test_tui_topo_and_run_memtest_ifttt_banner(self):
        with mock.patch.dict(os.environ, {"HOME": self.td}):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)

            # 1. [T] Topo auto-uses loaded snapshot and renders GA100 6-stack diagram
            self.assertTrue(st.hbm_load_topo())
            self.assertTrue(st.hbm_show_topo)
            scr = _StubScreen()
            ui._draw_hbm_overlay(scr, st, self._col())
            rendered_topo = "\n".join(t for _, _, t in scr.drawn)
            self.assertIn("HBM TOPOLOGY", rendered_topo)
            self.assertIn("Site 4", rendered_topo)
            self.assertIn("[R]RunMemtest", rendered_topo)
            self.assertIn("[T]Topo", rendered_topo)

            # Toggle back off
            self.assertTrue(st.hbm_toggle_topo())
            self.assertFalse(st.hbm_show_topo)

            # 2. [R] RunMemtest via mock log + clean telemetry saves 0600 receipt, auto-loads, and renders IFTTT banner
            mock_log = os.path.join(self.td, "pass64.log")
            with open(mock_log, "w", encoding="utf-8") as fh:
                fh.write(
                    "1: Bus=0x00:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
                    "Standard 5-minute test of 1: Bus=0x00:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
                    "Standard 5-minute test PASSed!\n"
                )
            mock_nsmi = os.path.join(self.td, "nsmi64_tui.txt")
            with open(mock_nsmi, "w", encoding="utf-8") as fh:
                fh.write(
                    "GPU 00000000:00:00.0\n"
                    "    GPU UUID                              : GPU-11111111-2222-3333-4444-555555555555\n"
                    "    FB Memory Usage\n"
                    "        Total                             : 65536 MiB\n"
                    "    ECC Mode\n"
                    "        Current                           : Disabled\n"
                    "    Remapped Rows\n"
                    "        Correctable Error                 : 0\n"
                    "        Uncorrectable Error               : 0\n"
                    "        Pending                           : No\n"
                    "        Remapping Failure Occurred        : No\n"
                )
            mock_dm = os.path.join(self.td, "dmesg_tui.txt")
            with open(mock_dm, "w", encoding="utf-8") as fh:
                fh.write("[ 1.0] kernel: clean\n")
            ok_r, msg_r = st.hbm_run_memtest(target_mode="local", mock_log=mock_log, mock_nsmi=mock_nsmi, mock_dmesg=mock_dm)
            self.assertTrue(ok_r, msg_r)
            self.assertTrue(os.path.isfile(st.hbm_last_receipt_path))
            self.assertEqual(os.stat(st.hbm_last_receipt_path).st_mode & 0o777, 0o600)
            self.assertIsNotNone(st.hbm_ifttt)
            self.assertEqual(st.hbm_ifttt["code"], "UNLOCK_READY_RETEST_80GB")

            scr2 = _StubScreen()
            ui._draw_hbm_overlay(scr2, st, self._col())
            rendered_ifttt = "\n".join(t for _, _, t in scr2.drawn)
            self.assertIn("IFTTT [UNLOCK_READY_RETEST_80GB]:", rendered_ifttt)
            nxt_txt, nxt_col = ui._hbm_next_step_text(st)
            self.assertIn("UNLOCK_READY_RETEST_80GB", nxt_txt)
            self.assertEqual(nxt_col, "green")

            # 3. _run_hbm_overlay [T] key triggers topology view and Esc exits cleanly
            st.hbm_show_topo = False
            scr_k = _StubScreen(keys=[ord("t"), 27])
            ui._run_hbm_overlay(scr_k, st, self._col())
            self.assertTrue(st.hbm_show_topo)



class V22ReleaseBlockerRegressionTest(unittest.TestCase):
    """Regression suite covering every P1 release blocker from V22_RELEASE_REVIEW_b344001."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-blockers-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def _make_fake_bar0_env(self, bdf: str, fuse_words: list[int], *, dsov: int = 1, en_sw: int = 0):
        """Create a fake sysfs PCI device + 16 MiB resource0 mmap + background fuse-read responder."""
        import mmap
        import struct
        import threading

        sysfs = os.path.join(self.td, "sysfs-pci-%s" % os.urandom(3).hex())
        dev_dir = os.path.join(sysfs, "devices", bdf)
        os.makedirs(dev_dir, exist_ok=True)
        with open(os.path.join(dev_dir, "vendor"), "w", encoding="utf-8") as fh:
            fh.write("0x10de\n")
        with open(os.path.join(dev_dir, "device"), "w", encoding="utf-8") as fh:
            fh.write("0x20b5\n")
        res0 = os.path.join(dev_dir, "resource0")
        with open(res0, "wb") as fh:
            fh.truncate(0x1000000)
        fd = os.open(res0, os.O_RDWR)
        mm = mmap.mmap(fd, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        struct.pack_into("<I", mm, 0x820084, dsov)
        struct.pack_into("<I", mm, 0x820040, en_sw)
        struct.pack_into("<I", mm, 0x820000, 0x00040000)  # IDLE
        struct.pack_into("<I", mm, 0x820004, 0x0000005A)  # sentinel initial FUSEADDR

        stop_ev = threading.Event()
        row_map = {8 + i: (w & 0xFFFFFFFF) for i, w in enumerate(fuse_words)}

        def _serve_fuse_reads():
            while not stop_ev.is_set():
                ctrl = struct.unpack_from("<I", mm, 0x820000)[0]
                if (ctrl & 3) == 1:
                    row = struct.unpack_from("<I", mm, 0x820004)[0]
                    val = row_map.get(row, 0)
                    struct.pack_into("<I", mm, 0x820008, val)
                    struct.pack_into("<I", mm, 0x820000, 0x00040000)
                time.sleep(0.0005)

        t = threading.Thread(target=_serve_fuse_reads, daemon=True)
        t.start()

        def _cleanup():
            stop_ev.set()
            t.join(timeout=2.0)
            mm.close()
            os.close(fd)

        self.addCleanup(_cleanup)
        return sysfs, mm

    def test_blocker1_temp_driver_die_id_parity_and_mismatch_refusal(self):
        import struct
        import cimp_plan as _cp

        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            snap = json.load(fh)
        rows = [int(snap["rows"][r], 0) if isinstance(snap["rows"][r], str) else int(snap["rows"][r]) for r in range(8, 16)]
        ctrl_die = mr._load_snapshot_die_id(SYNTH_SNAP)
        self.assertEqual(len(ctrl_die), 16)
        self.assertEqual(ctrl_die, _cp.snapshot_die_id_sha256(SYNTH_SNAP))

        wrap_p = self._write("wrap_die.sh", mr.TEMP_DRIVER_MEM_WRAPPER_SH, mode=0o700)
        fake_mods = self._write("mods_empty", "ext4 12345 1 - Live 0x0\n")
        b_lock = os.path.join(self.td, "b1.lock")
        p_lock = os.path.join(self.td, "p1.lock")
        missing_bin = os.path.join(self.td, "no_such_memtest_bin")

        # 1a. Matching 8 fuse words MUST pass BAR0 die-ID gate and advance to Step 3 (binary missing check)
        sysfs_ok, mm_ok = self._make_fake_bar0_env("0000:01:00.0", rows)
        env = dict(os.environ)
        env.update({
            "CIMP_MEM_SYSFS_PCI": sysfs_ok,
            "CIMP_MEM_PROC_MODULES": fake_mods,
            "VFI_BURN_LOCK": b_lock,
            "VFI_PICO_LOCK": p_lock,
        })
        p_ok = subprocess.run(
            ["bash", wrap_p, "0000:01:00.0", "system", "", missing_bin, "5", "0", "0", ctrl_die, ""],
            env=env, capture_output=True, text=True, timeout=15,
        )
        obj_ok = mr._extract_sentinel_json(p_ok.stdout, mr.RUN_SENTINEL)
        self.assertIsNotNone(obj_ok)
        # Reached Step 3 binary missing check (meaning Step 2 die-ID matched!)
        self.assertTrue(any("binary missing" in e for e in obj_ok["errors"]), obj_ok)
        # FUSEADDR restored to original 0x5A
        self.assertEqual(struct.unpack_from("<I", mm_ok, 0x820004)[0], 0x5A)

        # 1b. Different card (1 bit flipped in row 8) MUST be refused at Step 2
        bad_rows = list(rows)
        bad_rows[0] ^= 1
        sysfs_diff, _ = self._make_fake_bar0_env("0000:01:00.0", bad_rows)
        env_diff = dict(env, CIMP_MEM_SYSFS_PCI=sysfs_diff)
        p_diff = subprocess.run(
            ["bash", wrap_p, "0000:01:00.0", "system", "", missing_bin, "5", "0", "0", ctrl_die, ""],
            env=env_diff, capture_output=True, text=True, timeout=15,
        )
        obj_diff = mr._extract_sentinel_json(p_diff.stdout, mr.RUN_SENTINEL)
        self.assertIsNotNone(obj_diff)
        self.assertTrue(any("live die_id_sha256" in e and "!=" in e for e in obj_diff["errors"]), obj_diff)

        # 1c. Poisoned / unreadable card (0xffffffff) MUST be refused
        sysfs_pois, _ = self._make_fake_bar0_env("0000:01:00.0", [0xFFFFFFFF] * 8)
        env_pois = dict(env, CIMP_MEM_SYSFS_PCI=sysfs_pois)
        p_pois = subprocess.run(
            ["bash", wrap_p, "0000:01:00.0", "system", "", missing_bin, "5", "0", "0", ctrl_die, ""],
            env=env_pois, capture_output=True, text=True, timeout=15,
        )
        obj_pois = mr._extract_sentinel_json(p_pois.stdout, mr.RUN_SENTINEL)
        self.assertIsNotNone(obj_pois)
        self.assertTrue(any("unreadable or poisoned" in e for e in obj_pois["errors"]), obj_pois)

    def test_blocker2_multigpu_identity_reconciliation_and_pty_selection(self):
        nsmi_two = self._write("two_gpu_nsmi.txt", textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No

            GPU 00000000:02:00.0
                GPU UUID                              : GPU-22222222-2222-2222-2222-222222222222
                FB Memory Usage
                    Total                             : 65536 MiB
                ECC Mode
                    Current                           : Disabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        log_bus1 = self._write("bus1.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))
        log_bus2 = self._write("bus2.log", textwrap.dedent("""\
            1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            2: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            Standard 5-minute test PASSed!
        """))
        log_nohdr = self._write("nohdr.log", "Standard 5-minute test PASSed!\n")

        # 2a. Bus 01 workload + requested BDF 02 on two-GPU capture MUST be refused (no mixed receipt!)
        with self.assertRaises(ValueError) as cm:
            mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_bus1, mock_nsmi=nsmi_two)
        self.assertIn("conflicts with requested target BDF", str(cm.exception))

        # 2b. Bus 02 workload + requested BDF 02 MUST bind GPU 2's UUID, 64 GiB capacity, and ECC=OFF
        dm_b2 = self._write("dm_b2_clean.txt", "[ 1.0] kernel: clean\n")
        rcpt2 = os.path.join(self.td, "gpu2.receipt.json")
        res2 = mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_bus2, mock_nsmi=nsmi_two, mock_dmesg=dm_b2, save_receipt=rcpt2)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["report"]["card_identity"]["bdf"], "0000:02:00.0")
        self.assertEqual(res2["report"]["card_identity"]["gpu_uuid"], "GPU-22222222-2222-2222-2222-222222222222")
        self.assertEqual(res2["vram_gib"], 64.0)
        self.assertEqual(res2["report"]["runtime_context"]["ecc_mode"], "OFF")
        self.assertEqual(res2["ifttt"]["code"], "UNLOCK_READY_RETEST_80GB")

        # 2c. Multi-GPU nvidia-smi without --bdf and without bus header MUST be refused
        with self.assertRaises(ValueError) as cm2:
            mr.run_mem_e2e(mock_log=log_nohdr, mock_nsmi=nsmi_two)
        self.assertIn("multi-GPU", str(cm2.exception))

        # 2d. Live PTY multi-GPU selection prompt selects exact matching Bus=0xBB:DD or refuses
        fake_multi = self._write(
            "fake_multi_gpu.py",
            textwrap.dedent("""\
                #!/usr/bin/env python3
                import sys, time
                print("1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                print("2: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                sys.stdout.write("(first device will be autoselected in 10 seconds)   Override index to test:")
                sys.stdout.flush()
                choice = sys.stdin.readline().strip()
                if choice == "2":
                    print("Standard 5-minute test of 2: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                    print("Standard 5-minute test PASSed!", flush=True)
                    time.sleep(0.2)
                elif choice == "1":
                    print("Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                    print("Standard 5-minute test PASSed!", flush=True)
                    time.sleep(0.2)
            """),
            mode=0o755,
        )
        r_sel = mr.run_memtest_pty([sys.executable, fake_multi], timeout=5.0, target_bdf="0000:01:00.0")
        self.assertEqual(r_sel["selection_error"], "")
        self.assertEqual(r_sel["selected_device_index"], 2)
        self.assertEqual(r_sel["selected_bus_dev"], "01:00")
        self.assertTrue(r_sel["passed_banner_seen"])
        self.assertIn("Standard 5-minute test of 2: Bus=0x01:00", r_sel["stdout"])

        r_nobdf = mr.run_memtest_pty([sys.executable, fake_multi], timeout=5.0, target_bdf="")
        self.assertIn("multiple Vulkan GPUs", r_nobdf["selection_error"])

        r_miss = mr.run_memtest_pty([sys.executable, fake_multi], timeout=5.0, target_bdf="0000:09:00.0")
        self.assertIn("not found among Vulkan devices", r_miss["selection_error"])

    def test_blocker3_failed_or_missing_restore_surfaces_failure_and_preserves_evidence(self):
        nsmi80 = textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """)
        mem_pass = (
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n"
        )
        run_payload = json.dumps({
            "ok": True, "vk_dir": "", "meta": {"passed_banner_seen": True},
            "memtest_log": mem_pass, "nvidia_smi_pre": nsmi80, "nvidia_smi_post": nsmi80, "dmesg_delta": "",
        })
        bad_restore = json.dumps({
            "ok": False, "bdf": "0000:01:00.0", "orig_driver": "pci-stub",
            "restored_driver": "nvidia", "nvidia_still_loaded": True, "error": "rmmod_nvidia_failed",
        })

        fake_ssh_fail = self._write(
            "fake_ssh_restore_fail.py",
            textwrap.dedent("""\
                #!/usr/bin/env python3
                import sys
                print(%r)
                print(%r)
                sys.exit(1)
            """ % (mr.RUN_SENTINEL + run_payload, mr.RESTORE_SENTINEL + bad_restore)),
            mode=0o755,
        )
        rcpt_p = os.path.join(self.td, "should_not_exist.receipt.json")
        res = mr.run_mem_e2e(
            card_label="c1",
            bdf="0000:01:00.0",
            host="bench@198.51.100.10",
            temp_driver=True,
            save_receipt=rcpt_p,
            ssh_cmd=[sys.executable, fake_ssh_fail],
        )
        self.assertFalse(res["ok"])
        self.assertIn("restore failed", res["error"])
        self.assertEqual(res["receipt_path"], "")
        self.assertFalse(os.path.exists(rcpt_p))
        self.assertEqual(res["ifttt"]["code"], "RESTORE_FAILED")
        self.assertEqual(res["ifttt"]["severity"], "red")
        self.assertFalse(res["device_health"]["cleared_for_production"])
        # Evidence MUST be preserved on disk (0600) and in memory
        self.assertTrue(res["evidence_path"].endswith(".failed-restore-evidence.json"))
        self.assertTrue(os.path.isfile(res["evidence_path"]))
        self.assertEqual(os.stat(res["evidence_path"]).st_mode & 0o777, 0o600)
        self.assertIn("Standard 5-minute test PASSed!", res["raw_evidence"]["memtest_log"])

        # CLI must return non-zero exit code when restore fails (both --json and text modes)
        import cimp_mem as _cm
        with mock.patch.object(mr, "run_mem_e2e", return_value=res):
            rc_cli_json = _cm.cmd_mem_run(argv=["--temp-driver", "--host", "bench@198.51.100.10", "--bdf", "0000:01:00.0", "--json"])
            rc_cli_txt = _cm.cmd_mem_run(argv=["--temp-driver", "--host", "bench@198.51.100.10", "--bdf", "0000:01:00.0"])
            self.assertEqual(rc_cli_json, 1)
            self.assertEqual(rc_cli_txt, 1)

        # TUI hbm_run_memtest must return (False, ...) and never claim success
        with mock.patch.dict(os.environ, {"HOME": self.td}):
            st = ui.UIState(cimp_mod, "default", card_label="c1", snap_path=SYNTH_SNAP, start_stage=2)
            with mock.patch.object(mr, "run_mem_e2e", return_value=res):
                ok_ui, msg_ui = st.hbm_run_memtest(target_mode="bench", host="bench@198.51.100.10")
            self.assertFalse(ok_ui)
            self.assertIn("FAILED", msg_ui)
            self.assertEqual(st.hbm_last_receipt_path, "")
            self.assertTrue(bool(st.hbm_error))
            self.assertEqual(st.hbm_ifttt["code"], "RESTORE_FAILED")

        # Live restore_stub in TEMP_DRIVER_MEM_WRAPPER_SH must exit non-zero (86) when restore fails
        rst_harness = self._write(
            "test_restore_rc.sh",
            textwrap.dedent("""                #!/bin/bash
                set -uo pipefail
                BDF="0000:01:00.0"
                SYSFS_PCI="%s"
                PROC_MODULES="%s"
                ORIG_DRIVER="pci-stub"
                ORIG_OVERRIDE=""
                HAS_OVERRIDE_FILE=0
                PRE_MODS=""
                LOADED_TEMP=0
                LOADED_MODS=()
                SIGNAL_RC=0
                RESTORE_RAN=0
                WORKDIR="$(mktemp -d)"
            """ % (os.path.join(self.td, "no_sysfs"), self._write("nv_left_mods", "nvidia 12345 0 - Live 0x0\n")))
            + mr.TEMP_DRIVER_MEM_WRAPPER_SH[mr.TEMP_DRIVER_MEM_WRAPPER_SH.index("restore_stub() {"):mr.TEMP_DRIVER_MEM_WRAPPER_SH.index("trap 'on_signal 130' INT")]
            + "trap restore_stub EXIT\nexit 0\n",
            mode=0o700,
        )
        p_rst = subprocess.run(["bash", rst_harness], capture_output=True, text=True, timeout=10)
        self.assertEqual(p_rst.returncode, 86, p_rst.stdout + p_rst.stderr)
        rst_out = mr._extract_sentinel_json(p_rst.stdout, mr.RESTORE_SENTINEL)
        self.assertIsNotNone(rst_out)
        self.assertFalse(rst_out["ok"])
        self.assertTrue(rst_out["nvidia_still_loaded"])

        # Missing restore sentinel even with rc=0 MUST also fail closed
        fake_ssh_missing = self._write(
            "fake_ssh_restore_missing.py",
            textwrap.dedent("""\
                #!/usr/bin/env python3
                import sys
                print(%r)
                sys.exit(0)
            """ % (mr.RUN_SENTINEL + run_payload)),
            mode=0o755,
        )
        rcpt_m = os.path.join(self.td, "missing_rst.receipt.json")
        res_m = mr.run_mem_e2e(
            bdf="0000:01:00.0",
            host="bench@198.51.100.10",
            temp_driver=True,
            save_receipt=rcpt_m,
            ssh_cmd=[sys.executable, fake_ssh_missing],
        )
        self.assertFalse(res_m["ok"])
        self.assertIn("restore confirmation missing", res_m["error"])
        self.assertFalse(os.path.exists(rcpt_m))
        self.assertEqual(res_m["ifttt"]["code"], "RESTORE_FAILED")

    def test_blocker4_uniform_locks_and_pin_checks_across_local_and_ssh(self):
        b_lock = os.path.join(self.td, "u_burn.lock")
        p_lock = os.path.join(self.td, "u_pico.lock")
        fake_worker = self._write(
            "fake_memtest_worker.sh",
            textwrap.dedent("""\
                #!/bin/bash
                python3 - "$VFI_BURN_LOCK" "$VFI_PICO_LOCK" <<'PY'
                import fcntl, os, sys
                for lp in sys.argv[1:3]:
                    assert os.path.isfile(lp), "missing lock " + lp
                    fd = os.open(lp, os.O_RDWR)
                    try:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            raise AssertionError("lock NOT held during worker run: " + lp)
                        except BlockingIOError:
                            pass
                    finally:
                        os.close(fd)
                PY
                echo "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe"
                echo "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe"
                echo "Standard 5-minute test PASSed!"
            """),
            mode=0o755,
        )

        # 4a. Local mode refuses tampered binary AND refuses busy canonical lock
        with self.assertRaises(ValueError):
            mr.run_mem_e2e(local=True, memtest_bin=fake_worker, allow_unpinned=False, burn_lock=b_lock, pico_lock=p_lock)

        held = mr.acquire_canonical_locks(b_lock, p_lock)
        try:
            with self.assertRaises(mr.LockBusyError):
                mr.run_mem_e2e(local=True, memtest_bin=fake_worker, allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock)
        finally:
            mr.release_canonical_locks(held)

        nsmi80_b4 = textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """)
        with mock.patch.dict(os.environ, {"VFI_BURN_LOCK": b_lock, "VFI_PICO_LOCK": p_lock}):
            with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi80_b4), mock.patch.object(mr, "_run_local_dmesg", return_value="[ 1.0] clean\n"):
                res_loc = mr.run_mem_e2e(local=True, bdf="0000:01:00.0", memtest_bin=fake_worker, allow_unpinned=True, duration=5.0)
        self.assertTrue(res_loc["ok"])
        self.assertTrue(res_loc["exec"]["locks_acquired"])
        self.assertEqual(res_loc["vram_gib"], 80.0)
        self.assertEqual(res_loc["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

        # 4b. Ordinary SSH mode (local bash -c transport) MUST enforce binary SHA-256 pin AND canonical locks
        with mock.patch.dict(os.environ, {"VFI_BURN_LOCK": b_lock, "VFI_PICO_LOCK": p_lock}):
            with self.assertRaises(RuntimeError) as cm_pin:
                mr.run_mem_e2e(
                    host="bench@198.51.100.10",
                    memtest_bin=fake_worker,
                    allow_unpinned=False,
                    ssh_cmd=["bash", "-c"],
                    duration=5.0,
                )
            self.assertIn("SHA-256 mismatch", str(cm_pin.exception))

            held2 = mr.acquire_canonical_locks(b_lock, p_lock)
            try:
                with self.assertRaises(mr.LockBusyError):
                    mr.run_mem_e2e(
                        host="bench@198.51.100.10",
                        memtest_bin=fake_worker,
                        allow_unpinned=True,
                        ssh_cmd=["bash", "-c"],
                        duration=5.0,
                    )
            finally:
                mr.release_canonical_locks(held2)

            res_ssh = mr.run_mem_e2e(
                host="bench@198.51.100.10",
                bdf="0000:01:00.0",
                memtest_bin=fake_worker,
                allow_unpinned=True,
                ssh_cmd=["bash", "-c"],
                duration=5.0,
            )
        self.assertTrue(res_ssh["ok"])
        self.assertTrue(res_ssh["exec"]["locks_acquired"])
        self.assertIsNotNone(res_ssh["binary"])
        self.assertEqual(res_ssh["binary"]["path"], os.path.abspath(fake_worker))

    def test_blocker5_serious_telemetry_prevents_production_clearance(self):
        log80 = self._write("pass80_b5.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))

        # 5a. Uncorrectable remapped row = 1 with Pending: Yes MUST NOT clear for production
        nsmi_up = self._write("nsmi_uncorr_pend.txt", textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 1
                    Uncorrectable Error               : 1
                    Pending                           : Yes
                    Remapping Failure Occurred        : No
        """))
        res_up = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_nsmi=nsmi_up)
        self.assertEqual(res_up["report"]["verdict"], "CLEAN")
        self.assertEqual(res_up["ifttt"]["code"], "RESET_TO_ACTIVATE_HW_REMAP")
        self.assertEqual(res_up["ifttt"]["severity"], "red")
        self.assertTrue(res_up["ifttt"]["uncorrectable_pending"])
        self.assertFalse(res_up["device_health"]["cleared_for_production"])

        # 5b. Target-matched kernel Xid 79 ("GPU has fallen off the bus") blocks clearance while keeping app pass separate
        dm_x79 = self._write(
            "dmesg_x79.txt",
            "[ 700.000000] NVRM: Xid (PCI:0000:01:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.\n",
        )
        res_x79 = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_dmesg=dm_x79)
        self.assertEqual(res_x79["report"]["verdict"], "CLEAN")
        self.assertTrue(res_x79["device_health"]["app_passed"])
        self.assertEqual(res_x79["device_health"]["status"], "FAULT")
        self.assertFalse(res_x79["device_health"]["cleared_for_production"])
        self.assertEqual(res_x79["ifttt"]["code"], "DEVICE_HEALTH_FAULT")

        # 5c. Xid 79 on a DIFFERENT GPU (02:00) must NOT fail target GPU 01:00
        dm_other = self._write(
            "dmesg_other.txt",
            "[ 700.000000] NVRM: Xid (PCI:0000:02:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.\n",
        )
        nsmi_clean_b5 = self._write("nsmi_clean_b5.txt", textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        res_other = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_nsmi=nsmi_clean_b5, mock_dmesg=dm_other)
        self.assertEqual(res_other["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertTrue(res_other["device_health"]["cleared_for_production"])
        self.assertEqual(len(res_other["device_health"]["other_gpu_xids"]), 1)

        # 5d. Volatile uncorrectable ECC > 0 blocks clearance
        nsmi_vecc = self._write("nsmi_vecc.txt", textwrap.dedent("""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-11111111-1111-1111-1111-111111111111
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : Enabled
                ECC Errors
                    Volatile
                        DRAM Correctable              : 3
                        DRAM Uncorrectable            : 2
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        res_vecc = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_nsmi=nsmi_vecc)
        self.assertEqual(res_vecc["ifttt"]["code"], "DEVICE_HEALTH_FAULT")
        self.assertFalse(res_vecc["device_health"]["cleared_for_production"])

        # 5e. Target Xid 64 (Row Remapping Failure) -> FBP_FUSE_LAST_RESORT
        dm_x64 = self._write("dmesg_x64.txt", "[ 701.0] NVRM: Xid (PCI:0000:01:00): 64, Row Remapper failure.\n")
        res_x64 = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_dmesg=dm_x64)
        self.assertEqual(res_x64["ifttt"]["code"], "FBP_FUSE_LAST_RESORT")
        self.assertFalse(res_x64["device_health"]["cleared_for_production"])

    def test_blocker6_snapshot_80g_inference_and_unknown_capacity_withholds_recommendations(self):
        # Build an 80 GiB post-burn snapshot from SYNTH_SNAP
        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            snap80 = json.load(fh)
        snap80["regs"]["FBP_DISABLE"] = "0x00000840"
        snap80["regs"]["FBP_DEFECTIVE"] = "0x00000840"
        snap80_p = self._write("snap_80g.json", json.dumps(snap80))

        # 6a. Uncorroborated snapshot MUST stay snapshot context only (never supplying verified workload capacity),
        # while a durably corroborated snapshot (matching GPU UUID) decodes 80 GiB via real hbm_topo.load_snapshot_topo
        hdrless = self._write("hdrless_pass.log", "Standard 5-minute test PASSed!\n")
        res_uncorr = mr.run_mem_e2e(mock_log=hdrless, snapshot=snap80_p)
        self.assertIsNone(res_uncorr["vram_gib"])
        self.assertFalse(res_uncorr["capacity_verified"])
        self.assertEqual(res_uncorr["snapshot_context"]["corroborated"], False)
        self.assertEqual(res_uncorr["snapshot_context"]["snapshot_active_gib"], 80.0)
        self.assertEqual(res_uncorr["ifttt"]["code"], "CAPACITY_UNVERIFIED")
        self.assertFalse(res_uncorr["device_health"]["cleared_for_production"])

        snap80_bound = dict(snap80)
        snap80_bound["gpu_uuid"] = "GPU-80808080-1111-2222-3333-444444444444"
        snap80_bound_p = self._write("snap_80g_bound.json", json.dumps(snap80_bound))
        nsmi_nocap = self._write("nsmi_nocap.txt", textwrap.dedent("""\
            GPU 00000000:00:00.0
                GPU UUID                              : GPU-80808080-1111-2222-3333-444444444444
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """))
        res_80 = mr.run_mem_e2e(mock_log=hdrless, mock_nsmi=nsmi_nocap, snapshot=snap80_bound_p, bdf="0000:00:00.0")
        self.assertTrue(res_80["snapshot_context"]["corroborated"])
        self.assertEqual(res_80["vram_gib"], 80.0)
        self.assertTrue(res_80["capacity_verified"])
        self.assertEqual(res_80["capacity_source"], "snapshot_topo")
        self.assertEqual(res_80["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")
        self.assertNotEqual(res_80["ifttt"]["code"], "UNLOCK_READY_RETEST_80GB")

        # 6b. Headerless pass log with NO snapshot/nsmi/vram-gib MUST stay unknown and withhold recommendations
        rcpt_unk = os.path.join(self.td, "unk.receipt.json")
        res_unk = mr.run_mem_e2e(mock_log=hdrless, save_receipt=rcpt_unk)
        self.assertIsNone(res_unk["vram_gib"])
        self.assertFalse(res_unk["capacity_verified"])
        self.assertEqual(res_unk["capacity_source"], "unknown")
        self.assertEqual(res_unk["ifttt"]["code"], "CAPACITY_UNVERIFIED")
        self.assertFalse(res_unk["device_health"]["cleared_for_production"])
        # Receipt still validates and round-trips cleanly via badblk_plan.load_receipt
        loaded = bp.load_receipt(rcpt_unk)
        self.assertFalse(loaded["capacity_verified"])
        self.assertIsNone(loaded["vram_gib_inferred"])

        # 6c. `cimp mem topo --snapshot PATH` works identically to positional PATH; combining both exits 2
        p_pos = subprocess.run([sys.executable, "-I", CIMP_BIN, "mem", "topo", snap80_p, "--json"], capture_output=True, text=True, timeout=15)
        p_opt = subprocess.run([sys.executable, "-I", CIMP_BIN, "mem", "topo", "--snapshot", snap80_p, "--json"], capture_output=True, text=True, timeout=15)
        self.assertEqual(p_pos.returncode, 0, p_pos.stderr)
        self.assertEqual(p_opt.returncode, 0, p_opt.stderr)
        self.assertEqual(json.loads(p_pos.stdout)["summary"]["active_gib"], 80)
        self.assertEqual(json.loads(p_opt.stdout)["summary"]["active_gib"], 80)
        p_both = subprocess.run([sys.executable, "-I", CIMP_BIN, "mem", "topo", snap80_p, "--snapshot", snap80_p], capture_output=True, text=True, timeout=15)
        self.assertEqual(p_both.returncode, 2)



class V22Round2BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering all 5 P1 blockers + 1 P2 finding from V22_RELEASE_REVIEW_787371a."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r2-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def _nsmi_clean(self, bdf: str = "0000:01:00.0", uuid: str = "GPU-11111111-1111-1111-1111-111111111111", mib: int = 81920) -> str:
        bdf8 = "0000" + bdf
        return textwrap.dedent("""\
            GPU %s
                GPU UUID                              : %s
                FB Memory Usage
                    Total                             : %d MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """ % (bdf8, uuid, mib))

    def test_r2_p1_1_failed_restore_persists_across_stage2_save_and_reopen(self):
        nsmi80 = self._nsmi_clean()
        mem_pass = (
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n"
        )
        run_payload = json.dumps({
            "ok": True, "vk_dir": "", "meta": {"passed_banner_seen": True, "returncode": 0, "termination_stage": "ctrl_c"},
            "memtest_log": mem_pass, "nvidia_smi_pre": nsmi80, "nvidia_smi_post": nsmi80,
            "dmesg_delta": "", "dmesg_capture_complete": True,
        })
        bad_restore = json.dumps({
            "ok": False, "bdf": "0000:01:00.0", "orig_driver": "pci-stub",
            "restored_driver": "nvidia", "nvidia_still_loaded": True, "error": "rmmod_nvidia_failed",
        })
        fake_ssh = self._write(
            "fake_ssh_r2_rst.py",
            "#!/usr/bin/env python3\nimport sys\nprint(%r)\nprint(%r)\nsys.exit(86)\n"
            % (mr.RUN_SENTINEL + run_payload, mr.RESTORE_SENTINEL + bad_restore),
            mode=0o755,
        )
        res = mr.run_mem_e2e(
            card_label="c1",
            bdf="0000:01:00.0",
            host="bench@198.51.100.10",
            temp_driver=True,
            ssh_cmd=[sys.executable, fake_ssh],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["ifttt"]["code"], "RESTORE_FAILED")
        self.assertFalse(res["report"]["operation_ok"])
        self.assertFalse(res["report"]["device_health"]["cleared_for_production"])

        with mock.patch.dict(os.environ, {"HOME": self.td}):
            st = ui.UIState(cimp_mod, "default", card_label="c1", snap_path=SYNTH_SNAP, start_stage=2)
            with mock.patch.object(mr, "run_mem_e2e", return_value=res):
                ok_ui, _ = st.hbm_run_memtest(target_mode="bench", host="bench@198.51.100.10")
            self.assertFalse(ok_ui)
            self.assertEqual(st.hbm_ifttt["code"], "RESTORE_FAILED")

            # Save via real Stage 2 handler and reopen via real Stage 2 handler: MUST stay RESTORE_FAILED!
            saved_p = os.path.join(self.td, "stage2_saved_failed.json")
            ok_s, _ = st.hbm_save_receipt(saved_p)
            self.assertTrue(ok_s)
            self.assertTrue(st.hbm_open_receipt(saved_p))
            self.assertEqual(st.hbm_ifttt["code"], "RESTORE_FAILED")
            self.assertEqual(st.hbm_ifttt["severity"], "red")
            self.assertFalse(st.hbm_report["operation_ok"])
            self.assertFalse(st.hbm_report["device_health"]["cleared_for_production"])
            self.assertTrue(bool(st.hbm_error))

    def test_r2_p1_2_mixed_pass_headerless_multigpu_and_uncorroborated_snapshot_refused(self):
        nsmi_two = self._write(
            "nsmi_two_r2.txt",
            self._nsmi_clean("0000:01:00.0", "GPU-11111111-1111-1111-1111-111111111111", 81920)
            + "\n"
            + self._nsmi_clean("0000:02:00.0", "GPU-22222222-2222-2222-2222-222222222222", 81920),
        )

        # 2a. Bus 01 completed pass + appended bus 02 test-start header MUST be refused
        mixed_log = self._write("mixed.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
            Standard 5-minute test of 2: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
        """))
        with self.assertRaises(ValueError) as cm_mix:
            mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=mixed_log, mock_nsmi=nsmi_two)
        self.assertIn("mixes multiple tested GPUs", str(cm_mix.exception))

        # 2b. Pass banner preceding test-start header for bus 02 MUST be refused
        pre_pass_log = self._write("pre_pass.log", textwrap.dedent("""\
            Standard 5-minute test PASSed!
            Standard 5-minute test of 2: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
        """))
        with self.assertRaises(ValueError) as cm_pre:
            mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=pre_pass_log, mock_nsmi=nsmi_two)
        self.assertIn("precedes test-start header", str(cm_pre.exception))

        # 2c. Headerless pass + two-GPU telemetry MUST be refused even with explicit --bdf
        hdrless = self._write("hdrless_two.log", "Standard 5-minute test PASSed!\n")
        with self.assertRaises(ValueError) as cm_hdr:
            mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=hdrless, mock_nsmi=nsmi_two)
        self.assertIn("lacks a Bus=0xBB:DD header", str(cm_hdr.exception))

        # 2d. Bus 02 workload + bus 01 snapshot MUST refuse uncorroborated die-ID attachment
        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            snap_b1 = json.load(fh)
        snap_b1["bdf"] = "0000:01:00.0"
        snap_b1["regs"]["FBP_DISABLE"] = "0x00000840"
        snap_b1["regs"]["FBP_DEFECTIVE"] = "0x00000840"
        snap_b1_p = self._write("snap_bus1.json", json.dumps(snap_b1))

        log_b2 = self._write("log_bus2.log", textwrap.dedent("""\
            1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))
        with self.assertRaises(ValueError) as cm_snap:
            mr.run_mem_e2e(bdf="0000:02:00.0", snapshot=snap_b1_p, mock_log=log_b2, mock_nsmi=nsmi_two)
        self.assertIn("snapshot BDF 0000:01:00.0 conflicts with tested GPU BDF 0000:02:00.0", str(cm_snap.exception))

        # 2e. Snapshot without BDF on non-temp-driver run with resolved BDF MUST also be refused
        snap_nobdf = dict(snap_b1)
        snap_nobdf.pop("bdf", None)
        snap_nobdf_p = self._write("snap_nobdf.json", json.dumps(snap_nobdf))
        with self.assertRaises(ValueError) as cm_nb:
            mr.run_mem_e2e(bdf="0000:02:00.0", snapshot=snap_nobdf_p, mock_log=log_b2, mock_nsmi=nsmi_two)
        self.assertIn("has no BDF to corroborate", str(cm_nb.exception))

    def test_r2_p1_3_foreign_gpu_hbm_diag_map_withholds_physical_page_and_retirement(self):
        nsmi_two = self._write(
            "nsmi_two_diag.txt",
            self._nsmi_clean("0000:01:00.0", "GPU-11111111-1111-1111-1111-111111111111", 65536)
            + "\n"
            + self._nsmi_clean("0000:02:00.0", "GPU-22222222-2222-2222-2222-222222222222", 65536),
        )
        log_b2_err = self._write("b2_err.log", textwrap.dedent("""\
            1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001
            INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001
        """))
        # Only HBM_DIAG map is explicitly labeled bus 01 (base=0x30000000)
        dm_foreign = self._write(
            "dm_foreign.txt",
            "[ 100.0] NVRM: GPU 0000:01:00.0 HBM_DIAG map md=0x1111 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        res_f = mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_b2_err, mock_nsmi=nsmi_two, mock_dmesg=dm_foreign)
        self.assertEqual(res_f["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res_f["report"]["event_count"], 2)
        self.assertEqual(res_f["report"]["address_space"], "vulkan_buffer_offset")
        self.assertIsNone(res_f["report"].get("physical_mapping"))
        self.assertTrue(res_f["report"]["diag_attribution_blocked"])
        self.assertEqual(res_f["ifttt"]["code"], "ITERATE_CAPTURE")
        self.assertNotIn("30120000", json.dumps(res_f["report"]).lower())

        # Unattributed HBM_DIAG map on multi-GPU capture MUST also be excluded
        dm_unattr = self._write(
            "dm_unattr.txt",
            "[ 100.0] HBM_DIAG map md=0x1111 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        res_u = mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_b2_err, mock_nsmi=nsmi_two, mock_dmesg=dm_unattr)
        self.assertIsNone(res_u["report"].get("physical_mapping"))
        self.assertEqual(res_u["ifttt"]["code"], "ITERATE_CAPTURE")

        # When BOTH bus 01 and bus 02 HBM_DIAG maps exist, ONLY bus 02's map (0x40000000 -> 0x40120000) is used
        dm_both = self._write(
            "dm_both.txt",
            "[ 100.0] NVRM: GPU 0000:01:00.0 HBM_DIAG map md=0x1111 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n"
            "[ 101.0] NVRM: GPU 0000:02:00.0 HBM_DIAG map md=0x2222 logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )
        res_ok = mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_b2_err, mock_nsmi=nsmi_two, mock_dmesg=dm_both)
        self.assertEqual(res_ok["report"]["address_space"], "physical_mapped")
        starts = [rng["start"].lower() for rng in res_ok["report"]["granularities"]["64k"]["ranges"]]
        self.assertEqual(starts, ["0x0040120000"])
        self.assertNotIn("30120000", json.dumps(res_ok["report"]).lower())
        self.assertEqual(res_ok["ifttt"]["code"], "RETIRE_64K_PAGES")

    def test_r2_p1_4_missing_telemetry_files_and_dmesg_ring_buffer_rotation(self):
        log80 = self._write("pass80_r2.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))

        # 4a. Nonexistent explicitly-named --mock-nsmi / --mock-dmesg MUST be rejected
        with self.assertRaises(FileNotFoundError):
            mr.run_mem_e2e(mock_log=log80, mock_nsmi=os.path.join(self.td, "missing_nsmi.txt"))
        with self.assertRaises(FileNotFoundError):
            mr.run_mem_e2e(mock_log=log80, mock_dmesg=os.path.join(self.td, "missing_dmesg.txt"))
        p_miss = subprocess.run(
            [sys.executable, "-I", CIMP_BIN, "mem", "run", "--mock-log", log80, "--mock-nsmi", "/no/such/nsmi.txt", "--mock-dmesg", "/no/such/dmesg.txt"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p_miss.returncode, 2)

        # 4b. Clean 80 GiB pass without nvidia-smi health evidence keeps app pass but withholds clearance
        res_no_hlth = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80)
        self.assertEqual(res_no_hlth["report"]["verdict"], "CLEAN")
        self.assertTrue(res_no_hlth["device_health"]["app_passed"])
        self.assertFalse(res_no_hlth["device_health"]["health_evidence_complete"])
        self.assertFalse(res_no_hlth["device_health"]["cleared_for_production"])
        self.assertEqual(res_no_hlth["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")

        # 4c. Ring-buffer rotation: 2 lines before, 1 old rotated out + fresh Xid 79 after -> MUST catch Xid 79!
        b_lock = os.path.join(self.td, "rot_b.lock")
        p_lock = os.path.join(self.td, "rot_p.lock")
        worker = self._write(
            "worker_rot.sh",
            "#!/bin/bash\n"
            "echo '1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe'\n"
            "echo 'Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe'\n"
            "echo 'Standard 5-minute test PASSed!'\n",
            mode=0o755,
        )
        nsmi80 = self._nsmi_clean()
        dm_calls = iter([
            "[ 10.0] kernel: old line 1\n[ 20.0] kernel: old line 2\n",
            "[ 20.0] kernel: old line 2\n[ 30.0] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.\n",
        ])
        with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi80), \
             mock.patch.object(mr, "_run_local_dmesg", side_effect=lambda: next(dm_calls)):
            res_rot = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=worker,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock, duration=5.0,
            )
        self.assertEqual(res_rot["report"]["verdict"], "CLEAN")
        self.assertEqual(res_rot["ifttt"]["code"], "DEVICE_HEALTH_FAULT")
        self.assertFalse(res_rot["device_health"]["cleared_for_production"])
        self.assertTrue(res_rot["exec"]["dmesg_rotated"])

        # 4d. Complete dmesg wrap-around (zero overlap, no Xid visible) -> marks interval incomplete and withholds clearance
        dm_wrap = iter([
            "[ 10.0] kernel: old A\n[ 20.0] kernel: old B\n",
            "[ 90.0] kernel: brand new C\n[ 91.0] kernel: brand new D\n",
        ])
        with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi80), \
             mock.patch.object(mr, "_run_local_dmesg", side_effect=lambda: next(dm_wrap)):
            res_wrap = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=worker,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock, duration=5.0,
            )
        self.assertTrue(res_wrap["exec"]["dmesg_boundary_lost"])
        self.assertFalse(res_wrap["exec"]["dmesg_capture_complete"])
        self.assertEqual(res_wrap["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")
        self.assertFalse(res_wrap["device_health"]["cleared_for_production"])

    def test_r2_p1_5_contradictory_vram_gib_refused_and_40g_no_unlock_advice(self):
        log80 = self._write("pass80_cap.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))
        nsmi80 = self._write("nsmi80_cap.txt", self._nsmi_clean(mib=81920))

        # 5a. 80 GiB workload + 80 GiB telemetry + --vram-gib 64 MUST be refused!
        with self.assertRaises(ValueError) as cm_cap:
            mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_nsmi=nsmi80, vram_gib=64.0)
        self.assertIn("conflicts with measured GPU capacity", str(cm_cap.exception))

        # 5b. 40 GiB A100 workload + 40,960 MiB telemetry MUST NOT receive 64->80 GiB CMP unlock advice
        log40 = self._write("pass40.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20F1   40GB NVIDIA A100-PCIE-40GB
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20F1   40GB NVIDIA A100-PCIE-40GB
            Standard 5-minute test PASSed!
        """))
        dm_ok = self._write("dm_ok_cap.txt", "[ 1.0] kernel: clean\n")
        nsmi40 = self._write("nsmi40.txt", self._nsmi_clean(mib=40960))
        res40 = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log40, mock_nsmi=nsmi40, mock_dmesg=dm_ok)
        self.assertEqual(res40["vram_gib"], 40.0)
        self.assertEqual(res40["ifttt"]["code"], "VERIFIED_CLEAN")
        self.assertTrue(res40["device_health"]["cleared_for_production"])

        # 5c. 64 GiB card already at non-defective ceiling (FBP_DIS=FBP_DEF=0x852) MUST NOT advise 80 GiB unlock
        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            snap_ceil = json.load(fh)
        snap_ceil["bdf"] = "0000:01:00.0"
        snap_ceil["gpu_uuid"] = "GPU-11111111-1111-1111-1111-111111111111"
        snap_ceil["regs"]["FBP_DISABLE"] = "0x00000852"
        snap_ceil["regs"]["FBP_DEFECTIVE"] = "0x00000852"
        snap_ceil_p = self._write("snap_64g_ceil.json", json.dumps(snap_ceil))
        log64 = self._write("pass64_ceil.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            Standard 5-minute test PASSed!
        """))
        nsmi64 = self._write("nsmi64_ceil.txt", self._nsmi_clean(mib=65536))
        res_ceil = mr.run_mem_e2e(bdf="0000:01:00.0", snapshot=snap_ceil_p, mock_log=log64, mock_nsmi=nsmi64, mock_dmesg=dm_ok)
        self.assertEqual(res_ceil["ifttt"]["code"], "VERIFIED_CLEAN")
        self.assertTrue(res_ceil["device_health"]["cleared_for_production"])

    def test_r2_p2_worker_nonzero_exit_propagates_failure_and_intentional_stop_stays_ok(self):
        b_lock = os.path.join(self.td, "p2_b.lock")
        p_lock = os.path.join(self.td, "p2_p.lock")
        bad_worker = self._write("exit23.sh", "#!/bin/bash\nexit 23\n", mode=0o755)
        rcpt_p = os.path.join(self.td, "exit23.receipt.json")

        # Natural exit 23 before printing anything -> ok=False, CLI rc=1, no receipt at rcpt_p, evidence preserved
        with mock.patch.dict(os.environ, {"VFI_BURN_LOCK": b_lock, "VFI_PICO_LOCK": p_lock}), \
             mock.patch.object(mr, "_run_local_nvidia_smi", return_value=""), \
             mock.patch.object(mr, "_run_local_dmesg", return_value=""):
            res23 = mr.run_mem_e2e(
                local=True, memtest_bin=bad_worker, allow_unpinned=True,
                save_receipt=rcpt_p, duration=5.0,
            )
        self.assertFalse(res23["ok"])
        self.assertIn("status 23", res23["error"])
        self.assertEqual(res23["report"]["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(res23["ifttt"]["code"], "WORKER_FAILED")
        self.assertEqual(res23["receipt_path"], "")
        self.assertFalse(os.path.exists(rcpt_p))
        self.assertTrue(res23["evidence_path"].endswith(".failed-run-evidence.json"))
        self.assertTrue(os.path.isfile(res23["evidence_path"]))

        p_cli = subprocess.run(
            [sys.executable, "-I", CIMP_BIN, "mem", "run", "--local", "--memtest-bin", bad_worker, "--allow-unpinned", "--save-receipt", rcpt_p, "--json"],
            env=dict(os.environ, VFI_BURN_LOCK=b_lock, VFI_PICO_LOCK=p_lock),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p_cli.returncode, 1)
        self.assertFalse(os.path.exists(rcpt_p))
        cli_obj = json.loads(p_cli.stdout)
        self.assertFalse(cli_obj["ok"])
        self.assertEqual(cli_obj["ifttt"]["code"], "WORKER_FAILED")

        # Intentional runner termination after confirmed pass (deterministic Python SIGINT handler -> exit 130) MUST stay ok=True
        pass_worker = self._write(
            "pass_ctrlc.py",
            textwrap.dedent("""\
                #!/usr/bin/env python3
                import signal, sys, time
                signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
                print("1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                print("Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe", flush=True)
                print("Standard 5-minute test PASSed!", flush=True)
                while True:
                    time.sleep(0.05)
            """),
            mode=0o755,
        )
        nsmi80 = self._nsmi_clean()
        with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi80), \
             mock.patch.object(mr, "_run_local_dmesg", return_value="[ 1.0] clean\n"):
            res_int = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=pass_worker,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock, duration=5.0,
            )
        self.assertTrue(res_int["ok"])
        self.assertEqual(res_int["exec"]["returncode"], 130)
        self.assertEqual(res_int["exec"]["termination_stage"], "ctrl_c")
        self.assertEqual(res_int["ifttt"]["code"], "VERIFIED_CLEAN_80GB")



class V22Round3BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering all 5 P1 blockers + P2 from V22_RELEASE_REVIEW_9b2de23."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r3-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def _nsmi(self, bdf: str = "0000:01:00.0", uuid: str = "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", mib: int = 81920) -> str:
        return textwrap.dedent("""\
            GPU 0000%s
                GPU UUID                              : %s
                FB Memory Usage
                    Total                             : %d MiB
                ECC Mode
                    Current                           : Enabled
                Remapped Rows
                    Correctable Error                 : 0
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
        """ % (bdf, uuid, mib))

    def test_r3_p1_1_slot_reuse_snapshot_never_binds_wrong_die_id(self):
        # Card B snapshot shares the same PCI slot (0000:01:00.0) and 80 GiB capacity as Card A,
        # but has a distinct die ID and no durable GPU UUID link.
        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            snap_b = json.load(fh)
        snap_b["bdf"] = "0000:01:00.0"
        snap_b["regs"]["FBP_DISABLE"] = "0x00000840"
        snap_b["regs"]["FBP_DEFECTIVE"] = "0x00000840"
        snap_b["rows"][8] = "0xdeadbeef"
        snap_b_p = self._write("card_b_same_slot.json", json.dumps(snap_b))
        snap_b_die = mr._load_snapshot_die_id(snap_b_p)

        log_a = self._write("card_a.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))
        nsmi_a = self._write("card_a_nsmi.txt", self._nsmi("0000:01:00.0", "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 81920))
        dm_a = self._write("card_a_dmesg.txt", "[ 10.0] kernel: clean\n")
        rcpt_p = os.path.join(self.td, "slot_reuse.receipt.json")

        res = mr.run_mem_e2e(
            card_label="cardA",
            bdf="0000:01:00.0",
            snapshot=snap_b_p,
            mock_log=log_a,
            mock_nsmi=nsmi_a,
            mock_dmesg=dm_a,
            save_receipt=rcpt_p,
        )
        self.assertTrue(res["ok"])
        saved = bp.load_receipt(rcpt_p)
        # Independently observed GPU UUID preserved; uncorroborated Card B die ID MUST NOT be bound!
        self.assertEqual(saved["card_identity"]["gpu_uuid"], "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        self.assertIsNone(saved["card_identity"]["die_id_sha256"])
        self.assertFalse(saved["snapshot_context"]["corroborated"])
        self.assertEqual(saved["snapshot_context"]["binding_status"], "uncorroborated_snapshot")
        self.assertEqual(saved["snapshot_context"]["snapshot_die_id_sha256"], snap_b_die)

        # Conflicting durable gpu_uuid in snapshot MUST be refused outright
        snap_conflict = dict(snap_b, gpu_uuid="GPU-bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
        snap_conflict_p = self._write("card_b_uuid.json", json.dumps(snap_conflict))
        with self.assertRaises(ValueError) as cm_u:
            mr.run_mem_e2e(bdf="0000:01:00.0", snapshot=snap_conflict_p, mock_log=log_a, mock_nsmi=nsmi_a, mock_dmesg=dm_a)
        self.assertIn("snapshot gpu_uuid", str(cm_u.exception))

        # Matching durable gpu_uuid in snapshot DOES corroborate and bind die_id_sha256
        snap_match = dict(snap_b, gpu_uuid="GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        snap_match_p = self._write("card_a_uuid.json", json.dumps(snap_match))
        res_m = mr.run_mem_e2e(bdf="0000:01:00.0", snapshot=snap_match_p, mock_log=log_a, mock_nsmi=nsmi_a, mock_dmesg=dm_a)
        self.assertEqual(res_m["report"]["card_identity"]["die_id_sha256"], snap_b_die)
        self.assertTrue(res_m["snapshot_context"]["corroborated"])

    def test_r3_p1_2_passed_with_0_errors_before_bus02_start_refused(self):
        nsmi_two = self._write(
            "nsmi_two_r3.txt",
            self._nsmi("0000:01:00.0", "GPU-11111111-1111-1111-1111-111111111111", 81920)
            + "\n"
            + self._nsmi("0000:02:00.0", "GPU-22222222-2222-2222-2222-222222222222", 81920),
        )
        dm = self._write("dm_r3_p2.txt", "[ 1.0] clean\n")
        # Exact reproduction: bus 01 device listing + `passed with 0 errors` + bus 02 test-start header (no pass after)
        log_tricky = self._write("tricky_pass.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            memtest: passed with 0 errors
            Standard 5-minute test of 2: Bus=0x02:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
        """))
        with self.assertRaises(ValueError) as cm:
            mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_tricky, mock_nsmi=nsmi_two, mock_dmesg=dm)
        self.assertIn("precedes test-start header", str(cm.exception))

    def test_r3_p1_3_workload_bus_only_and_gpu0_prefix_foreign_maps_withheld(self):
        log_b2 = self._write("b2_only_err.log", textwrap.dedent("""\
            1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
            INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001
        """))
        # 3a. Workload identifies bus 02, NO --bdf, NO nvidia-smi, sole HBM_DIAG map names bus 01 -> MUST withhold!
        dm_b1 = self._write(
            "dm_b1_only.txt",
            "[ 100.0] NVRM: GPU 0000:01:00.0 HBM_DIAG map md=0x1111 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        res_a = mr.run_mem_e2e(mock_log=log_b2, mock_dmesg=dm_b1)
        self.assertEqual(res_a["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res_a["report"]["address_space"], "vulkan_buffer_offset")
        self.assertIsNone(res_a["report"].get("physical_mapping"))
        self.assertNotIn("30120000", json.dumps(res_a["report"]).lower())
        self.assertEqual(res_a["ifttt"]["code"], "ITERATE_CAPTURE")

        # 3b. Explicit --bdf 0000:02:00.0 + target-only nvidia-smi (1 GPU section) + kernel `GPU0` prefix map -> MUST withhold!
        nsmi_target_only = self._write("nsmi_b2_only.txt", self._nsmi("0000:02:00.0", "GPU-22222222-2222-2222-2222-222222222222", 65536))
        dm_gpu0 = self._write(
            "dm_gpu0.txt",
            "[ 100.0] NVRM: GPU0 HBM_DIAG map md=0x1111 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        res_b = mr.run_mem_e2e(bdf="0000:02:00.0", mock_log=log_b2, mock_nsmi=nsmi_target_only, mock_dmesg=dm_gpu0)
        self.assertEqual(res_b["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res_b["report"]["address_space"], "vulkan_buffer_offset")
        self.assertIsNone(res_b["report"].get("physical_mapping"))
        self.assertNotIn("30120000", json.dumps(res_b["report"]).lower())
        self.assertEqual(res_b["ifttt"]["code"], "ITERATE_CAPTURE")

    def test_r3_p1_4_omitted_dmesg_and_failed_post_nsmi_withhold_clearance(self):
        log80 = self._write("pass80_r3.log", textwrap.dedent("""\
            1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe
            Standard 5-minute test PASSed!
        """))
        nsmi80_p = self._write("nsmi80_r3.txt", self._nsmi())

        # 4a. Omitting --mock-dmesg with clean nvidia-smi MUST keep app pass and withhold VERIFIED_CLEAN_80GB
        res_nodm = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log80, mock_nsmi=nsmi80_p)
        self.assertEqual(res_nodm["report"]["verdict"], "CLEAN")
        self.assertTrue(res_nodm["device_health"]["app_passed"])
        self.assertIsNone(res_nodm["device_health"]["dmesg_capture_complete"])
        self.assertFalse(res_nodm["device_health"]["health_evidence_complete"])
        self.assertFalse(res_nodm["device_health"]["cleared_for_production"])
        self.assertEqual(res_nodm["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")

        # 4b. Local run with successful pre-test nvidia-smi and FAILED post-test nvidia-smi MUST withhold clearance!
        b_lock = os.path.join(self.td, "r3_4b_b.lock")
        p_lock = os.path.join(self.td, "r3_4b_p.lock")
        worker = self._write(
            "worker_r3_4b.sh",
            "#!/bin/bash\n"
            "echo '1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe'\n"
            "echo 'Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe'\n"
            "echo 'Standard 5-minute test PASSed!'\n",
            mode=0o755,
        )
        nsmi_calls = iter([self._nsmi(), ""])  # pre succeeds, post fails!
        with mock.patch.object(mr, "_run_local_nvidia_smi", side_effect=lambda _bdf="": next(nsmi_calls)), \
             mock.patch.object(mr, "_run_local_dmesg", return_value="[ 1.0] clean\n"):
            res_postfail = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=worker,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock, duration=5.0,
            )
        self.assertEqual(res_postfail["report"]["verdict"], "CLEAN")
        self.assertTrue(res_postfail["device_health"]["pre_only_nsmi_fallback"])
        self.assertFalse(res_postfail["device_health"]["nsmi_present"])
        self.assertFalse(res_postfail["device_health"]["health_evidence_complete"])
        self.assertFalse(res_postfail["device_health"]["cleared_for_production"])
        self.assertEqual(res_postfail["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")

    def test_r3_p1_5_bare_pass_plus_vram64_never_recommends_unlock(self):
        bare = self._write("bare_pass.log", "Standard 5-minute test PASSed!\n")
        # 5a. Bare pass banner + --vram-gib 64 with no telemetry -> HEALTH_EVIDENCE_INCOMPLETE (NEVER UNLOCK_READY)
        res_u = mr.run_mem_e2e(mock_log=bare, vram_gib=64.0)
        self.assertEqual(res_u["device_health"]["status"], "UNVERIFIED")
        self.assertFalse(res_u["device_health"]["health_evidence_complete"])
        self.assertEqual(res_u["ifttt"]["code"], "HEALTH_EVIDENCE_INCOMPLETE")

        # 5b. Even with clean 64 GiB telemetry + dmesg, unidentified device (no 0x20C2 / no unlockable snapshot) -> VERIFIED_CLEAN, NOT UNLOCK_READY
        nsmi64 = self._write("nsmi64_unkdev.txt", self._nsmi("0000:01:00.0", "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 65536))
        dm = self._write("dm_unkdev.txt", "[ 1.0] clean\n")
        res_c = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=bare, mock_nsmi=nsmi64, mock_dmesg=dm, vram_gib=64.0)
        self.assertEqual(res_c["ifttt"]["code"], "VERIFIED_CLEAN")
        self.assertNotEqual(res_c["ifttt"]["code"], "UNLOCK_READY_RETEST_80GB")

    def test_r3_p2_worker_crash_after_parsed_error_fails_while_preserving_error_and_doc_rc_succeeds(self):
        b_lock = os.path.join(self.td, "r3_p2_b.lock")
        p_lock = os.path.join(self.td, "r3_p2_p.lock")
        crash_after_err = self._write(
            "err_then_23.sh",
            "#!/bin/bash\n"
            "echo '1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX'\n"
            "echo 'Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX'\n"
            "echo 'INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001'\n"
            "exit 23\n",
            mode=0o755,
        )
        rcpt_p = os.path.join(self.td, "err23.receipt.json")
        nsmi64 = self._nsmi("0000:01:00.0", "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 65536)

        with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi64), \
             mock.patch.object(mr, "_run_local_dmesg", return_value="[ 1.0] clean\n"):
            res = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=crash_after_err,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock,
                save_receipt=rcpt_p, duration=5.0,
            )
        self.assertFalse(res["ok"])
        self.assertIn("status 23", res["error"])
        self.assertEqual(res["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res["report"]["event_count"], 1)
        self.assertFalse(res["report"]["operation_ok"])
        self.assertEqual(res["ifttt"]["code"], "WORKER_FAILED")
        self.assertEqual(res["receipt_path"], "")
        self.assertFalse(os.path.exists(rcpt_p))
        self.assertTrue(os.path.isfile(res["evidence_path"]))

        # Documented memtest_vulkan v0.5.0 diagnostic exit code 0x43 (67 = SIGNATURE|INITED_OK|RUNTIME_ERRORS) succeeds
        doc_err_worker = self._write(
            "err_then_67.sh",
            "#!/bin/bash\n"
            "echo '1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX'\n"
            "echo 'Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX'\n"
            "echo 'INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001'\n"
            "exit 67\n",
            mode=0o755,
        )
        rcpt_67 = os.path.join(self.td, "err67.receipt.json")
        with mock.patch.object(mr, "_run_local_nvidia_smi", return_value=nsmi64), \
             mock.patch.object(mr, "_run_local_dmesg", return_value="[ 1.0] clean\n"):
            res67 = mr.run_mem_e2e(
                local=True, bdf="0000:01:00.0", memtest_bin=doc_err_worker,
                allow_unpinned=True, burn_lock=b_lock, pico_lock=p_lock,
                save_receipt=rcpt_67, duration=5.0,
            )
        self.assertTrue(res67["ok"])
        self.assertEqual(res67["report"]["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(res67["ifttt"]["code"], "RETIRE_64K_PAGES")
        self.assertTrue(os.path.isfile(rcpt_67))

        # memtest_vulkan RUNTIME_ABORT (0x47 = 71) MUST still fail as WORKER_FAILED
        self.assertFalse(mr.is_expected_memtest_exit(71, passed_banner_seen=False, termination_stage="natural", event_count=1))





class V22Round4BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering all 4 P1 release blockers from V22_RELEASE_REVIEW_d957cc1."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r4-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def _make_snap(self, name: str, *, bdf: str = "0000:01:00.0", fbp_dis: str = "0x00000840",
                   fbp_def: str = "0x00000840", die_seed: int = 0x11111111, gpu_uuid: str | None = None) -> tuple[str, str]:
        with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        d["bdf"] = bdf
        d["regs"]["FBP_DISABLE"] = fbp_dis
        d["regs"]["FBP_DEFECTIVE"] = fbp_def
        rows = list(d["rows"])
        for i in range(8, 16):
            rows[i] = f"0x{(die_seed + i) & 0xFFFFFFFF:08x}"
        d["rows"] = rows
        if gpu_uuid is not None:
            d["gpu_uuid"] = gpu_uuid
        else:
            d.pop("gpu_uuid", None)
        p = self._write(name, json.dumps(d))
        return p, mr._load_snapshot_metadata(p)["die_id_sha256"]

    def test_r4_p1_1_stage2_log_import_unbound_and_requires_affirmative_health_on_open(self):
        """P1 #1: Stage 2 [L] Log with another card selected must NOT bind selected die ID or show green clearance,
        including after [W] Save and [O] Open (and when reopening any receipt lacking device_health)."""
        import cimp_ui as ui

        snap_a8, die_a8 = self._make_snap("a8_snap.json", bdf="0000:01:00.0", die_seed=0x88880000)
        a9_log = self._write(
            "a9_memtest.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )

        st = ui.UIState.__new__(ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 80.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "snapshot"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_show_topo = False
        st.hbm_ifttt = None
        st.hbm_scroll = 0
        st.snap_path = snap_a8
        st.card_cfg = {"bdf": "0000:01:00.0", "snapshot_local": snap_a8}
        st.card_label = "a8"
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: die_a8

        # 1. [L] Log preserves application pass, does NOT bind a8 die ID or label, and withholds production clearance
        self.assertTrue(st.hbm_load_log(a9_log))
        self.assertEqual(st.hbm_report["verdict"], "CLEAN")
        self.assertTrue(st.hbm_report["pass_evidence"])
        self.assertIsNone(st.hbm_report["card_identity"]["die_id_sha256"])
        self.assertIsNone(st.hbm_report["card_identity"]["card_label"])
        self.assertFalse(st.hbm_report["snapshot_context"]["corroborated"])
        self.assertEqual(st.hbm_report["snapshot_context"]["snapshot_die_id_sha256"], die_a8)
        self.assertFalse(st.hbm_report["device_health"]["health_evidence_complete"])
        self.assertFalse(st.hbm_report["device_health"]["cleared_for_production"])
        self.assertEqual(st.hbm_ifttt["code"], "HEALTH_EVIDENCE_INCOMPLETE")
        self.assertEqual(st.hbm_ifttt["severity"], "yellow")
        nxt_txt, nxt_col = ui._hbm_next_step_text(st)
        self.assertIn("HEALTH_EVIDENCE_INCOMPLETE", nxt_txt)
        self.assertNotIn("VERIFIED_CLEAN_80GB", nxt_txt)
        self.assertEqual(nxt_col, "yellow")

        # 2. [W] Save -> [O] Open preserves unbound die ID and withholds production clearance
        rcpt_p = os.path.join(self.td, "imported_a9.receipt.json")
        ok_s, msg_s = st.hbm_save_receipt(rcpt_p)
        self.assertTrue(ok_s, msg_s)
        saved = bp.load_receipt(rcpt_p)
        self.assertIsNone(saved["card_identity"]["die_id_sha256"])
        self.assertFalse(saved["device_health"]["cleared_for_production"])

        self.assertTrue(st.hbm_open_receipt(rcpt_p))
        self.assertIsNone(st.hbm_report["card_identity"]["die_id_sha256"])
        self.assertEqual(st.hbm_ifttt["code"], "HEALTH_EVIDENCE_INCOMPLETE")
        self.assertEqual(st.hbm_ifttt["severity"], "yellow")

        # 3. Reopening a receipt that omits device_health completely STILL withholds production clearance
        no_dh_rep = bp.run_triage(
            log_lines=["Standard 5-minute test PASSed!"],
            vram_gib=80.0,
        )
        self.assertNotIn("device_health", no_dh_rep)
        no_dh_p = bp.save_receipt(no_dh_rep, os.path.join(self.td, "legacy_no_dh.receipt.json"))
        self.assertTrue(st.hbm_open_receipt(no_dh_p))
        self.assertEqual(st.hbm_ifttt["code"], "HEALTH_EVIDENCE_INCOMPLETE")
        self.assertEqual(st.hbm_ifttt["severity"], "yellow")

        # 4. Positive control: imported log containing a durable GPU UUID matching selected snapshot DOES bind die
        match_uuid = "GPU-a8a8a8a8-1111-2222-3333-444444444444"
        snap_a8_u, die_a8_u = self._make_snap("a8_uuid.json", bdf="0000:01:00.0", die_seed=0x88881111, gpu_uuid=match_uuid)
        st.snap_path = snap_a8_u
        st.card_cfg = {"bdf": "0000:01:00.0", "snapshot_local": snap_a8_u}
        st._warm_start_die_id_sha256 = lambda: die_a8_u
        st.hbm_clear()
        bound_log = self._write(
            "a8_uuid_memtest.log",
            f"GPU UUID: {match_uuid}\n"
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        self.assertTrue(st.hbm_load_log(bound_log))
        self.assertEqual(st.hbm_report["card_identity"]["die_id_sha256"], die_a8_u)
        self.assertEqual(st.hbm_report["card_identity"]["gpu_uuid"], match_uuid)
        # Still requires health telemetry for production clearance
        self.assertEqual(st.hbm_ifttt["code"], "HEALTH_EVIDENCE_INCOMPLETE")

    def test_r4_p1_2_runtime_abort_after_pass_banner_fails_even_under_ctrl_c(self):
        """P1 #2: Documented RUNTIME_ABORT (71 / 0x47) after pass banner MUST fail as WORKER_FAILED
        even when the PTY runner sent Ctrl+C; ordinary post-pass SIGINT (130) continues to succeed."""
        # Direct unit checks on is_expected_memtest_exit
        self.assertFalse(mr.is_expected_memtest_exit(71, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(71, passed_banner_seen=True, termination_stage="sigterm_pg", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(71, passed_banner_seen=True, termination_stage="natural", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(23, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertTrue(mr.is_expected_memtest_exit(130, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertTrue(mr.is_expected_memtest_exit(-2, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertTrue(mr.is_expected_memtest_exit(0x59, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertTrue(mr.is_expected_memtest_exit(67, passed_banner_seen=False, termination_stage="natural", event_count=1))

        # End-to-end local CLI reproduction with fixture worker returning 71 (RUNTIME_ABORT) on Ctrl+C after pass banner
        abort_worker = self._write(
            "worker_abort71.py",
            "#!/usr/bin/env python3\n"
            "import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda *_: sys.exit(71))\n"
            "print('0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test PASSed!', flush=True)\n"
            "time.sleep(30)\n",
            mode=0o755,
        )
        ok_sigint_worker = self._write(
            "worker_sigint130.py",
            "#!/usr/bin/env python3\n"
            "import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda *_: sys.exit(130))\n"
            "print('0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test PASSed!', flush=True)\n"
            "time.sleep(30)\n",
            mode=0o755,
        )
        fake_bin = os.path.join(self.td, "fakebin")
        self._write(
            "fakebin/nvidia-smi",
            "#!/bin/sh\n"
            "cat <<'EOF'\n"
            "GPU 00000000:01:00.0\n"
            "    GPU UUID                              : GPU-71717171-1111-2222-3333-444444444444\n"
            "    FB Memory Usage\n"
            "        Total                             : 81920 MiB\n"
            "    ECC Mode\n"
            "        Current                           : Enabled\n"
            "    Remapped Rows\n"
            "        Correctable Error                 : 0\n"
            "        Uncorrectable Error               : 0\n"
            "        Pending                           : No\n"
            "        Remapping Failure Occurred        : No\n"
            "EOF\n",
            mode=0o755,
        )
        self._write("fakebin/dmesg", "#!/bin/sh\necho '[ 1.0] kernel: clean'\n", mode=0o755)

        env = dict(os.environ)
        env["PATH"] = fake_bin + ":" + env.get("PATH", "")
        env["VFI_BURN_LOCK"] = os.path.join(self.td, "locks/vfi-burn.lock")
        env["VFI_PICO_LOCK"] = os.path.join(self.td, "locks/vfi-pico.lock")

        rcpt_abort = os.path.join(self.td, "abort71.receipt.json")
        p_ab = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run", "--local",
                "--bdf", "0000:01:00.0", "--memtest-bin", abort_worker, "--allow-unpinned",
                "--duration", "15", "--save-receipt", rcpt_abort, "--json",
            ],
            capture_output=True, text=True, env=env, timeout=25,
        )
        self.assertEqual(p_ab.returncode, 1, p_ab.stdout + p_ab.stderr)
        data_ab = json.loads(p_ab.stdout)
        self.assertFalse(data_ab["ok"])
        self.assertEqual(data_ab["exec"]["returncode"], 71)
        self.assertEqual(data_ab["exec"]["termination_stage"], "ctrl_c")
        self.assertEqual(data_ab["ifttt"]["code"], "WORKER_FAILED")
        self.assertFalse(data_ab["device_health"]["cleared_for_production"])
        self.assertFalse(os.path.exists(rcpt_abort))
        self.assertTrue(os.path.isfile(data_ab["evidence_path"]))
        self.assertEqual(os.stat(data_ab["evidence_path"]).st_mode & 0o777, 0o600)

        # Positive control: ordinary post-pass SIGINT (130) continues to succeed with production clearance
        rcpt_ok = os.path.join(self.td, "sigint130.receipt.json")
        p_ok = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run", "--local",
                "--bdf", "0000:01:00.0", "--memtest-bin", ok_sigint_worker, "--allow-unpinned",
                "--duration", "15", "--save-receipt", rcpt_ok, "--json",
            ],
            capture_output=True, text=True, env=env, timeout=25,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        data_ok = json.loads(p_ok.stdout)
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["exec"]["returncode"], 130)
        self.assertEqual(data_ok["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertTrue(data_ok["device_health"]["cleared_for_production"])
        self.assertTrue(os.path.isfile(rcpt_ok))

    def test_r4_p1_3_uncorroborated_snapshot_never_promotes_capacity_unverified_to_cleared(self):
        """P1 #3: Adding an uncorroborated same-slot snapshot MUST keep capacity in snapshot_context only
        and keep CAPACITY_UNVERIFIED rather than clearing VERIFIED_CLEAN_80GB."""
        snap_a8, die_a8 = self._make_snap("a8_uncorr.json", bdf="0000:01:00.0", die_seed=0x88882222)
        pass_only = self._write("pass_only.log", "Standard 5-minute test PASSed!\n")
        nsmi_nocap = self._write(
            "nsmi_healthy_nocap.txt",
            textwrap.dedent("""\
                GPU 00000000:01:00.0
                    GPU UUID                              : GPU-99999999-aaaa-bbbb-cccc-dddddddddddd
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No
            """),
        )
        dm_clean = self._write("dm_clean.txt", "[ 1.0] kernel: clean\n")

        # Without snapshot -> CAPACITY_UNVERIFIED
        res_base = mr.run_mem_e2e(mock_log=pass_only, mock_nsmi=nsmi_nocap, mock_dmesg=dm_clean, bdf="0000:01:00.0")
        self.assertEqual(res_base["ifttt"]["code"], "CAPACITY_UNVERIFIED")
        self.assertFalse(res_base["capacity_verified"])
        self.assertFalse(res_base["device_health"]["cleared_for_production"])

        # Adding uncorroborated a8 snapshot -> MUST remain CAPACITY_UNVERIFIED (snapshot capacity stays in snapshot_context)
        res_uncorr = mr.run_mem_e2e(
            mock_log=pass_only, mock_nsmi=nsmi_nocap, mock_dmesg=dm_clean,
            bdf="0000:01:00.0", snapshot=snap_a8,
        )
        self.assertFalse(res_uncorr["snapshot_context"]["corroborated"])
        self.assertEqual(res_uncorr["snapshot_context"]["snapshot_die_id_sha256"], die_a8)
        self.assertEqual(res_uncorr["snapshot_context"]["snapshot_active_gib"], 80.0)
        self.assertIsNone(res_uncorr["vram_gib"])
        self.assertFalse(res_uncorr["capacity_verified"])
        self.assertEqual(res_uncorr["capacity_source"], "unknown")
        self.assertEqual(res_uncorr["ifttt"]["code"], "CAPACITY_UNVERIFIED")
        self.assertFalse(res_uncorr["device_health"]["cleared_for_production"])
        self.assertIsNone(res_uncorr["report"]["card_identity"]["die_id_sha256"])

        # Positive control: durably corroborated snapshot (matching GPU UUID) DOES supply verified 80 GiB capacity
        snap_bound, die_bound = self._make_snap(
            "a9_bound.json", bdf="0000:01:00.0", die_seed=0x99992222,
            gpu_uuid="GPU-99999999-aaaa-bbbb-cccc-dddddddddddd",
        )
        res_bound = mr.run_mem_e2e(
            mock_log=pass_only, mock_nsmi=nsmi_nocap, mock_dmesg=dm_clean,
            bdf="0000:01:00.0", snapshot=snap_bound,
        )
        self.assertTrue(res_bound["snapshot_context"]["corroborated"])
        self.assertEqual(res_bound["vram_gib"], 80.0)
        self.assertTrue(res_bound["capacity_verified"])
        self.assertEqual(res_bound["capacity_source"], "snapshot_topo")
        self.assertEqual(res_bound["report"]["card_identity"]["die_id_sha256"], die_bound)
        self.assertEqual(res_bound["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertTrue(res_bound["device_health"]["cleared_for_production"])

    def test_r4_p1_4_multi_domain_partial_pci_ambiguity_and_pci_function_mismatch(self):
        """P1 #4: Refuse partial Bus=0xBB:DD when multiple PCI domains match in telemetry,
        and reject HBM_DIAG maps from a different PCI function (.1 vs .0)."""
        # 4a. Multi-domain telemetry collision on Bus=0x01:00 (0000:01:00.0 vs 0001:01:00.0)
        nsmi_two_dom = self._write(
            "nsmi_two_domains.txt",
            textwrap.dedent("""\
                GPU 00000000:01:00.0
                    GPU UUID                              : GPU-00000000-1111-2222-3333-444444444444
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No

                GPU 00000001:01:00.0
                    GPU UUID                              : GPU-11111111-1111-2222-3333-444444444444
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No
            """),
        )
        partial_log = self._write(
            "partial_bus01.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        dm_clean = self._write("dm_dom_clean.txt", "[ 1.0] kernel: clean\n")
        with self.assertRaises(ValueError) as ctx:
            mr.run_mem_e2e(
                mock_log=partial_log, mock_nsmi=nsmi_two_dom, mock_dmesg=dm_clean,
                bdf="0000:01:00.0",
            )
        self.assertIn("ambiguously matches multiple GPUs", str(ctx.exception))

        # Positive control: explicit full PCI BDF in workload evidence disambiguates domain 0000 vs 0001
        disambig_log = self._write(
            "disambig_dom0.log",
            "Target PCI: 0000:01:00.0\n"
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        res_dis = mr.run_mem_e2e(
            mock_log=disambig_log, mock_nsmi=nsmi_two_dom, mock_dmesg=dm_clean,
            bdf="0000:01:00.0",
        )
        self.assertTrue(res_dis["ok"])
        self.assertEqual(res_dis["report"]["card_identity"]["bdf"], "0000:01:00.0")
        self.assertEqual(res_dis["report"]["card_identity"]["gpu_uuid"], "GPU-00000000-1111-2222-3333-444444444444")
        self.assertEqual(res_dis["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

        # 4b. HBM_DIAG retirement map explicitly identifying PCI function .1 MUST be rejected for target .0
        err_log = self._write(
            "func_err.log",
            "0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000012340: expected 0x00000000, read 0x00000001\n",
        )
        nsmi_f0 = self._write(
            "nsmi_f0.txt",
            textwrap.dedent("""\
                GPU 00000000:01:00.0
                    GPU UUID                              : GPU-f0f0f0f0-1111-2222-3333-444444444444
                    FB Memory Usage
                        Total                             : 65536 MiB
                    ECC Mode
                        Current                           : Disabled
            """),
        )
        dm_f1_map = self._write(
            "dm_f1_map.txt",
            "[ 40.0] NVRM: 0000:01:00.1 HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30110000 last=0x40100000 breaks=0x0\n",
        )
        res_f1 = mr.run_mem_e2e(
            mock_log=err_log, mock_nsmi=nsmi_f0, mock_dmesg=dm_f1_map, bdf="0000:01:00.0",
        )
        self.assertEqual(res_f1["report"]["address_space"], "vulkan_buffer_offset")
        self.assertTrue(res_f1["report"].get("diag_attribution_blocked"))
        self.assertEqual(res_f1["ifttt"]["code"], "ITERATE_CAPTURE")
        self.assertNotEqual(res_f1["ifttt"]["code"], "RETIRE_64K_PAGES")

        # Positive control: matching PCI function .0 map produces physical_mapped page 0x30120000
        dm_f0_map = self._write(
            "dm_f0_map.txt",
            "[ 40.0] NVRM: 0000:01:00.0 HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30110000 last=0x40100000 breaks=0x0\n",
        )
        res_f0 = mr.run_mem_e2e(
            mock_log=err_log, mock_nsmi=nsmi_f0, mock_dmesg=dm_f0_map, bdf="0000:01:00.0",
        )
        self.assertEqual(res_f0["report"]["address_space"], "physical_mapped")
        self.assertEqual(res_f0["ifttt"]["code"], "RETIRE_64K_PAGES")
        self.assertEqual(res_f0["report"]["granularities"]["64k"]["ranges"][0]["start"], "0x0030120000")





class V22Round5BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering all 3 P1 release blockers from V22_RELEASE_REVIEW_b00e8d8."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r5-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def test_r5_p1_1_stage2_withholds_foreign_bus_hbm_diag_and_blocks_export(self):
        """P1 #1: Stage 2 [L]+[D] with a bus 02 workload and bus 01 map MUST withhold the foreign map,
        preserve logical error, show ITERATE_CAPTURE (including after save/reopen), and refuse export."""
        import cimp_ui as ui

        bus2_err_log = self._write(
            "bus02_err.log",
            "1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        bus1_diag = self._write(
            "bus01_diag.log",
            "[ 40.0] NVRM: 0000:01:00.0 HBM_DIAG map md=0xffff888100001000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        bus2_diag = self._write(
            "bus02_diag.log",
            "[ 40.0] NVRM: 0000:02:00.0 HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )

        st = ui.UIState.__new__(ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "default"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_show_topo = False
        st.hbm_ifttt = None
        st.hbm_scroll = 0
        st.snap_path = ""
        # Bus 01 card is selected in Stage 2!
        st.card_cfg = {"bdf": "0000:01:00.0"}
        st.card_label = "bus01-card"
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: ""

        self.assertTrue(st.hbm_load_log(bus2_err_log))
        self.assertTrue(st.hbm_load_diag(bus1_diag))
        self.assertEqual(st.hbm_report["event_count"], 1)
        self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
        self.assertTrue(st.hbm_report.get("diag_attribution_blocked"))
        self.assertIsNone(st.hbm_report["card_identity"]["bdf"])
        self.assertEqual(st.hbm_ifttt["code"], "ITERATE_CAPTURE")
        self.assertNotEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")

        # Save + reopen preserves ITERATE_CAPTURE and unmapped vulkan_buffer_offset
        rcpt_p = os.path.join(self.td, "stage2_foreign_diag.receipt.json")
        ok_s, _ = st.hbm_save_receipt(rcpt_p)
        self.assertTrue(ok_s)
        self.assertTrue(st.hbm_open_receipt(rcpt_p))
        self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
        self.assertEqual(st.hbm_ifttt["code"], "ITERATE_CAPTURE")

        # Export MUST be refused and write nothing
        blocked_kit = os.path.join(self.td, "blocked-bus01-kit")
        ok_exp, _ = st.hbm_export_kit(blocked_kit, "0000:01:00.0")
        self.assertFalse(ok_exp)
        self.assertFalse(os.path.exists(blocked_kit))

        # Positive control: map positively matched to bus 02 works cleanly
        st.hbm_clear()
        self.assertTrue(st.hbm_load_log(bus2_err_log))
        self.assertTrue(st.hbm_load_diag(bus2_diag))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        self.assertEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")
        self.assertEqual(st.hbm_report["granularities"]["64k"]["ranges"][0]["start"], "0x0040120000")

    def test_r5_p1_2_unselected_adapter_inventory_bdf_cannot_disambiguate_tested_adapter(self):
        """P1 #2: Two adapters sharing Bus=0x01:00 where adapter 0's inventory line contains 0000:01:00.0
        but the test explicitly ran on adapter 1 MUST NOT clear adapter 0."""
        nsmi_two_dom = self._write(
            "nsmi_two_dom_r5.txt",
            textwrap.dedent("""\
                GPU 00000000:01:00.0
                    GPU UUID                              : GPU-00000000-aaaa-bbbb-cccc-000000000000
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No

                GPU 00000001:01:00.0
                    GPU UUID                              : GPU-11111111-aaaa-bbbb-cccc-111111111111
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No
            """),
        )
        # Adapter 0's inventory row has 0000:01:00.0, but test explicitly runs adapter 1!
        log_ad1 = self._write(
            "tested_adapter1.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe (0000:01:00.0)\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        dm_clean = self._write("dm_clean_r5.txt", "[ 1.0] kernel: clean\n")
        rcpt_bad = os.path.join(self.td, "adapter0_wrong.receipt.json")
        p_bad = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run",
                "--bdf", "0000:01:00.0",
                "--mock-log", log_ad1, "--mock-nsmi", nsmi_two_dom, "--mock-dmesg", dm_clean,
                "--save-receipt", rcpt_bad, "--json",
            ],
            capture_output=True, text=True, timeout=20,
        )
        self.assertNotEqual(p_bad.returncode, 0, p_bad.stdout + p_bad.stderr)
        self.assertFalse(os.path.exists(rcpt_bad))

        # Positive control: adapter 1's own inventory row identifies 0001:01:00.0 -> clears 0001:01:00.0 cleanly,
        # while still refusing 0000:01:00.0!
        log_ad1_id = self._write(
            "tested_adapter1_identified.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe (0000:01:00.0)\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe (0001:01:00.0)\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        res_ok = mr.run_mem_e2e(
            mock_log=log_ad1_id, mock_nsmi=nsmi_two_dom, mock_dmesg=dm_clean, bdf="0001:01:00.0",
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["report"]["card_identity"]["bdf"], "0001:01:00.0")
        self.assertEqual(res_ok["report"]["card_identity"]["gpu_uuid"], "GPU-11111111-aaaa-bbbb-cccc-111111111111")
        self.assertEqual(res_ok["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        with self.assertRaises(ValueError):
            mr.run_mem_e2e(
                mock_log=log_ad1_id, mock_nsmi=nsmi_two_dom, mock_dmesg=dm_clean, bdf="0000:01:00.0",
            )

    def test_r5_p1_3_ssh_missing_worker_status_fails_closed_and_preserves_evidence(self):
        """P1 #3: Executed SSH run where PTY helper cannot write m.json (lost exit status 71)
        MUST fail as WORKER_FAILED, withhold receipt/clearance, and preserve diagnostic evidence."""
        # Direct unit check: None returncode or helper_ok=False MUST return False
        self.assertFalse(mr.is_expected_memtest_exit(None, passed_banner_seen=True, termination_stage="natural", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(0, passed_banner_seen=True, termination_stage="natural", event_count=0, helper_ok=False))

        # Exercise real SSH_MEM_RUNNER_PY + PTY helper over local shell transport with simulated ENOSPC on m.json
        abort_worker = self._write(
            "ssh_abort71.py",
            "#!/usr/bin/env python3\n"
            "import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda *_: sys.exit(71))\n"
            "print('0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe', flush=True)\n"
            "print('Standard 5-minute test PASSed!', flush=True)\n"
            "time.sleep(30)\n",
            mode=0o755,
        )
        fake_bin = os.path.join(self.td, "fakebin_ssh")
        self._write(
            "fakebin_ssh/nvidia-smi",
            "#!/bin/sh\n"
            "cat <<'EOF'\n"
            "GPU 00000000:01:00.0\n"
            "    GPU UUID                              : GPU-55555555-1111-2222-3333-444444444444\n"
            "    FB Memory Usage\n"
            "        Total                             : 81920 MiB\n"
            "    ECC Mode\n"
            "        Current                           : Enabled\n"
            "    Remapped Rows\n"
            "        Correctable Error                 : 0\n"
            "        Uncorrectable Error               : 0\n"
            "        Pending                           : No\n"
            "        Remapping Failure Occurred        : No\n"
            "EOF\n",
            mode=0o755,
        )
        self._write("fakebin_ssh/dmesg", "#!/bin/sh\necho '[ 1.0] kernel: clean'\n", mode=0o755)
        # Local shell transport substituting for ssh: injects sitecustomize that raises ENOSPC ONLY when opening m.json!
        sc_dir = os.path.join(self.td, "enospc_site")
        self._write(
            "enospc_site/sitecustomize.py",
            "import builtins, errno, os\n"
            "_orig_open = builtins.open\n"
            "def _patched_open(file, mode='r', *args, **kwargs):\n"
            "    if isinstance(file, (str, bytes, os.PathLike)) and str(file).endswith('m.json') and ('w' in str(mode)):\n"
            "        raise OSError(errno.ENOSPC, 'No space left on device', str(file))\n"
            "    return _orig_open(file, mode, *args, **kwargs)\n"
            "builtins.open = _patched_open\n",
        )
        self._write(
            "fakebin_ssh/ssh",
            (
                "#!/bin/sh\n"
                "# Skip ssh flags and host, run remote command locally with ENOSPC sitecustomize on m.json\n"
                "while [ $# -gt 1 ]; do\n"
                '  case "$1" in\n'
                "    -o|-i|-p) shift 2 ;;\n"
                "    -*) shift 1 ;;\n"
                "    *) shift 1; break ;;\n"
                "  esac\n"
                "done\n"
                f'export PYTHONPATH="{sc_dir}:${{PYTHONPATH:-}}"\n'
                'exec sh -c "$*"\n'
            ),
            mode=0o755,
        )

        env = dict(os.environ)
        env["PATH"] = fake_bin + ":" + env.get("PATH", "")
        env["VFI_BURN_LOCK"] = os.path.join(self.td, "locks/vfi-burn.lock")
        env["VFI_PICO_LOCK"] = os.path.join(self.td, "locks/vfi-pico.lock")

        rcpt_ssh = os.path.join(self.td, "ssh_lost_status.receipt.json")
        p_ssh = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run",
                "--host", "fake@local", "--bdf", "0000:01:00.0",
                "--memtest-bin", abort_worker, "--allow-unpinned",
                "--duration", "15", "--save-receipt", rcpt_ssh, "--json",
            ],
            capture_output=True, text=True, env=env, timeout=25,
        )
        self.assertEqual(p_ssh.returncode, 1, p_ssh.stdout + p_ssh.stderr)
        data = json.loads(p_ssh.stdout)
        self.assertFalse(data["ok"])
        self.assertFalse(data["exec"]["pty_helper_ok"])
        self.assertNotEqual(data["exec"]["pty_helper_returncode"], 0)
        self.assertEqual(data["ifttt"]["code"], "WORKER_FAILED")
        self.assertFalse(data["device_health"]["cleared_for_production"])
        self.assertFalse(os.path.exists(rcpt_ssh))
        self.assertTrue(os.path.isfile(data["evidence_path"]))
        self.assertEqual(os.stat(data["evidence_path"]).st_mode & 0o777, 0o600)
        self.assertIn("Standard 5-minute test PASSed!", data["raw_evidence"]["memtest_log"])





class V22Round6BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering all 3 P1 blockers + 1 P2 from V22_RELEASE_REVIEW_78c3c65."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r6-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str, mode: int | None = None) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def _make_stage2_state(self, *, selected_bdf: str = "0000:01:00.0", card_label: str = "bus01-card"):
        import cimp_ui as ui
        st = ui.UIState.__new__(ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "default"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_show_topo = False
        st.hbm_ifttt = None
        st.hbm_scroll = 0
        st.snap_path = ""
        st.card_cfg = {"bdf": selected_bdf}
        st.card_label = card_label
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: ""
        return st

    def test_r6_p1_1_stage2_retains_accepted_map_bdf_and_refuses_wrong_slot_export(self):
        """P1 #1: Bus 02 workload + matching 0000:02:00.0 map with bus 01 selected in TUI MUST retain
        0000:02:00.0 + workload_bus_dev=02:00, refuse export to 0000:01:00.0, and allow export to 0000:02:00.0."""
        bus2_err = self._write(
            "bus02_err.log",
            "1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        bus2_diag = self._write(
            "bus02_diag.log",
            "[ 40.0] NVRM: 0000:02:00.0 HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        st = self._make_stage2_state(selected_bdf="0000:01:00.0", card_label="bus01-card")
        self.assertTrue(st.hbm_load_log(bus2_err))
        self.assertTrue(st.hbm_load_diag(bus2_diag))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        self.assertEqual(st.hbm_report["card_identity"]["bdf"], "0000:02:00.0")
        self.assertEqual(st.hbm_report["workload_bus_dev"], "02:00")

        # Exporting to bus 01 (the selected card!) MUST be refused and write nothing
        wrong_kit = os.path.join(self.td, "wrong-bus01-kit")
        ok_bad, msg_bad = st.hbm_export_kit(wrong_kit, "0000:01:00.0")
        self.assertFalse(ok_bad, msg_bad)
        self.assertIn("conflicts", msg_bad.lower())
        self.assertFalse(os.path.exists(wrong_kit))

        # Positive control: exporting to the matched destination 0000:02:00.0 succeeds cleanly
        good_kit = os.path.join(self.td, "good-bus02-kit")
        ok_good, msg_good = st.hbm_export_kit(good_kit, "0000:02:00.0")
        self.assertTrue(ok_good, msg_good)
        man = json.loads(open(st.hbm_export_info["files"]["manifest"]).read())
        self.assertEqual(man["bdf"]["canonical"], "0000:02:00.0")
        self.assertEqual(man["retired_pages_64k"], ["0x30120000"])

    def test_r6_p1_2_stage2_refuses_mixed_workloads_before_mapping_or_export(self):
        """P1 #2: Loading a failing bus 02 log + passing bus 01 log + bus 01 map MUST refuse mixed GPUs
        and never map or export bus 02's error for bus 01."""
        bus2_err = self._write(
            "mix_bus02_err.log",
            "1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 1: Bus=0x02:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        bus1_pass = self._write(
            "mix_bus01_pass.log",
            "0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test PASSed!\n",
        )
        bus1_diag = self._write(
            "mix_bus01_diag.log",
            "[ 40.0] NVRM: 0000:01:00.0 HBM_DIAG map md=0xffff888100001000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        st = self._make_stage2_state(selected_bdf="0000:01:00.0", card_label="bus01-card")
        self.assertTrue(st.hbm_load_log(bus2_err))
        self.assertFalse(st.hbm_load_log(bus1_pass))
        self.assertIsNone(st.hbm_report)
        self.assertIsNone(st.hbm_ifttt)
        self.assertIn("mix multiple GPUs", st.hbm_error)

        # Even if operator subsequently loads a bus 01 map, Stage 2 STILL refuses mixed GPUs and blocks export
        self.assertFalse(st.hbm_load_diag(bus1_diag))
        self.assertIsNone(st.hbm_report)
        self.assertIsNone(st.hbm_ifttt)
        kit_dir = os.path.join(self.td, "mixed-kit")
        ok_exp, _ = st.hbm_export_kit(kit_dir, "0000:01:00.0")
        self.assertFalse(ok_exp)
        self.assertFalse(os.path.exists(kit_dir))

    def test_r6_p1_3_multiline_inventory_uuid_continuation_cannot_clear_untested_adapter(self):
        """P1 #3: Indented `GPU UUID:` continuation under adapter 0 MUST attach to adapter 0,
        so a run on adapter 1 cannot clear adapter 0; adapter 1's own continuation still clears adapter 1."""
        nsmi_two_dom = self._write(
            "nsmi_two_dom_r6.txt",
            textwrap.dedent("""\
                GPU 00000000:01:00.0
                    GPU UUID                              : GPU-00000000-1234-5678-9abc-000000000000
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No

                GPU 00000001:01:00.0
                    GPU UUID                              : GPU-11111111-1234-5678-9abc-111111111111
                    FB Memory Usage
                        Total                             : 81920 MiB
                    ECC Mode
                        Current                           : Enabled
                    Remapped Rows
                        Correctable Error                 : 0
                        Uncorrectable Error               : 0
                        Pending                           : No
                        Remapping Failure Occurred        : No
            """),
        )
        log_cont_ad0 = self._write(
            "multiline_ad0_tested_ad1.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "    GPU UUID: GPU-00000000-1234-5678-9abc-000000000000\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        dm_clean = self._write("dm_clean_r6.txt", "[ 1.0] kernel: clean\n")
        rcpt_bad = os.path.join(self.td, "multiline_ad0_wrong.receipt.json")
        p_bad = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run",
                "--bdf", "0000:01:00.0",
                "--mock-log", log_cont_ad0, "--mock-nsmi", nsmi_two_dom, "--mock-dmesg", dm_clean,
                "--save-receipt", rcpt_bad, "--json",
            ],
            capture_output=True, text=True, timeout=20,
        )
        self.assertNotEqual(p_bad.returncode, 0, p_bad.stdout + p_bad.stderr)
        self.assertFalse(os.path.exists(rcpt_bad))

        # Positive control: adapter 1's own indented continuation UUID identifies and clears adapter 1
        log_cont_ad1 = self._write(
            "multiline_ad1_tested_ad1.log",
            "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "    GPU UUID: GPU-00000000-1234-5678-9abc-000000000000\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "    GPU UUID: GPU-11111111-1234-5678-9abc-111111111111\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test PASSed!\n",
        )
        res_ok = mr.run_mem_e2e(
            mock_log=log_cont_ad1, mock_nsmi=nsmi_two_dom, mock_dmesg=dm_clean, bdf="0001:01:00.0",
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["report"]["card_identity"]["bdf"], "0001:01:00.0")
        self.assertEqual(res_ok["report"]["card_identity"]["gpu_uuid"], "GPU-11111111-1234-5678-9abc-111111111111")
        self.assertEqual(res_ok["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

    def test_r6_p2_ssh_enospc_on_log_preserves_streamed_memory_error_as_failed_evidence(self):
        """P2: When SSH PTY helper cannot write m.log (ENOSPC), controller MUST still return WORKER_FAILED
        AND retain the worker's already-printed memory error in raw_evidence and parsed report."""
        err_worker = self._write(
            "ssh_err_worker.py",
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX', flush=True)\n"
            "print('Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX', flush=True)\n"
            "print('INITIAL_READ ERROR at 0x00000003c1a8834c: expected 0x00000000, read 0x80000000', flush=True)\n"
            "sys.exit(67)\n",
            mode=0o755,
        )
        fake_bin = os.path.join(self.td, "fakebin_ssh_r6")
        self._write(
            "fakebin_ssh_r6/nvidia-smi",
            "#!/bin/sh\n"
            "cat <<'EOF'\n"
            "GPU 00000000:01:00.0\n"
            "    GPU UUID                              : GPU-66666666-1111-2222-3333-444444444444\n"
            "    FB Memory Usage\n"
            "        Total                             : 65536 MiB\n"
            "    ECC Mode\n"
            "        Current                           : Disabled\n"
            "EOF\n",
            mode=0o755,
        )
        self._write("fakebin_ssh_r6/dmesg", "#!/bin/sh\necho '[ 1.0] kernel: clean'\n", mode=0o755)
        sc_dir = os.path.join(self.td, "enospc_log_site")
        self._write(
            "enospc_log_site/sitecustomize.py",
            "import builtins, errno, os\n"
            "_orig_open = builtins.open\n"
            "def _patched_open(file, mode='r', *args, **kwargs):\n"
            "    if isinstance(file, (str, bytes, os.PathLike)) and str(file).endswith('m.log') and ('w' in str(mode)):\n"
            "        raise OSError(errno.ENOSPC, 'No space left on device', str(file))\n"
            "    return _orig_open(file, mode, *args, **kwargs)\n"
            "builtins.open = _patched_open\n",
        )
        self._write(
            "fakebin_ssh_r6/ssh",
            (
                "#!/bin/sh\n"
                "while [ $# -gt 1 ]; do\n"
                '  case "$1" in\n'
                "    -o|-i|-p) shift 2 ;;\n"
                "    -*) shift 1 ;;\n"
                "    *) shift 1; break ;;\n"
                "  esac\n"
                "done\n"
                f'export PYTHONPATH="{sc_dir}:${{PYTHONPATH:-}}"\n'
                'exec sh -c "$*"\n'
            ),
            mode=0o755,
        )

        env = dict(os.environ)
        env["PATH"] = fake_bin + ":" + env.get("PATH", "")
        env["VFI_BURN_LOCK"] = os.path.join(self.td, "locks/vfi-burn.lock")
        env["VFI_PICO_LOCK"] = os.path.join(self.td, "locks/vfi-pico.lock")
        rcpt_p = os.path.join(self.td, "ssh_enospc_log.receipt.json")
        p_res = subprocess.run(
            [
                sys.executable, "-I", CIMP_BIN, "mem", "run",
                "--host", "fake@local", "--bdf", "0000:01:00.0",
                "--memtest-bin", err_worker, "--allow-unpinned",
                "--duration", "15", "--save-receipt", rcpt_p, "--json",
            ],
            capture_output=True, text=True, env=env, timeout=25,
        )
        self.assertEqual(p_res.returncode, 1, p_res.stdout + p_res.stderr)
        data = json.loads(p_res.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["ifttt"]["code"], "WORKER_FAILED")
        self.assertFalse(os.path.exists(rcpt_p))
        self.assertTrue(os.path.isfile(data["evidence_path"]))
        self.assertIn("0x00000003c1a8834c", data["raw_evidence"]["memtest_log"])
        self.assertGreaterEqual(data["report"]["event_count"], 1)
        self.assertEqual(data["exec"]["mem_log_source"], "pty_stdout_fallback")





class V22Round7BlockerRegressionTest(unittest.TestCase):
    """Regression suite covering Stage 2 unselected-adapter HBM_DIAG map exclusion from V22_RELEASE_REVIEW_304af58."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="cimp-v22-r7-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _write(self, name: str, content: str) -> str:
        p = os.path.join(self.td, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        return p

    def _make_stage2_state(self, *, selected_bdf: str = "0000:01:00.0", card_label: str = "adapter0"):
        import cimp_ui as ui
        st = ui.UIState.__new__(ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "default"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_show_topo = False
        st.hbm_ifttt = None
        st.hbm_scroll = 0
        st.snap_path = ""
        st.card_cfg = {"bdf": selected_bdf}
        st.card_label = card_label
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: ""
        return st

    def test_r7_p1_stage2_rejects_unselected_adapter_map_on_shared_short_bus(self):
        """Two adapters share Bus=0x01:00; adapter 0 is identified as 0000:01:00.0, test runs on adapter 1.
        With adapter 0 selected in TUI, Stage 2 MUST reject adapter 0's map, keep error logical (ITERATE_CAPTURE),
        and refuse exporting a retirement kit for adapter 0."""
        ad1_err_log = self._write(
            "shared_bus_ad1_err.log",
            "0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX (0000:01:00.0)\n"
            "1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        ad0_diag = self._write(
            "ad0_diag.log",
            "[ 40.0] NVRM: 0000:01:00.0 HBM_DIAG map md=0xffff888100001000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x30000000 last=0x3fff0000 breaks=0x0\n",
        )
        ad1_diag = self._write(
            "ad1_diag.log",
            "[ 40.0] NVRM: 0001:01:00.0 HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )

        st = self._make_stage2_state(selected_bdf="0000:01:00.0", card_label="adapter0")
        self.assertTrue(st.hbm_load_log(ad1_err_log))
        self.assertTrue(st.hbm_load_diag(ad0_diag))
        self.assertEqual(st.hbm_report["event_count"], 1)
        self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
        self.assertTrue(st.hbm_report.get("diag_attribution_blocked"))
        self.assertEqual(st.hbm_ifttt["code"], "ITERATE_CAPTURE")
        self.assertNotEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")
        kit0 = os.path.join(self.td, "wrong-ad0-kit")
        ok0, _ = st.hbm_export_kit(kit0, "0000:01:00.0")
        self.assertFalse(ok0)
        self.assertFalse(os.path.exists(kit0))

        # Even if map names 0001:01:00.0 while adapter 1 itself is NOT identified in workload, stay unattributed/ITERATE_CAPTURE
        st.hbm_clear()
        self.assertTrue(st.hbm_load_log(ad1_err_log))
        self.assertTrue(st.hbm_load_diag(ad1_diag))
        self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
        self.assertEqual(st.hbm_ifttt["code"], "ITERATE_CAPTURE")

        # Positive control: once adapter 1's inventory row explicitly identifies 0001:01:00.0,
        # adapter 1's map maps cleanly and exports ONLY for 0001:01:00.0 (still refusing 0000:01:00.0!)
        ad1_identified_log = self._write(
            "shared_bus_ad1_identified.log",
            "0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX (0000:01:00.0)\n"
            "1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX (0001:01:00.0)\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        st.hbm_clear()
        self.assertTrue(st.hbm_load_log(ad1_identified_log))
        self.assertTrue(st.hbm_load_diag(ad1_diag))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        self.assertEqual(st.hbm_report["card_identity"]["bdf"], "0001:01:00.0")
        self.assertEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")
        kit_bad = os.path.join(self.td, "still-refuse-ad0")
        ok_bad, _ = st.hbm_export_kit(kit_bad, "0000:01:00.0")
        self.assertFalse(ok_bad)
        self.assertFalse(os.path.exists(kit_bad))
        kit_ok = os.path.join(self.td, "ok-ad1-kit")
        ok_good, msg_good = st.hbm_export_kit(kit_ok, "0001:01:00.0")
        self.assertTrue(ok_good, msg_good)
        man = json.loads(open(st.hbm_export_info["files"]["manifest"]).read())
        self.assertEqual(man["bdf"]["canonical"], "0001:01:00.0")
        self.assertEqual(man["retired_pages_64k"], ["0x40120000"])

    def test_r8_p2_stage2_preserves_uuid_matched_map_when_consistent_full_bdf_added(self):
        """P2 from V22_RELEASE_REVIEW_bb5f48c: Two adapters share Bus=0x01:00; adapter 1 is identified by UUID.
        Stage 2 MUST accept BOTH the UUID-only map AND the same map with adapter 1's consistent full PCI address
        (0001:01:00.0), while still rejecting adapter 0's excluded full PCI address (0000:01:00.0) or wrong bus."""
        ad1_uuid = "GPU-11111111-2222-3333-4444-555555555555"
        ad1_err_log = self._write(
            "shared_bus_ad1_uuid_err.log",
            "0: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX (0000:01:00.0)\n"
            "1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            f"    GPU UUID: {ad1_uuid}\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX\n"
            "INITIAL_READ ERROR at 0x0000000000123400: expected 0x00000000, read 0x00000001\n",
        )
        diag_uuid_only = self._write(
            "ad1_diag_uuid_only.log",
            f"[ 40.0] NVRM: {ad1_uuid} HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )
        diag_uuid_and_bdf = self._write(
            "ad1_diag_uuid_and_bdf.log",
            f"[ 40.0] NVRM: 0001:01:00.0 {ad1_uuid} HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )
        diag_uuid_and_excluded_bdf = self._write(
            "ad1_diag_uuid_and_ad0_bdf.log",
            f"[ 40.0] NVRM: 0000:01:00.0 {ad1_uuid} HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )
        diag_uuid_and_wrong_bus = self._write(
            "ad1_diag_uuid_and_wrong_bus.log",
            f"[ 40.0] NVRM: 0001:02:00.0 {ad1_uuid} HBM_DIAG map md=0xffff888100002000 "
            "logical=0x0 count=0x1000 page=0x10000 first=0x40000000 last=0x4fff0000 breaks=0x0\n",
        )

        # 1. UUID-only diagnostic map succeeds and exports cleanly
        st = self._make_stage2_state(selected_bdf="0000:01:00.0", card_label="adapter0")
        self.assertTrue(st.hbm_load_log(ad1_err_log))
        self.assertTrue(st.hbm_load_diag(diag_uuid_only))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        self.assertEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")
        ok1, msg1 = st.hbm_export_kit(os.path.join(self.td, "kit-uuid-only"), "0001:01:00.0")
        self.assertTrue(ok1, msg1)

        # 2. Same map WITH consistent full PCI address 0001:01:00.0 ALSO succeeds and exports cleanly
        st.hbm_clear()
        self.assertTrue(st.hbm_load_log(ad1_err_log))
        self.assertTrue(st.hbm_load_diag(diag_uuid_and_bdf))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        self.assertEqual(st.hbm_report["card_identity"]["bdf"], "0001:01:00.0")
        self.assertEqual(st.hbm_report["card_identity"]["gpu_uuid"], ad1_uuid)
        self.assertEqual(st.hbm_ifttt["code"], "RETIRE_64K_PAGES")
        ok2, msg2 = st.hbm_export_kit(os.path.join(self.td, "kit-uuid-bdf"), "0001:01:00.0")
        self.assertTrue(ok2, msg2)
        man2 = json.loads(open(st.hbm_export_info["files"]["manifest"]).read())
        self.assertEqual(man2["bdf"]["canonical"], "0001:01:00.0")
        self.assertEqual(man2["retired_pages_64k"], ["0x40120000"])

        # 3. Negative controls: excluded adapter 0 BDF (0000:01:00.0) or conflicting bus (0001:02:00.0) STILL rejected
        for bad_diag in (diag_uuid_and_excluded_bdf, diag_uuid_and_wrong_bus):
            st.hbm_clear()
            self.assertTrue(st.hbm_load_log(ad1_err_log))
            self.assertTrue(st.hbm_load_diag(bad_diag))
            self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
            self.assertEqual(st.hbm_ifttt["code"], "ITERATE_CAPTURE")


    def test_remote_subprocess_streams_short_lines_immediately_without_256b_buffering(self):
        """Unbuffered os.read() MUST deliver a short (<50 byte) progress line before process exit
        so memtest_vulkan lines never stall mid-word waiting for 256 bytes."""
        import threading
        import time

        got_first = threading.Event()
        chunks = []
        t0 = time.monotonic()
        t_first = [None]

        def _cb(chunk: str) -> None:
            chunks.append(chunk)
            if "checked: 17797.5GB/sec" in "".join(chunks) and not got_first.is_set():
                t_first[0] = time.monotonic() - t0
                got_first.set()

        script = (
            "import sys, time; "
            "sys.stderr.write(\"488 iter checked: 17797.5GB/sec\\r\\n\"); "
            "sys.stderr.flush(); "
            "time.sleep(0.8); "
            "sys.stdout.write(\"DONE\\n\"); "
            "sys.stdout.flush()"
        )
        p = mr._run_remote_subprocess(
            [sys.executable, "-c", script],
            env=None,
            timeout=10,
            stream_cb=_cb,
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "DONE\n")
        self.assertIn("checked: 17797.5GB/sec", p.stderr)
        self.assertNotIn("\r\n", p.stderr)
        self.assertTrue(got_first.is_set(), "short line never streamed")
        self.assertLess(
            t_first[0],
            0.55,
            f"short line buffered until process exit ({t_first[0]:.3f}s >= 0.55s)",
        )

    def test_stock_cmp_0x20c2_remapped_rows_na_returns_unlock_ready_while_a100_0x20b5_stays_strict(self):
        """Stock CMP 170HX (0x20c2) reports Remapped Rows: N/A in nvidia-smi -q; with ECC ON,
        verified volatile_ecc_uncorrectable=0, and clean dmesg, a 64 GiB unlockable card MUST
        return UNLOCK_READY_RETEST_80GB (never HEALTH_EVIDENCE_INCOMPLETE), while native A100
        (0x20b5) MUST keep strictly requiring Remapped Rows Pending/Failure."""
        rep_clean = {
            "verdict": "CLEAN",
            "pass_evidence": True,
            "event_count": 0,
            "runtime_context": {
                "ecc_mode": "ON",
                "hw_remapped_rows": {"correctable": None, "uncorrectable": None, "pending": None, "failure_occurred": None},
            },
        }
        # A. Stock 64 GiB CMP 170HX (0x20c2) with Remapped Rows N/A + volatile_ecc_uncorrectable=0 -> UNLOCK_READY_RETEST_80GB
        dh_cmp64 = mr.evaluate_device_health(
            rep_clean,
            volatile_ecc_uncorrectable=0,
            capacity_verified=True,
            geom_gib=64.0,
            nsmi_present=True,
            dmesg_capture_complete=True,
            dev_id="0x20c2",
            snapshot_already_at_ceiling=False,
            snapshot_unlockable_gib=16.0,
        )
        self.assertEqual(dh_cmp64["status"], "HEALTHY")
        self.assertTrue(dh_cmp64["health_evidence_complete"])
        self.assertFalse(dh_cmp64["cleared_for_production"])
        ifttt_cmp64 = mr.compute_ifttt_next_step(rep_clean, card_geom_gib=64.0, capacity_verified=True, device_health=dh_cmp64)
        self.assertEqual(ifttt_cmp64["code"], "UNLOCK_READY_RETEST_80GB")

        # B. Stock 0x20c2 with Remapped Rows N/A AND missing volatile ECC counters -> stays HEALTH_EVIDENCE_INCOMPLETE
        dh_cmp_noecc = mr.evaluate_device_health(
            rep_clean,
            volatile_ecc_uncorrectable=None,
            capacity_verified=True,
            geom_gib=64.0,
            nsmi_present=True,
            dmesg_capture_complete=True,
            dev_id="0x20c2",
            snapshot_already_at_ceiling=False,
            snapshot_unlockable_gib=16.0,
        )
        self.assertEqual(dh_cmp_noecc["status"], "UNVERIFIED")
        self.assertFalse(dh_cmp_noecc["health_evidence_complete"])
        ifttt_noecc = mr.compute_ifttt_next_step(rep_clean, card_geom_gib=64.0, capacity_verified=True, device_health=dh_cmp_noecc)
        self.assertEqual(ifttt_noecc["code"], "HEALTH_EVIDENCE_INCOMPLETE")

        # C. Stock 0x20c2 with volatile_ecc_uncorrectable=1 -> hard DEVICE_HEALTH_FAULT
        dh_cmp_fault = mr.evaluate_device_health(
            rep_clean,
            volatile_ecc_uncorrectable=1,
            capacity_verified=True,
            geom_gib=64.0,
            nsmi_present=True,
            dmesg_capture_complete=True,
            dev_id="0x20c2",
            snapshot_already_at_ceiling=False,
            snapshot_unlockable_gib=16.0,
        )
        self.assertEqual(dh_cmp_fault["status"], "FAULT")
        self.assertFalse(dh_cmp_fault["cleared_for_production"])
        ifttt_fault = mr.compute_ifttt_next_step(rep_clean, card_geom_gib=64.0, capacity_verified=True, device_health=dh_cmp_fault)
        self.assertEqual(ifttt_fault["code"], "DEVICE_HEALTH_FAULT")

        # D. Native A100 (0x20b5) with ECC ON + Remapped Rows missing -> MUST stay HEALTH_EVIDENCE_INCOMPLETE
        dh_a100 = mr.evaluate_device_health(
            rep_clean,
            volatile_ecc_uncorrectable=0,
            capacity_verified=True,
            geom_gib=80.0,
            nsmi_present=True,
            dmesg_capture_complete=True,
            dev_id="0x20b5",
            snapshot_already_at_ceiling=True,
            snapshot_unlockable_gib=0.0,
        )
        self.assertEqual(dh_a100["status"], "UNVERIFIED")
        self.assertFalse(dh_a100["health_evidence_complete"])
        self.assertFalse(dh_a100["cleared_for_production"])
        ifttt_a100 = mr.compute_ifttt_next_step(rep_clean, card_geom_gib=80.0, capacity_verified=True, device_health=dh_a100)
        self.assertEqual(ifttt_a100["code"], "HEALTH_EVIDENCE_INCOMPLETE")

        # E. Unlocked 80 GiB CMP 170HX (0x20c2, Pass 1 before Red) with ECC ON + volatile_ecc_uncorrectable=0 -> VERIFIED_CLEAN_80GB
        dh_cmp80 = mr.evaluate_device_health(
            rep_clean,
            volatile_ecc_uncorrectable=0,
            capacity_verified=True,
            geom_gib=80.0,
            nsmi_present=True,
            dmesg_capture_complete=True,
            dev_id="0x20c2",
            snapshot_already_at_ceiling=True,
            snapshot_unlockable_gib=0.0,
        )
        self.assertEqual(dh_cmp80["status"], "HEALTHY")
        self.assertTrue(dh_cmp80["cleared_for_production"])
        ifttt_cmp80 = mr.compute_ifttt_next_step(rep_clean, card_geom_gib=80.0, capacity_verified=True, device_health=dh_cmp80)
        self.assertEqual(ifttt_cmp80["code"], "VERIFIED_CLEAN_80GB")

    def test_temp_driver_wrapper_records_boot_taint_before_nvidia_load(self):
        """TEMP_DRIVER_MEM_WRAPPER_SH MUST record /run/cimp-temp-driver-tainted.boot_id before
        loading nvidia.ko so bootrun.sh NOCYCLE=auto cold-cycles instead of reusing a dirty boot."""
        w = mr.TEMP_DRIVER_MEM_WRAPPER_SH
        idx_taint = w.find("cimp-temp-driver-tainted.boot_id")
        idx_insmod = w.find("insmod \"${DRV_DIR}/nvidia.ko\"")
        idx_modprobe = w.find("modprobe nvidia")
        self.assertGreater(idx_taint, 0)
        self.assertGreater(idx_insmod, idx_taint)
        self.assertGreater(idx_modprobe, idx_taint)

    def test_live_80g_nvidia_smi_overrides_stale_preburn_64g_snapshot_topo_for_explicit_vram_gib(self):
        """After burning Pass 1 (64->80 GiB), a stale pre-burn 64 GiB snapshot MUST NOT cause
        REFUSED: explicit --vram-gib 80.0 conflicts with measured GPU capacity 64.0 GiB (snapshot_topo)
        when live nvidia-smi measures 80 GiB, while explicit mismatches against live nvidia-smi
        or snapshot-only captures MUST still be refused."""
        snap_meta_64 = {"active_gib": 64.0}
        # 1. Live nvidia-smi 80 GiB + stale pre-burn 64 GiB snapshot + explicit 80 GiB -> ACCEPTED (80.0)
        gib, src_name = mr._infer_geom_gib(
            report={},
            explicit_vram_gib=80.0,
            fb_total_mib=81920,
            snap_meta=snap_meta_64,
        )
        self.assertEqual((gib, src_name), (80.0, "explicit_arg"))

        # 2. Live nvidia-smi 80 GiB + explicit 64 GiB -> STILL REFUSED against nvidia_smi
        with self.assertRaises(ValueError) as cm_live:
            mr._infer_geom_gib(
                report={},
                explicit_vram_gib=64.0,
                fb_total_mib=81920,
                snap_meta=snap_meta_64,
            )
        self.assertIn("nvidia_smi", str(cm_live.exception))

        # 3. No live measurement + snapshot_topo 64 GiB + explicit 80 GiB -> STILL REFUSED against snapshot_topo
        with self.assertRaises(ValueError) as cm_snap:
            mr._infer_geom_gib(
                report={},
                explicit_vram_gib=80.0,
                fb_total_mib=None,
                snap_meta=snap_meta_64,
            )
        self.assertIn("snapshot_topo", str(cm_snap.exception))


class TestEccCorrectableAndBankHistogramTracking(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def _w(self, name: str, text: str) -> str:
        p = os.path.join(self.td, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def _nsmi(self, *, ecc_current="Enabled", vol_dram_corr=0, vol_sram_corr=0, vol_dram_uncorr=0,
              agg_dram_corr=0, agg_sram_corr=0, max_b=640, high_b=0, partial_b=0, low_b=0, none_b=0, remapped_corr=0):
        return textwrap.dedent(f"""\
            GPU 00000000:01:00.0
                GPU UUID                              : GPU-22222222-2222-2222-2222-222222222222
                FB Memory Usage
                    Total                             : 81920 MiB
                ECC Mode
                    Current                           : {ecc_current}
                ECC Errors
                    Volatile
                        SRAM Correctable              : {vol_sram_corr}
                        DRAM Correctable              : {vol_dram_corr}
                        DRAM Uncorrectable            : {vol_dram_uncorr}
                    Aggregate
                        SRAM Correctable              : {agg_sram_corr}
                        DRAM Correctable              : {agg_dram_corr}
                        DRAM Uncorrectable            : 0
                Remapped Rows
                    Correctable Error                 : {remapped_corr}
                    Uncorrectable Error               : 0
                    Pending                           : No
                    Remapping Failure Occurred        : No
                    Bank Remap Availability Histogram
                        Max                           : {max_b} bank(s)
                        High                          : {high_b} bank(s)
                        Partial                       : {partial_b} bank(s)
                        Low                           : {low_b} bank(s)
                        None                          : {none_b} bank(s)
        """)

    def test_zero_sbe_stays_green_on_a100_ecc_on_and_round_trips_receipt(self):
        log_p = self._w("pass80.log", "1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\nStandard 5-minute test PASSed!\n")
        nsmi_p = self._w("nsmi0.txt", self._nsmi(vol_dram_corr=0, agg_dram_corr=239, remapped_corr=239))
        dm_p = self._w("dm0.txt", "[ 10.0] NVRM: loading NVIDIA UNIX Open Kernel Module\n")
        rec_p = os.path.join(self.td, "clean0.receipt.json")

        res = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_p, mock_nsmi=nsmi_p, mock_dmesg=dm_p, save_receipt=rec_p)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertEqual(res["ifttt"]["severity"], "green")
        self.assertIn("0 volatile DRAM ECC SBEs", res["ifttt"]["headline"])
        dh = res["device_health"]
        self.assertEqual(dh["volatile_ecc_dram_correctable"], 0)
        self.assertEqual(dh["volatile_ecc_dram_correctable_run"], 0)
        self.assertEqual(dh["aggregate_ecc_dram_correctable"], 239)
        self.assertEqual(dh["bank_remap_histogram"]["max"], 640)
        self.assertTrue(dh["ecc_sbe_trusted"])
        self.assertTrue(dh["zero_sbe_clean"])
        self.assertEqual(dh["warnings"], [])

        loaded = bp.load_receipt(rec_p)
        self.assertEqual(loaded["runtime_context"]["ecc_counters"]["volatile_dram_correctable_run"], 0)
        self.assertEqual(loaded["runtime_context"]["hw_remapped_rows"]["bank_histogram"]["max"], 640)
        fmt = "\n".join(bp.format_report_lines(loaded))
        self.assertIn("hbm_dram_sbe(run=0,vol=0,agg=239)", fmt)
        self.assertIn("banks(max=640/640,low=0,none=0)", fmt)

    def test_ecc_off_or_unconfirmed_cmp_never_claims_zero_sbe_clean(self):
        # 1. Native A100 with ECC Disabled -> zero_sbe_clean=None and explicit "ECC off, SBEs not measured"
        log_a100 = self._w("pass_ecc_off.log", "1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\nStandard 5-minute test PASSed!\n")
        nsmi_off = self._w("nsmi_off.txt", self._nsmi(ecc_current="Disabled", vol_dram_corr=0))
        dm_p = self._w("dm_off.txt", "[ 10.0] NVRM: loading NVIDIA UNIX Open Kernel Module\n")

        res_off = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_a100, mock_nsmi=nsmi_off, mock_dmesg=dm_p)
        self.assertEqual(res_off["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertEqual(res_off["ifttt"]["severity"], "green")
        self.assertIsNone(res_off["device_health"]["zero_sbe_clean"])
        self.assertFalse(res_off["device_health"]["ecc_sbe_trusted"])
        self.assertIn("ECC off, SBEs not measured", res_off["ifttt"]["headline"])
        self.assertNotIn("0 volatile DRAM ECC SBEs", res_off["ifttt"]["headline"])

        # 2. CMP 0x20c2 with NVML ECC Enabled but NOT BAR0-confirmed -> zero_sbe_clean=None, never claims 0 SBEs!
        log_cmp = self._w("pass_cmp.log", "1: Bus=0x01:00 DevId=0x20C2 80GB NVIDIA CMP 170HX\nStandard 5-minute test PASSed!\n")
        nsmi_cmp = self._w("nsmi_cmp.txt", self._nsmi(ecc_current="Enabled", vol_dram_corr=0))
        res_cmp = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_cmp, mock_nsmi=nsmi_cmp, mock_dmesg=dm_p)
        self.assertEqual(res_cmp["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertIsNone(res_cmp["device_health"]["zero_sbe_clean"])
        self.assertFalse(res_cmp["device_health"]["ecc_sbe_trusted"])
        self.assertIn("CMP ECC not BAR0-confirmed, SBEs not measured", res_cmp["ifttt"]["headline"])
        self.assertNotIn("0 volatile DRAM ECC SBEs", res_cmp["ifttt"]["headline"])

    def test_nonzero_dram_sbe_scope_wording_and_clock_cooling_hint(self):
        # Without pre capture -> says "since driver load" and "check HBM clock and cooling"
        log_p = self._w("pass80_sbe.log", "1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\nStandard 5-minute test PASSed!\n")
        nsmi_p = self._w("nsmi_sbe.txt", self._nsmi(vol_dram_corr=17, agg_dram_corr=24301, remapped_corr=239))
        dm_p = self._w("dm_sbe.txt", "[ 10.0] NVRM: loading NVIDIA UNIX Open Kernel Module\n")

        res = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_p, mock_nsmi=nsmi_p, mock_dmesg=dm_p)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertEqual(res["ifttt"]["severity"], "yellow")
        self.assertIn("17 volatile HBM DRAM ECC corrected SBE(s) since driver load", res["ifttt"]["headline"])
        self.assertIn("check HBM clock and cooling", res["ifttt"]["headline"])
        dh = res["device_health"]
        self.assertEqual(dh["volatile_ecc_dram_correctable_run"], 17)
        self.assertFalse(dh["volatile_ecc_dram_has_pre"])
        self.assertFalse(dh["zero_sbe_clean"])
        self.assertTrue(any("since driver load" in w and "check HBM clock and cooling" in w for w in dh["warnings"]), dh["warnings"])

        # With pre capture -> DRAM delta is isolated from SRAM and wording says "during run"
        id_delta = mr.reconcile_gpu_identity(
            requested_bdf="0000:01:00.0",
            mem_text="1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\n",
            nsmi_pre=self._nsmi(vol_dram_corr=5, vol_sram_corr=2, agg_dram_corr=24289),
            nsmi_post=self._nsmi(vol_dram_corr=17, vol_sram_corr=9, agg_dram_corr=24301),
        )
        self.assertEqual(id_delta["volatile_ecc_dram_correctable_run"], 12)
        self.assertTrue(id_delta["volatile_ecc_dram_has_pre"])
        self.assertEqual(id_delta["volatile_ecc_sram_correctable_run"], 7)
        self.assertTrue(id_delta["volatile_ecc_sram_has_pre"])
        dh_pre = mr.evaluate_device_health(
            res["report"],
            xid_info={"fatal_xids": [], "remap_failure_xids": [], "remap_pending_xids": [], "target_xids": [], "other_gpu_xids": []},
            volatile_ecc_uncorrectable=0,
            volatile_ecc_dram_correctable=17,
            volatile_ecc_dram_correctable_run=12,
            volatile_ecc_dram_has_pre=True,
            capacity_verified=True, geom_gib=80.0, nsmi_present=True, dmesg_capture_complete=True, dev_id="0x20b5",
        )
        self.assertTrue(any("12 volatile single-bit error(s) during run" in w for w in dh_pre["warnings"]), dh_pre["warnings"])

    def test_ondie_sram_sbe_reported_separately_from_hbm_dram(self):
        # 0 DRAM SBEs + 4 on-die SRAM SBEs -> HBM DRAM is zero_sbe_clean=True, yellow headline blames on-die SRAM (NOT HBM!)
        log_p = self._w("pass80_sram.log", "1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\nStandard 5-minute test PASSed!\n")
        nsmi_p = self._w("nsmi_sram.txt", self._nsmi(vol_dram_corr=0, vol_sram_corr=4, agg_sram_corr=4))
        dm_p = self._w("dm_sram.txt", "[ 10.0] NVRM: loading NVIDIA UNIX Open Kernel Module\n")

        res = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_p, mock_nsmi=nsmi_p, mock_dmesg=dm_p)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertEqual(res["ifttt"]["severity"], "yellow")
        self.assertIn("on-die SRAM ECC corrected 4 volatile SBE(s)", res["ifttt"]["headline"])
        self.assertIn("0 DRAM SBEs", res["ifttt"]["headline"])
        self.assertNotIn("HBM clock", res["ifttt"]["headline"])
        dh = res["device_health"]
        self.assertEqual(dh["volatile_ecc_dram_correctable_run"], 0)
        self.assertEqual(dh["volatile_ecc_sram_correctable_run"], 4)
        self.assertTrue(dh["zero_sbe_clean"])  # HBM DRAM is 0-SBE clean!
        self.assertTrue(any("On-die SRAM ECC corrected 4" in w and "not HBM" in w for w in dh["warnings"]), dh["warnings"])

    def test_degraded_bank_remap_histogram_flags_yellow_even_with_zero_sbe(self):
        log_p = self._w("pass80_bh.log", "1: Bus=0x01:00 DevId=0x20B5 80GB NVIDIA A100 80GB PCIe\nStandard 5-minute test PASSed!\n")
        nsmi_p = self._w("nsmi_bh.txt", self._nsmi(vol_dram_corr=0, max_b=638, low_b=2, remapped_corr=14))
        dm_p = self._w("dm_bh.txt", "[ 10.0] NVRM: loading NVIDIA UNIX Open Kernel Module\n")

        res = mr.run_mem_e2e(bdf="0000:01:00.0", mock_log=log_p, mock_nsmi=nsmi_p, mock_dmesg=dm_p)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
        self.assertEqual(res["ifttt"]["severity"], "yellow")
        self.assertIn("low=2/none=0", res["ifttt"]["headline"])
        self.assertIn("check HBM clock and cooling", res["ifttt"]["headline"])
        self.assertFalse(res["device_health"]["zero_sbe_clean"])
        self.assertTrue(any("bank headroom degraded" in w for w in res["device_health"]["warnings"]))



class TestB132U2ModuleBlacklistAndU3PermanentRirMem(unittest.TestCase):
    """Tests for U2 (module_blacklist= and modprobe --show-depends) and U3 (10 GB permanent RIR DSOV=0) in mem_runner and HBM [R]."""

    def test_mem_kernel_module_blacklist_cmdline_semantics(self):
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nvidia"), ["nvidia"])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nvidia_uvm"), ["nvidia_uvm"])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nvidia module_blacklist=nouveau"), [])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nouveau module_blacklist=nvidia_uvm"), ["nvidia_uvm"])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nvidia module_blacklist="), [])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nvidiafb,nvidia_drm,nvidia_modeset,nouveau"), [])
        self.assertEqual(mr.kernel_module_blacklist_blocks("module_blacklist=nouveau -- module_blacklist=nvidia"), [])

    def _run_mem_wrapper_custom(
        self,
        td: Path,
        *,
        did: str = "0x20c2",
        regs: dict[int, int] | None = None,
        bar0_size: int = 0x1000000,
        row_map: dict[int, int] | None = None,
        flaky_row0: bool = False,
        start_responder: bool = False,
        drv_dir_mode: str = "staged",
        cmdline: str = "quiet modprobe.blacklist=nvidia,nvidia_uvm,nouveau",
        modprobe_script: str | None = None,
    ):
        import mmap as _mmap
        import struct as _struct
        import threading as _threading

        bdf = "0000:01:00.0"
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
        with open(res0, "wb") as fh:
            fh.truncate(bar0_size)
            for off, val in (regs if regs is not None else {0x820084: 1, 0x820040: 0}).items():
                if off + 4 <= bar0_size:
                    fh.seek(off)
                    fh.write(_struct.pack("<I", val & 0xFFFFFFFF))

        staged_dir = td / "mods"
        staged_dir.mkdir()
        (staged_dir / "nvidia.ko").write_bytes(b"ELF")
        (staged_dir / "nvidia-uvm.ko").write_bytes(b"ELF")
        drv_arg = "system" if drv_dir_mode == "system" else str(staged_dir)

        mt_bin = td / "fake_memtest"
        mt_bin.write_text("#!/bin/bash\necho 'Standard 5-minute test PASSed!'\nexit 0\n", encoding="utf-8")
        os.chmod(mt_bin, 0o755)

        state_dir = td / "state"
        state_dir.mkdir()
        mods_file = state_dir / "modules"
        mods_file.write_text("", encoding="utf-8")
        cmdline_file = state_dir / "cmdline"
        cmdline_file.write_text(cmdline + "\n", encoding="utf-8")
        taint_file = state_dir / "taint.boot_id"
        events_file = state_dir / "events.log"
        events_file.write_text("", encoding="utf-8")

        fake_bin = td / "bin"
        fake_bin.mkdir()
        def _wexec(p: Path, txt: str):
            p.write_text(txt, encoding="utf-8")
            os.chmod(p, 0o755)

        _wexec(fake_bin / "dmesg", "#!/bin/bash\necho '[1.0] kernel: clean'\n")
        _wexec(fake_bin / "sleep", "#!/bin/bash\nexit 0\n")
        _wexec(fake_bin / "nvidia-smi", "#!/bin/bash\necho 'GPU 00000000:01:00.0'\nexit 0\n")
        _wexec(fake_bin / "mknod", "#!/bin/bash\nexit 0\n")
        _wexec(
            fake_bin / "insmod",
            "#!/bin/bash\n"
            "echo \"insmod $*\" >> \"$MOCK_EVENTS\"\n"
            "base=$(basename \"$1\")\n"
            "if [ \"$base\" = \"nvidia.ko\" ]; then\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$base\" = \"nvidia-uvm.ko\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n",
        )
        _wexec(
            fake_bin / "rmmod",
            "#!/bin/bash\n"
            "echo \"rmmod $*\" >> \"$MOCK_EVENTS\"\n"
            "grep -vxE \"^$1 .*\" \"$MOCK_MODS\" > \"$MOCK_MODS.tmp\" || true\n"
            "mv \"$MOCK_MODS.tmp\" \"$MOCK_MODS\"\n"
            "if [ \"$1\" = \"nvidia\" ]; then\n"
            "  rm -f \"$CIMP_MEM_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\" \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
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
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        _wexec(fake_bin / "modprobe", modprobe_script or default_mp)

        wrap_p = td / "mem_wrap.sh"
        wrap_p.write_text(mr.TEMP_DRIVER_MEM_WRAPPER_SH, encoding="utf-8")
        os.chmod(wrap_p, 0o700)
        dummy_pty = (
            "import json, sys\n"
            "open(sys.argv[3], 'w').write('Standard 5-minute test PASSed!\n')\n"
            "open(sys.argv[4], 'w').write(json.dumps({'returncode': 0, 'passed_banner_seen': True}))\n"
        )
        pty_b64 = base64.b64encode(dummy_pty.encode("utf-8")).decode("ascii")

        env = dict(os.environ)
        env.update({
            "PATH": "%s:%s" % (fake_bin, env.get("PATH", "/usr/bin:/bin")),
            "CIMP_MEM_SYSFS_PCI": str(sysfs),
            "CIMP_MEM_PROC_MODULES": str(mods_file),
            "CIMP_MEM_PROC_CMDLINE": str(cmdline_file),
            "CIMP_TEMP_DRIVER_TAINT_FILE": str(taint_file),
            "VFI_BURN_LOCK": str(state_dir / "burn.lock"),
            "VFI_PICO_LOCK": str(state_dir / "pico.lock"),
            "MOCK_EVENTS": str(events_file),
            "MOCK_MODS": str(mods_file),
            "MOCK_BDF": bdf,
        })

        stop_ev = _threading.Event()
        th = None
        if start_responder:
            rows = dict(row_map or {})
            r0_cnt = [0]
            def _resp():
                fd = os.open(str(res0), os.O_RDWR)
                try:
                    mm = _mmap.mmap(fd, bar0_size, _mmap.MAP_SHARED, _mmap.PROT_READ | _mmap.PROT_WRITE)
                    try:
                        while not stop_ev.is_set():
                            fc = _struct.unpack_from("<I", mm, 0x820000)[0]
                            if (fc & 3) == 1:
                                row = _struct.unpack_from("<I", mm, 0x820004)[0]
                                val = rows.get(row, 0)
                                if flaky_row0 and row == 0:
                                    r0_cnt[0] += 1
                                    if r0_cnt[0] > 1:
                                        val ^= 0x100
                                _struct.pack_into("<I", mm, 0x820008, val & 0xFFFFFFFF)
                                _struct.pack_into("<I", mm, 0x820000, (4 << 16))
                            time.sleep(0.0005)
                    finally:
                        mm.close()
                finally:
                    os.close(fd)
            th = _threading.Thread(target=_resp, daemon=True)
            th.start()

        try:
            proc = subprocess.run(
                ["bash", str(wrap_p), bdf, drv_arg, "", str(mt_bin), "5", "1", "0", "", pty_b64],
                env=env, capture_output=True, text=True, timeout=30,
            )
        finally:
            stop_ev.set()
            if th is not None:
                th.join(timeout=2)

        run_obj = mr._extract_sentinel_json(proc.stdout, mr.RUN_SENTINEL)
        rest_obj = mr._extract_sentinel_json(proc.stdout, mr.RESTORE_SENTINEL)
        return proc, {
            "run": run_obj,
            "restore": rest_obj,
            "events": events_file.read_text(encoding="utf-8"),
            "taint_exists": taint_file.exists(),
            "bound": os.path.basename(os.readlink(dev / "driver")) if os.path.islink(dev / "driver") else "",
            "override": (dev / "driver_override").read_text(encoding="utf-8").strip(),
            "unbind_written": (sysfs / "drivers" / "pci-stub" / "unbind").read_text(encoding="utf-8"),
            "res0": res0,
        }

    def test_u2_mem_wrapper_module_blacklist_refuses_cleanly_system_and_staged(self):
        for drv_mode in ("system", "staged"):
            for cmdline, expect_mod in (
                ("quiet module_blacklist=nvidia,nouveau", "nvidia"),
                ("quiet module_blacklist=nvidia_uvm", "nvidia_uvm"),
                ("module_blacklist=nouveau module_blacklist=nvidia", "nvidia"),
            ):
                with self.subTest(drv_mode=drv_mode, cmdline=cmdline):
                    with tempfile.TemporaryDirectory() as td:
                        proc, info = self._run_mem_wrapper_custom(Path(td), drv_dir_mode=drv_mode, cmdline=cmdline)
                        self.assertNotEqual(proc.returncode, 0)
                        errs = " ".join((info["run"] or {}).get("errors") or [])
                        self.assertIn("module_blacklist=", errs)
                        self.assertIn("modprobe.blacklist=", errs)
                        self.assertIn(expect_mod, errs)
                        self.assertFalse(info["taint_exists"])
                        self.assertEqual(info["bound"], "pci-stub")
                        self.assertEqual(info["override"], "pci-stub")
                        self.assertEqual(info["unbind_written"], "")
                        self.assertNotIn("insmod", info["events"])
                        self.assertNotIn("modprobe nvidia", info["events"])

        # Last option wins and similar names / modeset-only / drm-only do NOT refuse
        for drv_mode in ("system", "staged"):
            for cmdline in (
                "module_blacklist=nvidia,nvidia_uvm module_blacklist=nouveau",
                "module_blacklist=nvidiafb,nvidia_drm,nvidia_modeset,nouveau",
            ):
                with self.subTest(allow_drv=drv_mode, cmdline=cmdline):
                    with tempfile.TemporaryDirectory() as td:
                        proc, info = self._run_mem_wrapper_custom(Path(td), drv_dir_mode=drv_mode, cmdline=cmdline)
                        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                        self.assertTrue((info["run"] or {}).get("ok"))
                        self.assertTrue((info["restore"] or {}).get("ok"))

    def test_u2_mem_wrapper_install_false_true_and_custom_hook(self):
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
            "    echo \"insmod /lib/modules/6.8/updates/${mod}.ko\"; exit 0\n"
            "  else\n"
            "    echo \"insmod /lib/modules/6.8/updates/${mod}.ko\"; exit 0\n"
            "  fi\n"
            "fi\n"
            "if [ \"$mod\" = \"pci-stub\" ]; then\n"
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  [ \"$ign\" = \"1\" ] || exit 1\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  [ \"$ign\" = \"1\" ] || exit 1\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_mem_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_false_true)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("modprobe --ignore-install nvidia\n", info["events"])
            self.assertIn("modprobe --ignore-install nvidia_uvm\n", info["events"])

        # Custom install line left alone (no --ignore-install)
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
            "  ln -sfn ../../drivers/pci-stub \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia\" ]; then\n"
            "  [ \"$ign\" = \"0\" ] || exit 99\n"
            "  echo 'nvidia 1000 0' >> \"$MOCK_MODS\"\n"
            "  rm -f \"$CIMP_MEM_SYSFS_PCI/drivers/pci-stub/$MOCK_BDF\"\n"
            "  ln -sfn ../../drivers/nvidia \"$CIMP_MEM_SYSFS_PCI/devices/$MOCK_BDF/driver\"\n"
            "  : > \"$CIMP_MEM_SYSFS_PCI/drivers/nvidia/$MOCK_BDF\"\n"
            "elif [ \"$mod\" = \"nvidia_uvm\" ]; then\n"
            "  echo 'nvidia_uvm 1000 0' >> \"$MOCK_MODS\"\n"
            "fi\nexit 0\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, info = self._run_mem_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_custom)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("modprobe nvidia\n", info["events"])
            self.assertNotIn("modprobe --ignore-install nvidia\n", info["events"])

        # install nvidia /bin/false when nvidia.ko is NOT installed -> refuses BEFORE unbind/override/taint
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
            proc, info = self._run_mem_wrapper_custom(Path(td), drv_dir_mode="system", modprobe_script=mp_false_missing)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(info["taint_exists"])
            self.assertEqual(info["bound"], "pci-stub")
            self.assertEqual(info["override"], "pci-stub")
            self.assertEqual(info["unbind_written"], "")

    def test_u2_mem_nontemp_driver_and_tui_hbm_r_early_refusal(self):
        # 1. Non-temp-driver SSH_MEM_RUNNER_PY with no nvidia loaded + module_blacklist= explains why
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            mt_bin = tdp / "mt"
            mt_bin.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            os.chmod(mt_bin, 0o755)
            mods_f = tdp / "modules"
            mods_f.write_text("", encoding="utf-8")
            cmd_f = tdp / "cmdline"
            cmd_f.write_text("quiet module_blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
            runner_p = tdp / "ssh_runner.py"
            runner_p.write_text(mr.SSH_MEM_RUNNER_PY, encoding="utf-8")
            env = dict(
                os.environ,
                VFI_BURN_LOCK=str(tdp / "burn.lock"),
                VFI_PICO_LOCK=str(tdp / "pico.lock"),
                CIMP_MEM_PROC_MODULES=str(mods_f),
                CIMP_MEM_PROC_CMDLINE=str(cmd_f),
            )
            p = subprocess.run(
                [sys.executable, str(runner_p), "0000:01:00.0", str(mt_bin), "5", "1", "", base64.b64encode(b"").decode()],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(p.returncode, 0)
            obj = mr._extract_sentinel_json(p.stdout, mr.RUN_SENTINEL)
            self.assertIsNotNone(obj)
            errs = " ".join(obj.get("errors") or [])
            self.assertIn("module_blacklist=", errs)
            self.assertIn("modprobe.blacklist=", errs)

        # 2. HBM overlay [R] refuses early BEFORE asking for TEMP DRIVER on module_blacklist= or held 8 GB DSOV=0,
        #    and prompts TEMP DRIVER with permanent RIR wording on unlocked 10 GB 0x20f1
        import cimp_media as _cm_mod
        with tempfile.TemporaryDirectory() as td:
            # 1b. Non-temp-driver local run_mem_e2e with no nvidia loaded + module_blacklist= explains why
            mt_loc = Path(td) / "mt_local"
            mt_loc.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            os.chmod(mt_loc, 0o755)
            mods_loc = Path(td) / "mods_loc"
            mods_loc.write_text("", encoding="utf-8")
            cmd_loc = Path(td) / "cmd_loc"
            cmd_loc.write_text("quiet module_blacklist=nvidia,nvidia_uvm\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {
                "CIMP_MEM_PROC_MODULES": str(mods_loc),
                "CIMP_MEM_PROC_CMDLINE": str(cmd_loc),
                "VFI_BURN_LOCK": str(Path(td) / "burn_loc.lock"),
                "VFI_PICO_LOCK": str(Path(td) / "pico_loc.lock"),
            }):
                with self.assertRaises(RuntimeError) as ctx_loc:
                    mr.run_mem_e2e(local=True, memtest_bin=str(mt_loc), allow_unpinned=True, duration=5.0)
            self.assertIn("module_blacklist=", str(ctx_loc.exception))
            self.assertIn("modprobe.blacklist=", str(ctx_loc.exception))

            st = mock.MagicMock()
            st.quit = False
            st.tty_terminated = False
            st._tty_terminated = False
            st._terminated_signal = False
            st._was_tty = False
            st.cimp = mock.MagicMock()
            st.profile = "default"
            st.eff = {"bench_host": "bench.invalid", "card": "c10g"}
            st.cards = {}
            st.card_cfg = {"bdf": "0000:01:00.0"}
            st.card_label = "c10g"
            st.info = {}
            st.hbm_error = ""

            def _press_r(ds_obj, extra_answers=()):
                prompts = []
                answers = iter(["bench"] + list(extra_answers) + [""])
                def _fp(scr, prompt, default="", title="", explain=None, **kw):
                    prompts.append((title, prompt, list(explain or [])))
                    return next(answers, "")
                st.hbm_run_memtest.reset_mock()
                scr = _StubScreen(keys=[ord("r"), 27])
                col = {"hdr": 0, "dim": 0, "cyan": 0, "red": 0, "green": 0, "yellow": 0, "bar": 0, "title": 0, "warn": 0, "ok": 0}
                with mock.patch.object(ui, "_draw_hbm_overlay"),                      mock.patch.object(ui, "_call_prompt", side_effect=_fp),                      mock.patch.object(_cm_mod, "probe_target_driver_state", return_value=ds_obj):
                    ui._run_hbm_overlay(scr, st, col)
                return prompts

            # 2a. module_blacklist= -> refused early, NO TEMP DRIVER prompt, hbm_run_memtest NOT called
            pr_bl = _press_r({
                "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20f1", "bound_driver": "pci-stub",
                "nvidia_loaded": False, "dsov": 0, "en_sw": 0, "dsov_permanent_rir": True,
                "system_nvidia_available": True, "cmdline_module_blacklist": ["nvidia"],
                "cmdline_blacklist_error": _cm_mod.format_module_blacklist_error(["nvidia"], temp_driver=True),
            })
            self.assertFalse(any("TEMP DRIVER" in p for _, p, _ in pr_bl), pr_bl)
            self.assertTrue(any("module_blacklist=" in t for t, _, _ in pr_bl), pr_bl)
            self.assertEqual(st.hbm_run_memtest.call_count, 0)

            # 2b. Held 8 GB 0x20c2 DSOV=0 -> refused early, NO TEMP DRIVER prompt
            pr_8g = _press_r({
                "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20c2", "bound_driver": "pci-stub",
                "nvidia_loaded": False, "dsov": 0, "en_sw": 0, "dsov_permanent_rir": False,
                "system_nvidia_available": True, "cmdline_module_blacklist": [],
            })
            self.assertFalse(any("TEMP DRIVER" in p for _, p, _ in pr_8g), pr_8g)
            self.assertTrue(any("8 GB" in " ".join(ex) for _, _, ex in pr_8g), pr_8g)
            self.assertEqual(st.hbm_run_memtest.call_count, 0)

            # 2c. Unlocked 10 GB 0x20f1 permanent RIR -> prompts TEMP DRIVER with RIR wording; Esc/empty cancels safely
            pr_10g = _press_r({
                "ok": True, "bdf": "0000:01:00.0", "pci_did": "0x20f1", "bound_driver": "pci-stub",
                "nvidia_loaded": False, "dsov": 0, "en_sw": 0, "dsov_permanent_rir": True,
                "system_nvidia_available": True, "cmdline_module_blacklist": [],
            }, extra_answers=[""])
            self.assertTrue(any("TEMP DRIVER" in p and "RIR" in p for _, p, _ in pr_10g), pr_10g)
            self.assertEqual(st.hbm_run_memtest.call_count, 0)

    def test_u3_mem_wrapper_permanent_rir_accept_and_fail_closed_matrix(self):
        # 1. Unlocked 10 GB 0x20f1 and 0x2082 with proven permanent RIR (row0/1 bit 5=0) -> ACCEPTED
        for did_10g in ("0x20f1", "0x2082"):
            with self.subTest(unlocked_10g=did_10g):
                with tempfile.TemporaryDirectory() as td:
                    regs = {
                        0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0,
                        0x820000: (4 << 16), 0x8204D8: int(did_10g, 16),
                    }
                    proc, info = self._run_mem_wrapper_custom(
                        Path(td), did=did_10g, regs=regs,
                        row_map={0: 0x53557C1D, 1: 0x53557C1D}, start_responder=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertTrue((info["run"] or {}).get("ok"))
                    self.assertTrue((info["restore"] or {}).get("ok"))

        # 2. Held 8 GB dies (0x20c2, 0x20b5) with DSOV=0 -> ALWAYS REFUSED even with row0/1 bit 5=0
        for did_8g in ("0x20c2", "0x20b5"):
            with self.subTest(held_8g=did_8g):
                with tempfile.TemporaryDirectory() as td:
                    regs = {
                        0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0,
                        0x820000: (4 << 16), 0x8204D8: int(did_8g, 16),
                    }
                    proc, info = self._run_mem_wrapper_custom(
                        Path(td), did=did_8g, regs=regs,
                        row_map={0: 0x53557C1D, 1: 0x53557C1D}, start_responder=True,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["run"] or {}).get("errors") or [])
                    self.assertIn("8 GB", errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")

        # 3. Refusal matrix on 0x20f1: no RIR record, partial RIR, EN_SW=1, bad CRC, DEBUGCTRL!=0, busy/timeout, poisoned, unstable, short BAR0
        bad_cases = [
            ("no_rir_record", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C3D, 1: 0x53557C3D}, True, False, 0x1000000),
            ("only_row0_cleared", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C3D}, True, False, 0x1000000),
            ("en_sw_1", {0x820084: 0, 0x820040: 1, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, 0x1000000),
            ("bad_crc", {0x820084: 0, 0x820040: 0, 0x820070: 0x00, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, 0x1000000),
            ("debugctrl_nonzero", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 2, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, False, 0x1000000),
            ("fusectrl_busy", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (1 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, False, False, 0x1000000),
            ("row_zero", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0, 1: 0x53557C1D}, True, False, 0x1000000),
            ("row_all_ones", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0xFFFFFFFF, 1: 0xFFFFFFFF}, True, False, 0x1000000),
            ("unstable_readback", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {0: 0x53557C1D, 1: 0x53557C1D}, True, True, 0x1000000),
            ("timeout_no_responder", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (4 << 16), 0x8204D8: 0x20F1}, {}, False, False, 0x1000000),
            ("short_bar0", {0x820084: 0, 0x820040: 0}, {}, False, False, 0x820100),
        ]
        for label, regs, rmap, resp, flaky, bsz in bad_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_mem_wrapper_custom(
                        Path(td), did="0x20f1", regs=regs, bar0_size=bsz,
                        row_map=rmap, start_responder=resp, flaky_row0=flaky,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{label} unexpectedly passed")
                    self.assertFalse(info["taint_exists"], f"{label} must not write taint")
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")

        # 4. DSOV=1 with EN_SW=1 must be refused on both 8 GB (0x20c2) and 10 GB (0x20f1) with zero mutations
        for did_ensw in ("0x20c2", "0x20f1"):
            with self.subTest(dsov1_ensw1=did_ensw):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_mem_wrapper_custom(
                        Path(td), did=did_ensw, regs={0x820084: 1, 0x820040: 1},
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["run"] or {}).get("errors") or [])
                    self.assertIn("EN_SW=0x1", errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["override"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")
                    self.assertNotIn("modprobe nvidia", info["events"])
                    self.assertNotIn("insmod", info["events"])

        # 5. FUSECTRL not idle, bad CRC_STATUS, and nonzero DEBUGCTRL refuse with ZERO writes to 0x820000 or 0x820004
        import struct as _st_check
        for lbl, init_regs, want_err in (
            ("fusectrl_not_idle_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 0, 0x820000: (1 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "FUSECTRL"),
            ("bad_crc_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x00, 0x820060: 0, 0x820000: (4 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "CRC_STATUS"),
            ("debugctrl_nonzero_no_write", {0x820084: 0, 0x820040: 0, 0x820070: 0x55, 0x820060: 2, 0x820000: (4 << 16), 0x820004: 0x42, 0x8204D8: 0x20F1}, "DEBUGCTRL"),
        ):
            with self.subTest(no_write_case=lbl):
                with tempfile.TemporaryDirectory() as td:
                    proc, info = self._run_mem_wrapper_custom(
                        Path(td), did="0x20f1", regs=init_regs, start_responder=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    errs = " ".join((info["run"] or {}).get("errors") or [])
                    self.assertIn(want_err, errs)
                    self.assertFalse(info["taint_exists"])
                    self.assertEqual(info["bound"], "pci-stub")
                    self.assertEqual(info["override"], "pci-stub")
                    self.assertEqual(info["unbind_written"], "")
                    with open(info["res0"], "rb") as fh:
                        fh.seek(0x820000)
                        got_fc = _st_check.unpack("<I", fh.read(4))[0]
                        got_fa = _st_check.unpack("<I", fh.read(4))[0]
                    self.assertEqual(got_fc, init_regs[0x820000], "0x820000 FUSECTRL must not be written")
                    self.assertEqual(got_fa, init_regs[0x820004], "0x820004 FUSEADDR must not be written")

if __name__ == "__main__":
    unittest.main()

class TestLiveBenchAutoWiring(unittest.TestCase):
    def test_snapshot_bdf_auto_driver_auto_bin_and_bench_env(self):
        from pathlib import Path
        import unittest.mock
        import cimp_mem as cmem
        with tempfile.TemporaryDirectory() as td:
            snap_p = Path(td) / "a9-cold.json"
            rows = ["0x00000000"] * 16
            rows[8] = "0x11223344"
            snap_p.write_text(json.dumps({
                "bdf": "0000:01:00.0",
                "rows": rows,
                "regs": {"FBP_DISABLE": "0x840", "FBP_DEFECTIVE": "0x840"},
            }), encoding="utf-8")

            captured = {}
            def fake_run(cmd, **kwargs):
                captured["cmd"] = cmd
                captured["env"] = kwargs.get("env")
                class P:
                    returncode = 0
                    stdout = (
                        mr.RUN_SENTINEL + json.dumps({
                            "ok": True,
                            "memtest_log": (
                                "0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
                                "Standard 5-minute test of 0: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
                                "Standard 5-minute test PASSed!\n"
                            ),
                            "nvidia_smi_pre": "",
                            "nvidia_smi_post": (
                                "GPU 00000000:01:00.0\n"
                                "    GPU UUID                              : GPU-aaaaaaaa-1111-2222-3333-444444444444\n"
                                "    ECC Mode\n"
                                "        Current                           : Enabled\n"
                                "    Remapped Rows\n"
                                "        Correctable Error                 : 1\n"
                                "        Uncorrectable Error               : 0\n"
                                "        Pending                           : No\n"
                                "        Remapping Failure Occurred        : No\n"
                            ),
                            "dmesg_delta": "",
                            "dmesg_capture_complete": True,
                            "meta": {"returncode": 0, "pty_helper_ok": True, "pty_helper_returncode": 0},
                        }) + "\n"
                        + mr.RESTORE_SENTINEL + json.dumps({
                            "ok": True, "bdf": "0000:01:00.0", "orig_driver": "pci-stub",
                            "restored_driver": "pci-stub", "nvidia_still_loaded": False, "error": "",
                        }) + "\n"
                    )
                    stderr = ""
                return P()

            class FakeCimp:
                def resolve(self, profile):
                    return (
                        {"bench_host": "192.0.2.122", "card": "a9"},
                        {},
                        {"a9": {"plan_local": td, "die_dump": "a9-cold.json"}},
                    )
                def bench_env(self, profile, eff, cards):
                    return (None, {"PATH": "/tmp/fakebin:/usr/bin"}, ["-o", "BatchMode=yes"])

            eff, card_cfg, ssh_cmd, ssh_env = cmem._resolve_profile_card(FakeCimp(), "card8", "a9")
            self.assertEqual(ssh_cmd, ["ssh", "-o", "BatchMode=yes", "cimp-bench"])
            self.assertEqual(ssh_env["PATH"], "/tmp/fakebin:/usr/bin")
            self.assertEqual(cmem._resolve_card_snapshot_path(card_cfg), str(snap_p))

            with unittest.mock.patch.object(mr.subprocess, "run", side_effect=fake_run):
                res = mr.run_mem_e2e(
                    card_label="a9",
                    bdf="",
                    temp_driver=True,
                    snapshot=str(snap_p),
                    ssh_cmd=ssh_cmd,
                    ssh_env=ssh_env,
                )
            self.assertTrue(res["ok"])
            self.assertEqual(captured["cmd"][:4], ["ssh", "-o", "BatchMode=yes", "cimp-bench"])
            self.assertEqual(captured["env"]["PATH"], "/tmp/fakebin:/usr/bin")
            self.assertIn("0000:01:00.0", captured["cmd"][4])
            self.assertIn(" auto ", captured["cmd"][4])
            self.assertEqual(res["ifttt"]["code"], "VERIFIED_CLEAN_80GB")

    def test_real_memtest_vulkan_no_any_errors_pass_and_exit_72_and_live_stream(self):
        """Real memtest_vulkan v0.5.0 prints 'memtest_vulkan: no any errors, testing PASSed.' and
        returns 72 (0x48 = USE_GRACEFUL_HANDLER) on post-pass Ctrl+C; parser MUST return CLEAN
        (never NO_ADDRESSES_PARSED), is_expected_memtest_exit MUST accept 72/88 after pass banner
        while still rejecting 64/71/72-without-pass, and _run_remote_subprocess streams stderr live."""
        real_log = (
            "https://github.com/GpuZelenograd/memtest_vulkan v0.5.0 by GpuZelenograd\n"
            "To finish testing use Ctrl+C\n\n"
            "1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20B5   80GB NVIDIA A100 80GB PCIe\n"
            "   2029 iteration. Passed 30.0559 seconds  written:16425.0GB1334.6GB/sec        checked:17246.2GB 971.7GB/sec\n"
            "Standard 5-minute test PASSed! Just press Ctrl+C unless you plan long test run.\n"
            "Extended endless test started; testing more than 2 hours is usually unneeded\n"
            "use Ctrl+C to stop it when you decide it's enough\n"
            "^C\n"
            "memtest_vulkan: no any errors, testing PASSed.\n"
        )
        parsed = bp.parse_log_lines(real_log.splitlines())
        rep = bp.analyze(parsed, vram_gib=80.0)
        self.assertEqual(rep["verdict"], "CLEAN")
        self.assertTrue(rep["pass_evidence"])
        self.assertEqual(rep["event_count"], 0)
        self.assertEqual(rep["max_iteration"], 2029)

        self.assertTrue(mr.is_expected_memtest_exit(72, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertTrue(mr.is_expected_memtest_exit(88, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(72, passed_banner_seen=False, termination_stage="ctrl_c", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(72, passed_banner_seen=True, termination_stage="natural", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(64, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))
        self.assertFalse(mr.is_expected_memtest_exit(71, passed_banner_seen=True, termination_stage="ctrl_c", event_count=0))

        streamed = []
        p = mr._run_remote_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('iter 1\\n'); sys.stderr.flush(); print('OUT_OK')"],
            env=None,
            timeout=10,
            stream_cb=streamed.append,
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "OUT_OK")
        self.assertIn("iter 1", "".join(streamed))
