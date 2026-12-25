#!/usr/bin/env python3
"""Regression tests for H12SSL-NT / fresh-bench field fixes and unified A100 helpers."""
from __future__ import annotations

import builtins
import fcntl
import json
import shutil
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools" / "cimp"))
sys.path.insert(0, str(REPO / "tests"))

import cimp_a100 as ca  # noqa: E402
import cimp_pico as cpico  # noqa: E402
import cimp_plan as cp  # noqa: E402
from test_red_a100 import _make_post_green_ext_synth_snap, _make_synthetic_ifr  # noqa: E402


class TestH12sslBenchFixes(unittest.TestCase):
    def test_read_bmc_lan_mac_rc1_and_strict_validation(self) -> None:
        """ipmitool 1.8.19 on H12SSL-NT prints a valid MAC then exits rc=1; reject zero, multicast, ambiguous, and stderr-only MACs."""
        eff = {
            "ipmi_host": "198.51.100.20",
            "ipmi_user": "ADMIN",
            "ipmi_passfile": "/tmp/fake.pw",
            "ipmi_opts": "-I lanplus",
        }
        h12ssl_stdout = (
            "Set in Progress         : Set Complete\n"
            "IP Address Source       : Static Address\n"
            "IP Address              : 198.51.100.20\n"
            "MAC Address             : 00:00:5e:00:53:12\n"
            "Subnet Mask             : 255.255.255.0\n"
        )
        h12ssl_stderr = "Get LAN Parameter 'Gratituous ARP Intrvl' command failed: Parameter not supported\n"
        with mock.patch.object(
            cp.subprocess, "run",
            return_value=subprocess.CompletedProcess(["ipmitool"], 1, h12ssl_stdout, h12ssl_stderr),
        ):
            mac, err = cp.read_bmc_lan_mac(eff)
        self.assertEqual(mac, "00:00:5e:00:53:12")
        self.assertEqual(err, "")

        # Real ipmitool failure (rc=1 with no MAC on stdout) MUST report rc=1
        with mock.patch.object(
            cp.subprocess, "run",
            return_value=subprocess.CompletedProcess(["ipmitool"], 1, "", "Unable to establish IPMI v2 / RMCP+ session\n"),
        ):
            mac2, err2 = cp.read_bmc_lan_mac(eff)
        self.assertEqual(mac2, "")
        self.assertIn("rc=1", err2)

        # Zero MAC, broadcast, multicast, ambiguous two-MAC, and stderr-only MAC MUST ALL be refused
        bad_cases = [
            ("zero_mac", 1, "MAC Address             : 00:00:00:00:00:00\n", ""),
            ("broadcast_mac", 1, "MAC Address             : ff:ff:ff:ff:ff:ff\n", ""),
            ("multicast_mac", 0, "MAC Address             : 01:00:5e:11:22:33\n", ""),
            ("two_macs", 1, "MAC Address : 00:00:5e:00:53:12\nMAC Address : 00:00:5e:00:53:65\n", ""),
            ("stderr_only", 1, "", "MAC Address             : 00:00:5e:00:53:12\n"),
        ]
        for label, rc_in, out_s, err_s in bad_cases:
            with mock.patch.object(
                cp.subprocess, "run",
                return_value=subprocess.CompletedProcess(["ipmitool"], rc_in, out_s, err_s),
            ):
                got_mac, got_err = cp.read_bmc_lan_mac(eff)
            self.assertEqual(got_mac, "", f"{label}: invalid MAC must be rejected, got {got_mac!r}")
            self.assertTrue(got_err, f"{label}: error message expected")

    def test_pico_setup_host_setuptools_only_conditional_and_bsp_fallback(self) -> None:
        """setup-host checks setuptools (not wheel), skips pip when present, falls back to --break-system-packages, and uses 180s timeout."""
        ran_scripts: list[tuple[str, float]] = []

        class _FakeCtx:
            local = False
            bench_py = "/opt/vfi/venv/bin/python"
            host_label = "bench"

            def stage_file(self, src, dst, expected_sha256=""):
                pass

            def run_sh(self, sh, timeout=30.0):
                ran_scripts.append((sh, float(timeout)))
                return subprocess.CompletedProcess(["sh"], 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            up_dir = Path(td) / "upstream"
            (up_dir / "host").mkdir(parents=True)
            (up_dir / "host" / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(up_dir)], check=True)
            subprocess.run(["git", "-C", str(up_dir), "-c", "user.name=t", "-c", "user.email=t@t", "add", "."], check=True)
            subprocess.run(["git", "-C", str(up_dir), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"], check=True)
            head_sha = subprocess.check_output(["git", "-C", str(up_dir), "rev-parse", "HEAD"], text=True).strip()
            orig_sub = cpico.subprocess.run

            def _sub_skip_am(cmd, *a, **k):
                if isinstance(cmd, list) and "am" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return orig_sub(cmd, *a, **k)

            with mock.patch.object(cpico, "UPSTREAM_COMMIT", head_sha), \
                 mock.patch.object(cpico, "compute_patch_series_sha256", return_value=("0" * 64, [])), \
                 mock.patch.object(cpico.subprocess, "run", side_effect=_sub_skip_am), \
                 mock.patch.object(cpico, "probe_target", return_value={
                     "ga100vfi": {"installed": True, "has_poison_guard": True, "has_aligned_wr32": True, "detail": "ok"}
                 }):
                res = cpico.setup_host_package(_FakeCtx(), upstream_dir=str(up_dir), log_fn=lambda _m: None)
            self.assertTrue(res["installed"])
            install_runs = [(s, t) for s, t in ran_scripts if "--no-build-isolation" in s]
            self.assertEqual(len(install_runs), 1)
            sh_txt, timeout_s = install_runs[0]
            self.assertGreaterEqual(timeout_s, 180.0, "timeout must be >= 180s for setuptools install")
            self.assertIn('find_spec("setuptools")', sh_txt)
            self.assertIn('find_spec("setuptools.command.bdist_wheel")', sh_txt)
            self.assertIn('find_spec("wheel")', sh_txt)
            self.assertIn("pip install -q setuptools wheel", sh_txt)
            self.assertIn("--break-system-packages setuptools wheel", sh_txt)
            self.assertLess(sh_txt.index('find_spec("setuptools")'), sh_txt.index("--no-build-isolation"))

            # Actually EXECUTE the generated shell snippet with a stubbed python to verify:
            # (a) offline bench where `import setuptools` succeeds NEVER runs pip install setuptools
            # (b) PEP-668 bench where normal pip install fails falls back to `--break-system-packages setuptools`
            fake_tar = Path(td) / "host.tar.gz"
            (Path(td) / "host").mkdir(exist_ok=True)
            (Path(td) / "host" / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")
            subprocess.run(["tar", "-czf", str(fake_tar), "-C", td, "host"], check=True)
            import re as _re
            for mode in ("offline_has_setuptools", "pep668_needs_bsp", "pep668_ga100vfi_bsp"):
                log_f = Path(td) / f"py_{mode}.log"
                fake_py = Path(td) / f"py_{mode}.sh"
                if mode == "pep668_ga100vfi_bsp":
                    body = (
                        "#!/bin/sh\n"
                        f"echo \"$*\" >> {shlex.quote(str(log_f))}\n"
                        'if [ "$1" = "-c" ]; then exit 0; fi\n'
                        'case "$*" in\n'
                        '  *"--break-system-packages --no-build-isolation"*) exit 0 ;;\n'
                        '  *"--no-build-isolation"*) exit 1 ;;\n'
                        "esac\n"
                        "exit 0\n"
                    )
                else:
                    body = (
                        "#!/bin/sh\n"
                        f"echo \"$*\" >> {shlex.quote(str(log_f))}\n"
                        'if [ "$1" = "-c" ]; then\n'
                        + ("  exit 0\n" if mode == "offline_has_setuptools" else "  exit 1\n")
                        + "fi\n"
                        'case "$*" in\n'
                        '  *"pip install -q setuptools"*) exit 1 ;;\n'
                        '  *"--break-system-packages setuptools"*) exit 0 ;;\n'
                        '  *"--no-build-isolation"*) exit 0 ;;\n'
                        "esac\n"
                        "exit 0\n"
                    )
                fake_py.write_text(body, encoding="utf-8")
                fake_py.chmod(0o755)
                mode_runs: list[str] = []
                class _ModeCtx:
                    local = False
                    bench_py = str(fake_py)
                    host_label = "bench"
                    def stage_file(self, src, dst, expected_sha256=""): pass
                    def run_sh(self, sh, timeout=30.0):
                        if "--no-build-isolation" in sh:
                            mode_runs.append(sh)
                        return subprocess.CompletedProcess(["sh"], 0, "", "")
                with mock.patch.object(cpico, "UPSTREAM_COMMIT", head_sha),                      mock.patch.object(cpico, "compute_patch_series_sha256", return_value=("0" * 64, [])),                      mock.patch.object(cpico.subprocess, "run", side_effect=_sub_skip_am),                      mock.patch.object(cpico, "probe_target", return_value={
                         "ga100vfi": {"installed": True, "has_poison_guard": True, "has_aligned_wr32": True, "detail": "ok"}
                     }):
                    cpico.setup_host_package(_ModeCtx(), upstream_dir=str(up_dir), log_fn=lambda _m: None)
                self.assertEqual(len(mode_runs), 1)
                self.assertIn(str(fake_py), mode_runs[0])
                self.assertNotIn("/opt/vfi/venv/bin/python", mode_runs[0])
                test_sh = _re.sub(r"/tmp/cimp-ga100vfi-host-\d+\.tar\.gz", str(fake_tar), mode_runs[0])
                r_exec = subprocess.run(["bash", "-c", test_sh], capture_output=True, text=True)
                self.assertEqual(r_exec.returncode, 0, f"{mode} failed: {r_exec.stderr}")
                lines = log_f.read_text(encoding="utf-8").splitlines()
                if mode == "offline_has_setuptools":
                    self.assertFalse(any("pip install -q setuptools" in ln for ln in lines), f"unconditional pip install on offline bench: {lines}")
                elif mode == "pep668_needs_bsp":
                    self.assertTrue(any("--break-system-packages setuptools" in ln for ln in lines), f"missing --break-system-packages fallback: {lines}")
                else:
                    self.assertTrue(any("--break-system-packages --no-build-isolation" in ln for ln in lines), f"missing ga100vfi --break-system-packages fallback: {lines}")

    def test_remote_backup_and_flash_no_unpinned_helpers_and_stdlib_bar0_die_id_fallback(self) -> None:
        """Verify remote backup and flash never stage unpinned copies of frozen core files into /opt/a100-kit,
        and read_live_die_id_sha256 works standalone on fresh benches via stdlib BAR0."""
        class _FakeCimp:
            @staticmethod
            def bench_env(profile, eff, cards):
                return 1, dict(os.environ), ["-o", "BatchMode=yes"]

            @staticmethod
            def shell_q(s):
                return "'" + str(s) + "'"

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            snap_p = td_p / "c1-cold.json"
            snap_p.write_text(json.dumps(_make_post_green_ext_synth_snap()), encoding="utf-8")
            exp_die = ca.die_id_sha256_from_snapshot(snap_p)
            fake_fl = td_p / "nvflashk"
            fake_nv = td_p / "nvflash"
            fake_rom = td_p / "a100.rom"
            for fp in (fake_fl, fake_nv):
                fp.write_bytes(b"\x7fELF" + bytes(60))
                fp.chmod(0o700)
            fake_rom.write_bytes(b"\x55\xaa" + bytes(1024))
            bdir = td_p / "bk"
            bdir.mkdir()
            (bdir / "c1-stock.rom").write_bytes(b"\x55\xaa" + bytes(ca.MIN_STOCK_ROM_BYTES))
            (bdir / "c1-stock.ifr").write_bytes(_make_synthetic_ifr(include_een=False, include_ecc=False))
            ca.create_backup_manifest(
                bdir, "c1-stock.rom", "c1-stock.ifr",
                card="c1", bdf="0000:0c:00.0", pci_did="0x20c2", die_id_sha256=exp_die,
            )

            # 1. Remote backup & remote flash MUST NOT stage unpinned cardlock.py / vfi_common.py / vfi_snap.py
            staged_remote: list[str] = []
            ssh_cmds: list[str] = []

            def _fake_sub(cmd, **kw):
                if cmd[0] == "scp" and cmd[-1].startswith("cimp-bench:"):
                    staged_remote.append(cmd[-1])
                elif cmd[0] == "scp" and cmd[-2].startswith("cimp-bench:"):
                    src_name = os.path.basename(cmd[-2])
                    dst_p = Path(cmd[-1])
                    if src_name.endswith(".rom"):
                        dst_p.write_bytes((bdir / "c1-stock.rom").read_bytes())
                    elif src_name.endswith(".ifr"):
                        dst_p.write_bytes((bdir / "c1-stock.ifr").read_bytes())
                    elif src_name == "manifest.json":
                        dst_p.write_bytes((bdir / "manifest.json").read_bytes())
                elif cmd[0] == "ssh":
                    ssh_cmds.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0, "", "")

            bk_out = td_p / "pulled_bk"
            with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": False, "bdf": "0000:0c:00.0", "pci_did": "0x20c2"}), \
                 mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
                ca.run_remote_a100_backup(
                    _FakeCimp, "default", {"bench_host": "bench", "bench_dir": "/opt/vfi"}, {},
                    card_label="c1", snap_path=str(snap_p), nvflash_path=str(fake_nv),
                    backup_dir=str(bk_out), log=lambda _m: None,
                )
            for forbidden in ("cardlock.py", "vfi_common.py", "vfi_snap.py"):
                self.assertFalse(any(forbidden in s for s in staged_remote), f"backup must NOT stage unpinned {forbidden}: {staged_remote}")
            bk_cmd = next(c for c in ssh_cmds if "cimp_a100.py backup" in c)
            self.assertRegex(bk_cmd, r"-I\s+\S+/cimp_a100\.py\s+backup\b", f"remote backup must use python3 -I: {bk_cmd}")
            self.assertNotIn("PYTHONPATH=", bk_cmd, f"remote backup must not pass PYTHONPATH=: {bk_cmd}")

            staged_remote.clear()
            ssh_cmds.clear()
            with mock.patch.object(ca.sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(ca.sys.stdout, "isatty", return_value=True), \
                 mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": True, "bdf": "0000:0c:00.0", "pci_did": "0x20b5"}), \
                 mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
                rc = ca.run_remote_a100_flash(
                    _FakeCimp, "default", {"bench_host": "bench", "bench_dir": "/opt/vfi"}, {},
                    card_label="c1", snap_path=str(snap_p), flasher_path=str(fake_fl),
                    rom_path=str(fake_rom), backup_dir=str(bdir), nvflash_path=str(fake_nv),
                    log=lambda _m: None,
                )
            self.assertEqual(rc, 0)
            for forbidden in ("cardlock.py", "vfi_common.py", "vfi_snap.py"):
                self.assertFalse(any(forbidden in s for s in staged_remote), f"flash must NOT stage unpinned {forbidden}: {staged_remote}")
            fl_cmd = next(c for c in ssh_cmds if ("cimp_a100.py stage7-flash" in c or "cimp_a100.py flash-vbios" in c))
            self.assertRegex(fl_cmd, r"-I\s+\S+/cimp_a100\.py\s+(?:stage7-flash|flash-vbios)\b", f"remote flash must use python3 -I: {fl_cmd}")
            if "cimp_a100.py patch-inforom" in fl_cmd:
                self.assertRegex(fl_cmd, r"-I\s+\S+/cimp_a100\.py\s+patch-inforom\b", f"remote patch-inforom must use python3 -I: {fl_cmd}")
            self.assertNotIn("PYTHONPATH=", fl_cmd, f"remote flash must not pass PYTHONPATH=: {fl_cmd}")

            # 2. Fresh-bench stdlib BAR0 fallback for read_live_die_id_sha256 (when cardlock/vfi_common/vfi_snap unavailable)
            bdf = "0000:0c:00.0"
            fake_sys = td_p / "sysfs" / bdf
            fake_sys.mkdir(parents=True)
            # Config space: vendor=0x10de, device=0x20b5, command=0x0002 (memory decode ON)
            (fake_sys / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
            res0 = fake_sys / "resource0"
            with open(res0, "wb") as fh:
                fh.truncate(ca._BAR0_SPAN_A100)
            # Fake mmap backed by a bytearray that updates FUSERDATA whenever FUSECTRL=1 is written
            die_words = [0x11223344 + i for i in range(8)]
            bar_buf = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)  # idle state 4
            struct.pack_into("<I", bar_buf, ca._REG_DEBUGCTRL, 0x00000000)
            struct.pack_into("<I", bar_buf, ca._REG_FUSEADDR, 0x000000AA)

            class _FakeMmap:
                def __init__(self, buf):
                    self._buf = buf

                def __getitem__(self, sl):
                    return bytes(self._buf[sl])

                def __setitem__(self, sl, val):
                    self._buf[sl] = val

                def __buffer__(self, flags):
                    return memoryview(self._buf)

                def close(self):
                    pass

            # Intercept struct.pack_into on FUSECTRL=1 to populate FUSERDATA from die_words[row-8]
            orig_pack_into = ca.struct.pack_into

            def _sim_pack_into(fmt, buf, off, *vals):
                orig_pack_into(fmt, buf, off, *vals)
                if off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                    row = struct.unpack_from("<I", bar_buf, ca._REG_FUSEADDR)[0]
                    word = die_words[row - 8] if 8 <= row <= 15 else 0
                    orig_pack_into("<I", bar_buf, ca._REG_FUSERDATA, word)
                    orig_pack_into("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)

            orig_import = builtins.__import__

            def _block_vfi_import(name, *a, **kw):
                if name in ("cardlock", "vfi_common", "vfi_snap"):
                    raise ImportError(f"blocked {name}")
                return orig_import(name, *a, **kw)

            RealP = Path
            lock_p = td_p / "lock" / "vfi-burn.lock"

            def _fake_path(*parts):
                if parts and str(parts[0]) == "/sys/bus/pci/devices":
                    return RealP(td_p / "sysfs", *parts[1:])
                return RealP(*parts)

            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi_import), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", lock_p), \
                 mock.patch.object(ca, "Path", side_effect=_fake_path), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FakeMmap(bar_buf)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_sim_pack_into):
                got_sha = ca.read_live_die_id_sha256(bdf)
            self.assertEqual(got_sha, ca.die_id_sha256_from_rows(die_words))
            self.assertEqual(struct.unpack_from("<I", bar_buf, ca._REG_FUSEADDR)[0], 0xAA, "FUSEADDR must be restored")

            # Decode off -> returns ""
            (fake_sys / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0000))
            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi_import), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", lock_p), \
                 mock.patch.object(ca, "Path", side_effect=_fake_path):
                self.assertEqual(ca.read_live_die_id_sha256(bdf), "")

            # Link down (0xFFFF) -> raises RuntimeError naming link/0xFFFF (even when BAR0 is mocked healthy)
            (fake_sys / "config").write_bytes(struct.pack("<HHH", 0xFFFF, 0xFFFF, 0xFFFF))
            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi_import), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", lock_p), \
                 mock.patch.object(ca, "Path", side_effect=_fake_path), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FakeMmap(bar_buf)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_sim_pack_into):
                with self.assertRaises(RuntimeError) as ctx_ld:
                    ca.read_live_die_id_sha256(bdf)
            self.assertIn("0xFFFF", str(ctx_ld.exception))

            # DEBUGCTRL != 0 -> raises RuntimeError naming DEBUGCTRL (even with healthy _sim_pack_into)
            (fake_sys / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
            struct.pack_into("<I", bar_buf, ca._REG_DEBUGCTRL, 0x00000002)
            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi_import), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", lock_p), \
                 mock.patch.object(ca, "Path", side_effect=_fake_path), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FakeMmap(bar_buf)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_sim_pack_into):
                with self.assertRaises(RuntimeError) as ctx_dc:
                    ca.read_live_die_id_sha256(bdf)
            self.assertIn("DEBUGCTRL", str(ctx_dc.exception))

            # Lock contention -> raises ValueError
            struct.pack_into("<I", bar_buf, ca._REG_DEBUGCTRL, 0x00000000)
            lock_p.parent.mkdir(parents=True, exist_ok=True)
            lfd = os.open(str(lock_p), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(builtins, "__import__", side_effect=_block_vfi_import), \
                     mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", lock_p), \
                     mock.patch.object(ca, "Path", side_effect=_fake_path):
                    with self.assertRaises(ValueError):
                        ca.read_live_die_id_sha256(bdf)
            finally:
                os.close(lfd)

    def test_power_sh_ipmi_on_retries_status_stderr_and_delay_guards(self) -> None:
        """power.sh: retries power-on 3x, confirms by status (not rc), preserves stderr, never powers off between retries,
        stops rc=7 if hard-off stays on, validates IPMI_ON_RETRY_DELAY, and does not claim power-on when all 3 fail."""
        power_sh = REPO / "tools" / "runner" / "power.sh"

        def _run_power_scenario(ipmi_body: str, *, extra_env: dict | None = None):
            with tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                log_f = tdir / "calls.log"
                cnt_f = tdir / "cnt"
                cnt_f.write_text("0", encoding="utf-8")
                (tdir / "ssh").write_text(
                    "#!/bin/sh\n"
                    'case "$*" in *"/proc/uptime"*) echo "5";; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                )
                (tdir / "ssh").chmod(0o755)
                (tdir / "sleep").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                (tdir / "sleep").chmod(0o755)
                script = (
                    f"set -e\n"
                    f"export PATH={shlex.quote(str(tdir))}:$PATH\n"
                    f"POWER=ipmi OFFWAIT=0 IPMI_ON_RETRY_DELAY=0 BENCH_SSH=bench.test\n"
                    f"LOG={shlex.quote(str(log_f))}\n"
                    f"CNT={shlex.quote(str(cnt_f))}\n"
                    f"source {shlex.quote(str(power_sh))}\n"
                    f"ipmi() {{\n"
                    f"  echo \"$*\" >> \"$LOG\"\n"
                    f"{ipmi_body}\n"
                    f"}}\n"
                    f"power_cycle test_cause\n"
                )
                env = dict(os.environ, **(extra_env or {}))
                r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                calls = log_f.read_text(encoding="utf-8").splitlines() if log_f.exists() else []
                return r.returncode, r.stdout, r.stderr, calls

        # 1. Retry succeeds on attempt 2 even when attempt 1 returns rc=0 (status still off) & attempt 1 prints RMCP+ stderr
        rc1, out1, _err1, calls1 = _run_power_scenario(
            '  if [ "$*" = "chassis power on" ]; then\n'
            '    n=$(cat "$CNT"); n=$((n + 1)); echo "$n" > "$CNT"\n'
            '    if [ "$n" -eq 1 ]; then echo "RMCP+ timeout" >&2; return 1; fi\n'
            '    return 0\n'
            '  fi\n'
            '  if [ "$*" = "chassis power status" ]; then\n'
            '    n=$(cat "$CNT")\n'
            '    if [ "$n" -ge 2 ]; then echo "Chassis Power is on"; else echo "Chassis Power is off"; fi\n'
            '    return 0\n'
            '  fi\n'
        )
        self.assertEqual(rc1, 0, f"retry scenario failed: {out1}")
        self.assertEqual(calls1.count("chassis power on"), 2, f"expected 2 power on tries: {calls1}")
        self.assertEqual(calls1.count("chassis power off"), 0, f"must NEVER power off between retries: {calls1}")
        self.assertIn("RMCP+ timeout", out1, f"power-on stderr must be preserved on retry: {out1}")
        self.assertIn("cycle clock: power_on", out1)

        # 2. Even when `chassis power on` exits rc=0 immediately, if `chassis power status` says "Chassis Power is off" on try 1
        #    and "is on" on try 2, must retry until status confirms power on
        rc2, out2, _err2, calls2 = _run_power_scenario(
            '  if [ "$*" = "chassis power on" ]; then\n'
            '    n=$(cat "$CNT"); n=$((n + 1)); echo "$n" > "$CNT"\n'
            '    return 0\n'
            '  fi\n'
            '  if [ "$*" = "chassis power status" ]; then\n'
            '    n=$(cat "$CNT")\n'
            '    if [ "$n" -ge 2 ]; then echo "Chassis Power is on"; else echo "Chassis Power is off"; fi\n'
            '    return 0\n'
            '  fi\n'
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(calls2.count("chassis power on"), 2, f"rc=0 with status=off must retry: {calls2}")

        # 3. All 3 power-on attempts stay off -> must not emit "cycle clock: power_on" and must report unconfirmed
        rc3, out3, _err3, calls3 = _run_power_scenario(
            '  if [ "$*" = "chassis power status" ]; then echo "Chassis Power is off"; return 0; fi\n'
            '  return 1\n'
        )
        self.assertEqual(calls3.count("chassis power on"), 3)
        self.assertIn("not confirmed after 3 attempts", out3)
        self.assertNotIn("cycle clock: power_on", out3)

        # 4. Clean shutdown never powers off and hard power-off still reports "Chassis Power is on" -> stop rc=7 with 0 power-on retries
        rc4, out4, _err4, calls4 = _run_power_scenario(
            '  if [ "$*" = "chassis power status" ]; then echo "Chassis Power is on"; return 0; fi\n'
            '  return 0\n'
        )
        self.assertEqual(rc4, 7, f"POWER STILL ON must exit 7, got {rc4}: {out4}")
        self.assertIn("POWER STILL ON: stop", out4)
        self.assertEqual(calls4.count("chassis power on"), 0, "must never attempt power on when hard off failed")

        # 5. Non-numeric IPMI_ON_RETRY_DELAY falls back safely to 2s with warning
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            (tdir / "ssh").write_text("#!/bin/sh\necho 5\n", encoding="utf-8")
            (tdir / "ssh").chmod(0o755)
            (tdir / "sleep").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (tdir / "sleep").chmod(0o755)
            sc5 = (
                f"set -e; export PATH={shlex.quote(str(tdir))}:$PATH; "
                "POWER=ipmi OFFWAIT=0 IPMI_ON_RETRY_DELAY=bogus BENCH_SSH=bench.test; "
                f"source {shlex.quote(str(power_sh))}; "
                "ipmi() { case \"$*\" in *status*) if [ -f " + shlex.quote(str(tdir / "on")) + " ]; then echo 'Chassis Power is on'; else echo 'Chassis Power is off'; fi;; *on*) touch " + shlex.quote(str(tdir / "on")) + ";; esac; return 0; }; "
                "power_cycle test_delay"
            )
            r5 = subprocess.run(["bash", "-c", sc5], capture_output=True, text=True)
            self.assertEqual(r5.returncode, 0, r5.stderr)
            self.assertIn("invalid IPMI_ON_RETRY_DELAY=bogus", r5.stderr)

    def test_verify_live_ssh_and_hardened_target_selection(self) -> None:
        """Verify verify-live over SSH calls ensure_session_ssh_password + bench_env(cards), forwards/quotes --bdf,
        and VERIFY_LIVE_PY enforces exact BDF, GA100-only, target[0] index, and malformed row handling (with stubbed libcuda)."""
        called: list[tuple] = []
        sample_cards = {"a1": {"bdf": "0000:41:00.0"}}

        class _FakeCimp:
            @staticmethod
            def resolve(profile):
                return {"bench_host": "bench"}, {}, sample_cards

            @staticmethod
            def ensure_session_ssh_password(profile, eff):
                called.append(("ensure_pw", profile))
                return ""

            @staticmethod
            def bench_env(profile, eff, cards):
                called.append(("bench_env", profile, dict(cards)))
                return 1, dict(os.environ), ["-o", "BatchMode=yes"]

        fake_report = {
            "ok": True,
            "checks": {
                "bdf": "00000000:41:00.0", "name": "NVIDIA A100 80GB PCIe",
                "pci_device_id": "0x20B510DE", "pci_sub_device_id": "0x153310DE",
                "vbios": "92.00.80.00.00", "memory_mib": 81920, "bar1_mib": 131072,
                "sm_count": 108, "pcie_gen_cur": "4", "pcie_gen_max": "4",
                "ecc_current": "Enabled", "ecc_pending": "Enabled",
                "ecc_uncorr_dram_pre": "0", "ecc_uncorr_sram_pre": "0",
                "ecc_uncorr_dram_post": "0", "ecc_uncorr_sram_post": "0",
                "ecc_corr_dram_post": "0", "ecc_corr_sram_post": "0",
                "remapped_uncorr": "0", "remapped_uncorr_post": "0",
                "remapped_corr_post": "0", "remapped_fail": "No", "remapped_fail_post": "No", "xid_count": 0,
            },
            "sweep": None,
            "errors": [],
        }
        ssh_cmds: list[str] = []

        def _fake_ssh(cmd, **kw):
            ssh_cmds.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, json.dumps(fake_report) + "\n", "")

        ns = ca.build_parser().parse_args(["verify-live", "--no-sweep", "--bdf", "0000:41:00.0;id", "--json"])
        with mock.patch.object(ca.subprocess, "run", side_effect=_fake_ssh):
            rc = ca._cmd_verify_live(ns, cimp_mod=_FakeCimp, profile="default")
        self.assertEqual(rc, 0)
        self.assertEqual(called, [("ensure_pw", "default"), ("bench_env", "default", sample_cards)])
        self.assertIn("'0000:41:00.0;id'", ssh_cmds[-1])

        # Hardened VERIFY_LIVE_PY with stubbed libcuda.so.1 (never touches real GPU or modprobe nvidia)
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            vbin = tdir / "bin"
            vbin.mkdir()
            smi_log = tdir / "smi.log"
            (vbin / "nvidia-smi").write_text(
                "#!/bin/sh\n"
                f"echo \"$*\" >> {shlex.quote(str(smi_log))}\n"
                "case \"$*\" in\n"
                "  *--query-gpu=index,pci.bus_id*)\n"
                "    echo '0, 00000000:01:00.0, NVIDIA L4, 0x27B810DE, 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
                "    echo '1, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00.80.00.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
                "    echo '2, 00000000:61:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00.80.00.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
                "    exit 0 ;;\n"
                "  *ecc.errors.uncorrected*)\n"
                "    case \"$*\" in *-i\\ 0*) echo '99, 99, 0, 0, 0, 0, No';; *) echo '0, 0, 0, 0, 0, 0, No';; esac; exit 0 ;;\n"
                "  *-i\\ 0*\\ -q) echo '    BAR1 Memory Usage'; echo '        Total : 256 MiB'; exit 0 ;;\n"
                "  *-i\\ 1*\\ -q) echo '    BAR1 Memory Usage'; echo '        Total : 131072 MiB'; exit 0 ;;\n"
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (vbin / "nvidia-smi").chmod(0o755)
            (vbin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (vbin / "dmesg").chmod(0o755)
            lib_dir = tdir / "fake_cuda_lib"
            lib_dir.mkdir()
            (lib_dir / "fake_cuda.c").write_text(
                '#include <stdlib.h>\n#include <string.h>\n'
                'int cuInit(unsigned int f) { (void)f; return 0; }\n'
                'int cuDeviceGetByPCIBusId(int *dev, const char *bus) { (void)bus; if (dev) *dev = 0; return 0; }\n'
                'int cuDeviceGetPCIBusId(char *buf, int len, int dev) { (void)dev; strncpy(buf, "0000:41:00.0", (size_t)(len - 1)); buf[len - 1] = 0; return 0; }\n'
                'int cuDeviceGetAttribute(int *pi, int attr, int dev) { (void)attr; (void)dev; if (pi) *pi = 108; return 0; }\n',
                encoding="utf-8",
            )
            has_gcc = bool(shutil.which("gcc"))
            if has_gcc:
                subprocess.run(["gcc", "-shared", "-fPIC", "-O2", str(lib_dir / "fake_cuda.c"), "-o", str(lib_dir / "libcuda.so.1")], check=True)
            else:
                (lib_dir / "libcuda.so.1").write_bytes(b"NOT_AN_ELF_STUB\n")
            venv = {"PATH": f"{vbin}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(lib_dir)}
            for arg_bdf, want_err in (("", "multiple GA100"), ("01:00.0", "non-GA100"), ("41", "invalid --bdf format"), ("0000:71:00.0", "not found")):
                r_err = subprocess.run([sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", arg_bdf], env=venv, capture_output=True, text=True, check=True)
                d_err = json.loads(r_err.stdout.strip().splitlines()[-1])
                self.assertTrue(any(want_err in e for e in d_err.get("errors") or []), f"bdf={arg_bdf!r} expected {want_err!r}: {d_err}")
            if not has_gcc:
                self.skipTest("gcc not installed")
            r_ok = subprocess.run([sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", "0000:41:00.0"], env=venv, capture_output=True, text=True, check=True)
            d_ok = json.loads(r_ok.stdout.strip().splitlines()[-1])
            self.assertEqual(d_ok["checks"]["index"], 1)
            self.assertEqual(d_ok["checks"]["bar1_mib"], 131072)
            self.assertNotIn("-i 0", smi_log.read_text(encoding="utf-8"))


    def test_lock_parity_bar0_idle_poison_setup_host_power_delay_and_verify_live_guards(self) -> None:
        """Verify shared hardware lock parity and security checks, BAR0 idle/poison/FUSEADDR bounds,
        isolated sys.path behavior, setup-host setuptools/bdist_wheel offline behavior and errors,
        power.sh IPMI retry delay validation/cap including >=2^63 overflow, and VERIFY_LIVE_PY strict parsing."""
        import builtins
        import fcntl
        import stat as _stat
        import struct
        import sys as _sys
        sys_tools = str(REPO / "tools")
        if sys_tools not in _sys.path:
            _sys.path.insert(0, sys_tools)
        import cardlock
        import cimp_pico as cpico

        self.assertEqual(str(ca._A100_SHARED_LOCK_PATH), str(cardlock.LOCK_PATH))

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)

            # 1. Hardware lock checks: symlink, non-regular (FIFO), exclusive flock, foreign file owner,
            #    symlink parent dir, foreign parent owner, and mode 0o644 tightened to 0o600
            real_target = tdir / "real.lock"
            real_target.write_text("", encoding="utf-8")
            sym_lock = tdir / "sym.lock"
            os.symlink(str(real_target), str(sym_lock))
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", sym_lock):
                with self.assertRaises(ValueError):
                    with ca._cardlock_flock():
                        pass

            fifo_lock = tdir / "fifo.lock"
            os.mkfifo(str(fifo_lock))
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", fifo_lock), \
                 mock.patch.object(ca.os, "open", return_value=os.open(str(real_target), os.O_RDWR)), \
                 mock.patch.object(ca.os, "fstat", return_value=os.stat_result((_stat.S_IFIFO | 0o600, 0, 0, 1, os.geteuid(), os.getegid(), 0, 0, 0, 0))):
                with self.assertRaises(ValueError):
                    with ca._cardlock_flock():
                        pass

            sym_parent = tdir / "sym_dir"
            real_dir = tdir / "real_dir"
            real_dir.mkdir(mode=0o700)
            os.symlink(str(real_dir), str(sym_parent))
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", sym_parent / "vfi.lock"):
                with self.assertRaises(ValueError) as ctx_symp:
                    with ca._cardlock_flock():
                        pass
            self.assertIn("symlinked", str(ctx_symp.exception).lower())

            ex_lock = tdir / "ex.lock"
            ex_lock.write_text("", encoding="utf-8")
            os.chmod(str(ex_lock), 0o644)
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock):
                with ca._cardlock_flock():
                    pass
            self.assertEqual(os.stat(str(ex_lock)).st_mode & 0o777, 0o600)

            fd_sh = os.open(str(ex_lock), os.O_RDWR)
            try:
                fcntl.flock(fd_sh, fcntl.LOCK_SH | fcntl.LOCK_NB)
                with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock):
                    with self.assertRaises(ValueError):
                        with ca._cardlock_flock():
                            pass
            finally:
                os.close(fd_sh)

            foreign_uid = 65534 if os.geteuid() != 65534 else 1000
            fake_foreign_file = os.stat_result((_stat.S_IFREG | 0o600, 0, 0, 1, foreign_uid, foreign_uid, 0, 0, 0, 0))
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca.os, "fstat", return_value=fake_foreign_file):
                with self.assertRaises(ValueError):
                    with ca._cardlock_flock():
                        pass

            fake_foreign_dir = os.stat_result((_stat.S_IFDIR | 0o755, 0, 0, 2, foreign_uid, foreign_uid, 0, 0, 0, 0))
            orig_lstat = os.lstat
            def _lstat_parent(p):
                if os.path.abspath(str(p)) == os.path.abspath(str(tdir)):
                    return fake_foreign_dir
                return orig_lstat(p)
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca.os, "geteuid", return_value=0), \
                 mock.patch.object(ca.os, "lstat", side_effect=_lstat_parent):
                with self.assertRaises(ValueError):
                    with ca._cardlock_flock():
                        pass

            sym_lock_dir = tdir / "sym_lock_dir"
            sym_lock_dir.symlink_to(tdir)
            with mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", sym_lock_dir / "vfi-burn.lock"):
                with self.assertRaises(ValueError):
                    with ca._cardlock_flock():
                        pass

            # 2. BAR0 stdlib die-ID reader: sys.path unchanged, FUSEADDR 511/512/busy, non-all-ones poison,
            #    idle state!=0x4, busy bits!=0, initial non-idle, post-CMD_READ non-idle, and latch failure
            bdf = "0000:41:00.0"
            fake_sys = tdir / "sysfs" / bdf
            fake_sys.mkdir(parents=True)
            (fake_sys / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
            (fake_sys / "resource0").write_bytes(b"\x00" * 16)

            class _FM:
                def __init__(self, b): self._b = b
                def __buffer__(self, flags): return memoryview(self._b)
                def close(self): pass

            orig_import = builtins.__import__
            def _sys_exit_vfi(name, *a, **kw):
                if name == "cardlock":
                    raise SystemExit("blocked")
                return orig_import(name, *a, **kw)

            RealP = Path
            def _fp(*parts):
                if parts and str(parts[0]) == "/sys/bus/pci/devices":
                    return RealP(tdir / "sysfs", *parts[1:])
                return RealP(*parts)

            die_words = [0xCAFE0000 + i for i in range(8)]
            orig_pi = ca.struct.pack_into

            for orig_addr, busy_end, want_addr in ((511, False, 511), (512, False, 15), (10, True, 15)):
                bar_buf = bytearray(ca._BAR0_SPAN_A100)
                struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)
                struct.pack_into("<I", bar_buf, ca._REG_DEBUGCTRL, 0x00000000)
                struct.pack_into("<I", bar_buf, ca._REG_FUSEADDR, orig_addr)
                orig_uf = ca.struct.unpack_from
                rcnt = [0]
                def _sim_pi(fmt, buf, off, *vals):
                    orig_pi(fmt, buf, off, *vals)
                    if off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                        row = orig_uf("<I", bar_buf, ca._REG_FUSEADDR)[0]
                        orig_pi("<I", bar_buf, ca._REG_FUSERDATA, die_words[row - 8] if 8 <= row <= 15 else 0)
                        rcnt[0] += 1
                        orig_pi("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)
                def _sim_uf(fmt, buf, off=0):
                    res_u = orig_uf(fmt, buf, off)
                    if busy_end and off == ca._REG_FUSERDATA and rcnt[0] >= 8:
                        orig_pi("<I", bar_buf, ca._REG_FUSECTRL, 0x00040001)
                    return res_u
                sp_before = list(_sys.path)
                with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                     mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                     mock.patch.object(ca, "Path", side_effect=_fp), \
                     mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_buf)), \
                     mock.patch.object(ca.struct, "pack_into", side_effect=_sim_pi), \
                     mock.patch.object(ca.struct, "unpack_from", side_effect=_sim_uf):
                    got = ca.read_live_die_id_sha256(bdf)
                self.assertEqual(got, ca.die_id_sha256_from_rows(die_words))
                self.assertEqual(struct.unpack_from("<I", bar_buf, ca._REG_FUSEADDR)[0], want_addr)
                self.assertEqual(_sys.path, sp_before)

            # Poison values (all-ones and 0xBADF/0xBAD0 prefixes)
            for pois in (0xFFFFFFFF, 0xBADF0001, 0xBAD00002):
                bar_buf = bytearray(ca._BAR0_SPAN_A100)
                struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, pois)
                with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                     mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                     mock.patch.object(ca, "Path", side_effect=_fp), \
                     mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_buf)):
                    with self.assertRaises(RuntimeError) as ctx_p:
                        ca.read_live_die_id_sha256(bdf)
                self.assertIn("poisoned", str(ctx_p.exception).lower())

            # Non-idle FUSECTRL (state!=0x4 and busy bit set) before loop + stuck busy after CMD_READ
            for bad_ctrl in (0x00030000, 0x00040001):
                bar_buf = bytearray(ca._BAR0_SPAN_A100)
                struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, bad_ctrl)
                struct.pack_into("<I", bar_buf, ca._REG_DEBUGCTRL, 0x1)
                with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                     mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                     mock.patch.object(ca, "Path", side_effect=_fp), \
                     mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_buf)), \
                     mock.patch.object(ca.time, "sleep", lambda _s: None), \
                     mock.patch.object(ca.time, "monotonic", side_effect=[0.0, 0.1, 1.0, 2.0]):
                    with self.assertRaises(RuntimeError) as ctx_bi:
                        ca.read_live_die_id_sha256(bdf)
                self.assertNotIn("DEBUGCTRL", str(ctx_bi.exception))

            bar_buf = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)
            def _stuck_after_cmd(fmt, buf, off, *vals):
                orig_pi(fmt, buf, off, *vals)
                if off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                    orig_pi("<I", bar_buf, ca._REG_FUSECTRL, 0x00040001)
            with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca, "Path", side_effect=_fp), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_buf)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_stuck_after_cmd), \
                 mock.patch.object(ca.time, "sleep", lambda _s: None), \
                 mock.patch.object(ca.time, "monotonic", side_effect=[0.0, 0.0, 0.0, 2.0, 3.0]):
                with self.assertRaises(RuntimeError):
                    ca.read_live_die_id_sha256(bdf)

            bar_buf = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_buf, ca._REG_FUSECTRL, 0x00040000)
            def _no_latch(fmt, buf, off, *vals):
                if off == ca._REG_FUSEADDR:
                    return
                orig_pi(fmt, buf, off, *vals)
            with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca, "Path", side_effect=_fp), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_buf)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_no_latch):
                with self.assertRaises(RuntimeError) as ctx_l:
                    ca.read_live_die_id_sha256(bdf)
            self.assertIn("latch", str(ctx_l.exception).lower())

            # 2b. BAR0 stdlib die-ID reader: pre-DEBUGCTRL _wait_idle, pre-FUSEADDR _wait_idle,
            #     and post-CMD_READ _wait_idle before FUSERDATA read
            bar_pre = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_pre, ca._REG_FUSECTRL, 0x00040001)
            struct.pack_into("<I", bar_pre, ca._REG_DEBUGCTRL, 0x1)
            with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca, "Path", side_effect=_fp), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_pre)), \
                 mock.patch.object(ca.time, "sleep", lambda _s: None), \
                 mock.patch.object(ca.time, "monotonic", side_effect=[0.0, 0.1, 1.0, 2.0]):
                with self.assertRaises(RuntimeError) as ctx_pre:
                    ca.read_live_die_id_sha256(bdf)
            self.assertNotIn("DEBUGCTRL", str(ctx_pre.exception))

            bar_post = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_post, ca._REG_FUSECTRL, 0x00040000)
            struct.pack_into("<I", bar_post, ca._REG_DEBUGCTRL, 0)
            struct.pack_into("<I", bar_post, ca._REG_FUSEADDR, 5)
            post_state = {"cur_row": 0, "busy_polls": 0}
            orig_uf = struct.unpack_from
            def _post_pi(fmt, buf, off, *vals):
                orig_pi(fmt, buf, off, *vals)
                if off == ca._REG_FUSEADDR and vals:
                    post_state["cur_row"] = int(vals[0])
                elif off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                    post_state["busy_polls"] = 1
                    orig_pi("<I", bar_post, ca._REG_FUSECTRL, 0x00040001)
                    orig_pi("<I", bar_post, ca._REG_FUSERDATA, 0x00000000)
            def _post_uf(fmt, buf, off):
                if off == ca._REG_FUSECTRL and post_state["busy_polls"] > 0:
                    post_state["busy_polls"] -= 1
                    if post_state["busy_polls"] == 0:
                        orig_pi("<I", bar_post, ca._REG_FUSECTRL, 0x00040000)
                        orig_pi("<I", bar_post, ca._REG_FUSERDATA, 0x10000000 + post_state["cur_row"])
                        return (0x00040001,)
                return orig_uf(fmt, buf, off)
            import hashlib as _hl
            want_sha_post = _hl.sha256(
                ",".join(f"{0x10000000 + r:08x}" for r in range(8, 16)).encode("utf-8")
            ).hexdigest()
            with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock), \
                 mock.patch.object(ca, "Path", side_effect=_fp), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_post)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_post_pi), \
                 mock.patch.object(ca.struct, "unpack_from", side_effect=_post_uf), \
                 mock.patch.object(ca.time, "sleep", lambda _s: None):
                got_sha_post = ca.read_live_die_id_sha256(bdf)
            self.assertEqual(got_sha_post, want_sha_post)

            # Pre-FUSEADDR _wait_idle: if FUSECTRL turns busy after DEBUGCTRL check, FUSEADDR must not be written until idle
            bar_pre_addr = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_pre_addr, ca._REG_FUSECTRL, 0x00040000)
            struct.pack_into("<I", bar_pre_addr, ca._REG_DEBUGCTRL, 0)
            struct.pack_into("<I", bar_pre_addr, ca._REG_FUSEADDR, 5)
            addr_state = {"after_dc": False, "busy": False, "addr_written_while_busy": False, "cur_row": 0}
            def _addr_uf(fmt, buf, off):
                if off == ca._REG_DEBUGCTRL:
                    addr_state["after_dc"] = True
                    addr_state["busy"] = True
                    return (0,)
                if off == ca._REG_FUSECTRL and addr_state["busy"]:
                    addr_state["busy"] = False
                    return (0x00040001,)
                return orig_uf(fmt, buf, off)
            def _addr_pi(fmt, buf, off, *vals):
                if off == ca._REG_FUSEADDR and vals and vals[0] == 8 and addr_state["busy"]:
                    addr_state["addr_written_while_busy"] = True
                orig_pi(fmt, buf, off, *vals)
                if off == ca._REG_FUSEADDR and vals:
                    addr_state["cur_row"] = int(vals[0])
                elif off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                    orig_pi("<I", bar_pre_addr, ca._REG_FUSERDATA, 0x10000000 + addr_state["cur_row"])
                    orig_pi("<I", bar_pre_addr, ca._REG_FUSECTRL, 0x00040000)
            with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi),                  mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lock),                  mock.patch.object(ca, "Path", side_effect=_fp),                  mock.patch.object(ca.mmap, "mmap", return_value=_FM(bar_pre_addr)),                  mock.patch.object(ca.struct, "pack_into", side_effect=_addr_pi),                  mock.patch.object(ca.struct, "unpack_from", side_effect=_addr_uf),                  mock.patch.object(ca.time, "sleep", lambda _s: None):
                got_sha_addr = ca.read_live_die_id_sha256(bdf)
            self.assertEqual(got_sha_addr, want_sha_post)
            self.assertFalse(addr_state["addr_written_while_busy"], "FUSEADDR written before pre-read _wait_idle completed")

            # 3. setup-host: offline setuptools + bdist_wheel ONLY (no wheel package) skips pip install setuptools wheel;
            #    and setuptools install failure reports "pip install setuptools/wheel failed"
            tar_fake = tdir / "ga100vfi.tar.gz"
            import tarfile
            with tarfile.open(tar_fake, "w:gz") as tf:
                pkg = tdir / "host_pkg"
                pkg.mkdir()
                (pkg / "pyproject.toml").write_text("[build-system]\nrequires=['setuptools']\n", encoding="utf-8")
                tf.add(pkg, arcname="host")
            py_no_wheel = tdir / "py_bdist_only.sh"
            pip_calls_log = tdir / "pip_calls.log"
            py_no_wheel.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *-c*import\\ importlib.util*)\n"
                f"    {shlex.quote(sys.executable)} -c '"
                "import importlib.util as u, sys; "
                "real_fs = u.find_spec; "
                "u.find_spec = lambda n, *a, **k: (None if n == \"wheel\" else (object() if n in (\"setuptools\", \"setuptools.command.bdist_wheel\") else real_fs(n, *a, **k))); "
                "exec(sys.argv[1])' \"$2\"\n"
                "    exit $? ;;\n"
                f"  *-m\\ pip*) echo \"$*\" >> {shlex.quote(str(pip_calls_log))}; exit 0 ;;\n"
                "esac\nexit 0\n",
                encoding="utf-8",
            )
            py_no_wheel.chmod(0o755)
            staged_local = tdir / "staged_ga100vfi.tar.gz"
            real_sub_run = subprocess.run
            def _fake_git_tar(cmd, *a, **kw):
                if cmd and cmd[0] == "git":
                    if len(cmd) >= 4 and cmd[1] == "clone":
                        Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd and cmd[0] == "tar" and "-czf" in cmd:
                    out_tar = Path(cmd[cmd.index("-czf") + 1])
                    out_tar.write_bytes(tar_fake.read_bytes())
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return real_sub_run(cmd, *a, **kw)
            class _CtxSh:
                local = False
                bench_py = str(py_no_wheel)
                host_label = "bench.test"
                def stage_file(self, src, dst, expected_sha256=None):
                    staged_local.write_bytes(Path(src).read_bytes())
                def run_sh(self, cmd, timeout=60.0):
                    # Redirect remote /tmp tar path to staged_local inside tempdir
                    import re as _re
                    cmd_local = _re.sub(r"/tmp/cimp-ga100vfi-host-\d+\.tar\.gz", str(staged_local), cmd)
                    return real_sub_run(["bash", "-c", cmd_local], capture_output=True, text=True, timeout=timeout)
            with mock.patch.object(cpico, "probe_target", return_value={"ga100vfi": {"installed": True, "has_poison_guard": True, "has_aligned_wr32": True, "detail": "ok"}}), \
                 mock.patch.object(cpico.subprocess, "run", side_effect=_fake_git_tar):
                cpico.setup_host_package(_CtxSh(), log_fn=lambda _m: None)
            pip_logged = pip_calls_log.read_text(encoding="utf-8")
            self.assertNotIn("setuptools wheel", pip_logged)
            self.assertIn("--no-build-isolation", pip_logged)

            # Separate error message when setuptools/wheel install fails
            class _CtxFail(_CtxSh):
                def run_sh(self, cmd, timeout=60.0):
                    if "rm -f" in cmd:
                        return subprocess.CompletedProcess(["bash"], 0, "", "")
                    return subprocess.CompletedProcess(["bash"], 42, "", "CIMP_SETUPTOOLS_INSTALL_FAILED\n")
            with mock.patch.object(cpico.subprocess, "run", side_effect=_fake_git_tar):
                with self.assertRaises(RuntimeError) as ctx_stf:
                    cpico.setup_host_package(_CtxFail(), log_fn=lambda _m: None)
            self.assertIn("pip install setuptools/wheel failed", str(ctx_stf.exception))

            # 3b. setup-host shell snippet: verify setuptools/wheel exit-42, --break-system-packages fallback,
            #     ga100vfi install when probe passes, rc=42 without stderr marker, wheel install, and bdist_wheel check
            import re as _re_sh
            fake_tar2 = tdir / "host2.tar.gz"
            (tdir / "host2").mkdir(exist_ok=True)
            (tdir / "host2" / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")
            subprocess.run(["tar", "-czf", str(fake_tar2), "-C", str(tdir), "host2"], check=True)

            def _capture_setup_sh(stub_py: Path) -> str:
                captured: list[str] = []
                class _CtxStub:
                    local = False
                    bench_py = str(stub_py)
                    host_label = "bench.test"
                    def stage_file(self, *_a, **_k): return None
                    def run_sh(self, cmd, **_k):
                        if "--no-build-isolation" in cmd:
                            captured.append(cmd)
                        return subprocess.CompletedProcess([], 0, "", "")
                with mock.patch.object(cpico, "probe_target", return_value={"ga100vfi": {"installed": True, "has_poison_guard": True, "has_aligned_wr32": True, "detail": "ok"}}), \
                     mock.patch.object(cpico.subprocess, "run", side_effect=_fake_git_tar):
                    cpico.setup_host_package(_CtxStub(), log_fn=lambda _m: None)
                self.assertEqual(len(captured), 1)
                self.assertIn(str(stub_py), captured[0])
                self.assertNotIn("/opt/vfi/venv/bin/python", captured[0])
                return _re_sh.sub(r"/tmp/cimp-ga100vfi-host-\d+\.tar\.gz", str(fake_tar2), captured[0])

            class _CtxRc42Only:
                local = False
                bench_py = "/opt/vfi/venv/bin/python"
                def stage_file(self, *_a, **_k): return None
                def run_sh(self, cmd, **_k):
                    if cmd.startswith("rm -f "):
                        return subprocess.CompletedProcess([], 0, "", "")
                    return subprocess.CompletedProcess([], 42, "", "plain_err")
            with mock.patch.object(cpico.subprocess, "run", side_effect=_fake_git_tar):
                with self.assertRaises(RuntimeError) as ctx_r42:
                    cpico.setup_host_package(_CtxRc42Only(), log_fn=lambda _m: None)
            self.assertIn("pip install setuptools/wheel failed", str(ctx_r42.exception))

            py_f42 = tdir / "py_fail42.sh"
            py_f42.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-c" ]; then exit 1; fi\n'
                'case "$*" in *setuptools*) exit 1 ;; esac\n'
                "exit 0\n",
                encoding="utf-8",
            )
            py_f42.chmod(0o755)
            setup_script = _capture_setup_sh(py_f42)
            self.assertIn("pip install -q setuptools wheel", setup_script)
            self.assertIn("bdist_wheel", setup_script)
            r_42 = subprocess.run(["bash", "-c", setup_script], capture_output=True, text=True)
            self.assertEqual(r_42.returncode, 42, r_42.stderr)
            self.assertIn("CIMP_SETUPTOOLS_INSTALL_FAILED", r_42.stderr)

            py_bsp = tdir / "py_bsp.sh"
            py_bsp.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-c" ]; then exit 1; fi\n'
                'case "$*" in *--break-system-packages*setuptools*) exit 0 ;; *setuptools*) exit 1 ;; esac\n'
                "exit 0\n",
                encoding="utf-8",
            )
            py_bsp.chmod(0o755)
            r_bsp = subprocess.run(["bash", "-c", _capture_setup_sh(py_bsp)], capture_output=True, text=True)
            self.assertEqual(r_bsp.returncode, 0, r_bsp.stderr)

            py_okp = tdir / "py_okp.sh"
            py_okp.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-c" ]; then exit 0; fi\n'
                'case "$*" in *--no-build-isolation*) echo GA100VFI_INSTALLED; exit 0 ;; esac\n'
                "exit 0\n",
                encoding="utf-8",
            )
            py_okp.chmod(0o755)
            r_okp = subprocess.run(["bash", "-c", _capture_setup_sh(py_okp)], capture_output=True, text=True)
            self.assertEqual(r_okp.returncode, 0, r_okp.stderr)
            self.assertIn("GA100VFI_INSTALLED", r_okp.stdout)

            probe_m = _re_sh.search(r"if ! [^ ]+ -c '([^']+)'", setup_script)
            self.assertIsNotNone(probe_m)
            r_nowhl = subprocess.run(
                [sys.executable, "-c",
                 "import importlib.util as u; "
                 "u.find_spec = lambda n, *a, **k: (object() if n == 'setuptools' else None); "
                 + probe_m.group(1)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_nowhl.returncode, 0)

            # 4. power.sh: exact sleep args for unset (default 2), 0, 00, 60, 0060, 61, -1, 2^63 (19 digits), 20 digits, abc, and local scope
            power_sh = REPO / "tools" / "runner" / "power.sh"
            sleep_log = tdir / "sleep.log"
            (tdir / "ssh").write_text("#!/bin/sh\necho 5\n", encoding="utf-8")
            (tdir / "ssh").chmod(0o755)
            (tdir / "sleep").write_text(f"#!/bin/sh\necho \"$1\" >> {shlex.quote(str(sleep_log))}\nexit 0\n", encoding="utf-8")
            (tdir / "sleep").chmod(0o755)
            for delay_in, want_sleep, want_warn in (
                (None, "2", False),
                ("0", "0", False),
                ("00", "0", False),
                ("60", "60", False),
                ("0060", "60", False),
                ("61", "2", True),
                ("-1", "2", True),
                ("9223372036854775808", "2", True),
                ("99999999999999999999", "2", True),
                ("abc", "2", True),
            ):
                sleep_log.unlink(missing_ok=True)
                d_assign = "" if delay_in is None else f"IPMI_ON_RETRY_DELAY={shlex.quote(delay_in)} "
                sc = (
                    f"set -e; export PATH={shlex.quote(str(tdir))}:$PATH; "
                    f"unset IPMI_ON_RETRY_DELAY; "
                    f"POWER=ipmi OFFWAIT=0 {d_assign}BENCH_SSH=bench.test; "
                    f"source {shlex.quote(str(power_sh))}; "
                    "ipmi() { case \"$*\" in *status*) echo 'Chassis Power is off';; esac; return 1; }; "
                    "power_cycle test_delay; "
                    'test -z "${on_delay_norm+x}"'
                )
                r_pw = subprocess.run(["bash", "-c", sc], capture_output=True, text=True)
                self.assertEqual(r_pw.returncode, 0, f"delay={delay_in!r} stderr={r_pw.stderr}")
                sleeps = sleep_log.read_text(encoding="utf-8").splitlines()
                self.assertEqual(sleeps[1:4], [want_sleep, want_sleep, want_sleep], f"delay={delay_in!r} sleeps={sleeps}")
                self.assertNotIn("integer expression", r_pw.stderr)
                self.assertNotIn("[:", r_pw.stderr)
                if want_warn:
                    self.assertTrue(r_pw.stderr.strip(), f"expected warning for delay={delay_in!r}")
                else:
                    self.assertEqual(r_pw.stderr.strip(), "", f"unexpected warning for delay={delay_in!r}: {r_pw.stderr}")
                self.assertNotIn("attempt 3/3 not confirmed; retrying", r_pw.stdout)
                self.assertIn("attempt 3/3 not confirmed", r_pw.stdout)

            # 5. verify-live: remote & local -I + VERIFY_LIVE_PY row/BDF/domain/GA100/ambiguous/[N/A] matrix
            class _FakeCimpVL:
                @staticmethod
                def resolve(profile):
                    return {"bench_host": "bench.test", "bench_dir": "/opt/vfi"}, {}, {}
                @staticmethod
                def ensure_session_ssh_password(*_a, **_kw):
                    return None
                @staticmethod
                def bench_env(profile, eff, cards):
                    return 1, dict(os.environ), ["-o", "BatchMode=yes"]
                @staticmethod
                def shell_q(s):
                    return "'" + str(s) + "'"
            vl_seen: list[list[str]] = []
            ok_json = json.dumps({"ok": True, "checks": {"index": 0, "bdf": "0000:41:00.0", "pci_device_id": "0x20B510DE", "bar1_mib": 131072, "mem_mib": 81920, "pcie_gen_cur": 4, "pcie_gen_max": 4, "ecc_cur": "Enabled", "ecc_pend": "Enabled", "sm_count": 108, "xids": []}, "sweep": None, "errors": []}) + "\n"
            with mock.patch.object(ca.subprocess, "run", side_effect=lambda c, *a, **k: (vl_seen.append(list(c)), subprocess.CompletedProcess(c, 0, ok_json, ""))[1]):
                ca._cmd_verify_live(ca.build_parser().parse_args(["verify-live", "--no-sweep", "--bdf", "0000:41:00.0"]), cimp_mod=_FakeCimpVL, profile="default")
                ca._cmd_verify_live(ca.build_parser().parse_args(["verify-live", "--local", "--no-sweep", "--bdf", "0000:41:00.0"]))
            self.assertIn("python3 -I -c", vl_seen[0][-1])
            self.assertIn("-I", vl_seen[1])
            self.assertEqual(vl_seen[1][-1], "0000:41:00.0")

            lib_d = tdir / "fake_cuda_dir"
            lib_d.mkdir()
            (lib_d / "fc.c").write_text(
                '#include <stdlib.h>\n#include <string.h>\n'
                'int cuInit(unsigned int f) { (void)f; return 0; }\n'
                'int cuDeviceGetByPCIBusId(int *dev, const char *bus) { (void)bus; if (dev) *dev = 0; return 0; }\n'
                'int cuDeviceGetPCIBusId(char *buf, int len, int dev) {\n'
                '  (void)dev; const char *v = getenv("STUB_CUDA_BDF"); if (!v) v = "0000:41:00.0";\n'
                '  strncpy(buf, v, (size_t)(len > 0 ? len - 1 : 0)); if (len > 0) buf[len - 1] = 0; return 0;\n'
                '}\n'
                'int cuDeviceGetAttribute(int *pi, int attr, int dev) { (void)attr; (void)dev; if (pi) *pi = 108; return 0; }\n',
                encoding="utf-8",
            )
            vbin = tdir / "fake_smi_bin"
            vbin.mkdir()
            (vbin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (vbin / "dmesg").chmod(0o755)
            def _run_vl(rows_txt: str, bdf_arg: str, cuda_bdf: str = "0000:41:00.0") -> dict:
                (vbin / "nvidia-smi").write_text(
                    "#!/bin/sh\ncase \"$*\" in\n"
                    f"  *--query-gpu=index,pci.bus_id*) printf '%s\\n' {shlex.quote(rows_txt)}; exit 0 ;;\n"
                    "  *ecc.errors.uncorrected*) echo '0, 0, 0, 0, 0, 0, No'; exit 0 ;;\n"
                    "  *-q) echo '    BAR1 Memory Usage'; echo '        Total : 131072 MiB'; exit 0 ;;\n"
                    "esac\nexit 0\n",
                    encoding="utf-8",
                )
                (vbin / "nvidia-smi").chmod(0o755)
                r = subprocess.run(
                    [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                    env={"PATH": f"{vbin}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(lib_d), "STUB_CUDA_BDF": cuda_bdf},
                    capture_output=True, text=True, check=True,
                )
                return json.loads(r.stdout.strip().splitlines()[-1])

            r41 = "0, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            r41_d32 = "1, 00010000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            rl4 = "0, 00000000:01:00.0, NVIDIA L4, 0x27B810DE, 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            r_other_bad = "1, 00000000:01:00.0, NVIDIA L4, [N/A], 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            has_gcc2 = bool(shutil.which("gcc"))
            if has_gcc2:
                subprocess.run(["gcc", "-shared", "-fPIC", "-O2", str(lib_d / "fc.c"), "-o", str(lib_d / "libcuda.so.1")], check=True)
            else:
                (lib_d / "libcuda.so.1").write_bytes(b"NOT_AN_ELF_STUB\n")
            # Row-parsing and refusal checks run with stub/placeholder libcuda.so.1 already in LD_LIBRARY_PATH
            self.assertFalse(_run_vl(rl4, "")["ok"])
            d_sub = _run_vl(r41_d32, "0000:41:00.0", "00010000:41:00.0")
            self.assertFalse(d_sub["ok"])
            self.assertTrue(any("not found" in e for e in d_sub["errors"]))
            self.assertFalse(_run_vl(r41, "0001:41:00.0")["ok"])
            self.assertFalse(_run_vl(r41, "1:00.0")["ok"])
            self.assertFalse(_run_vl(r41, "141:00.0")["ok"])
            d_amb = _run_vl(r41 + "\n" + r41.replace("0, ", "1, ", 1), "0000:41:00.0")
            self.assertFalse(d_amb["ok"])
            self.assertTrue(any("ambiguous BDF match" in e for e in d_amb["errors"]))
            r17 = ", ".join(r41.split(", ")[:-1])
            for bad_r in (
                "Unable to determine device handle",
                "1, bad-bdf, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
                "0, 00000000:141:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
                "\u0660, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
                "1, 00000000:61:00.0, NVIDIA A100 80GB PCIe, [N/A], 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
                r17,
                r41 + ", extra",
            ):
                d_b = _run_vl(bad_r, "")
                self.assertFalse(d_b["ok"], f"bad row must fail: {bad_r!r}")
                self.assertEqual(d_b["checks"], {})
                self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_b["errors"]), f"wrong err for {bad_r!r}: {d_b['errors']}")
            # Auto mode with valid target + unreadable sibling MUST abort before CUDA/checks
            d_auto_bad = _run_vl(r41 + "\n" + r_other_bad, "")
            self.assertFalse(d_auto_bad["ok"])
            self.assertEqual(d_auto_bad["checks"], {})
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_auto_bad["errors"]))
            # Free-text warning or error naming the target BDF under --bdf MUST fail closed
            for target_warn in (
                "WARNING: infoROM is corrupted at gpu 0000:41:00.0",
                "Unable to determine the device handle for GPU0000:41:00.0: Unknown Error",
            ):
                d_tw = _run_vl(target_warn + "\n" + r41, "41:00.0")
                self.assertFalse(d_tw["ok"], f"target warning must fail: {target_warn}")
                self.assertEqual(d_tw["checks"], {})
                self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_tw["errors"]))
            # Target absent alongside unrelated bad row preserves "target BDF not found"
            d_abs = _run_vl(r_other_bad, "41:00.0")
            self.assertFalse(d_abs["ok"])
            self.assertTrue(any("target BDF not found" in e for e in d_abs["errors"]))
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_abs["errors"]))

            if not has_gcc2:
                self.skipTest("gcc not installed")
            self.assertTrue(_run_vl(r41 + "\n" + r41_d32, "00010000:41:00.0", "00010000:41:00.0")["ok"])
            self.assertTrue(_run_vl(r41 + "\n" + rl4, "")["ok"])
            self.assertTrue(_run_vl(r41 + "\n" + r_other_bad, "0000:41:00.0")["ok"])
            self.assertTrue(_run_vl(r41 + "\nUnable to determine the device handle for GPU0000:61:00.0: Unknown Error", "41:00.0")["ok"])


    def test_verify_live_bdf_special_config_prompt_eof_and_guard(self) -> None:
        """Cover VERIFY_LIVE_PY upper-case/domainless/8-hex/PCI:/GPU: attribution, special /dev/null
        config parity (no config-root split, no overwrite of real profile), _prompt_line EOF exit
        after repeated -1 returns, and conftest hardware audit guard."""
        import io
        import shlex
        import cimp as cimp_mod
        import cimp_a100 as ca
        import cimp_ui
        import cimp_update

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            # 1. VERIFY_LIVE_PY: upper-case hex, domainless, 8-hex domain, PCI:/GPU:/BDF: prefixes
            vbin = tdir / "smi_bin"
            vbin.mkdir()
            (vbin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (vbin / "dmesg").chmod(0o755)
            vlib = tdir / "cuda_stub"
            vlib.mkdir()
            (vlib / "libcuda.so.1").write_bytes(b"NOT_AN_ELF_STUB\n")

            def _run_vl(rows_txt: str, bdf_arg: str) -> dict:
                (vbin / "nvidia-smi").write_text(
                    "#!/bin/sh\ncase \"$*\" in\n"
                    f"  *--query-gpu=index,pci.bus_id*) printf '%s\\n' {shlex.quote(rows_txt)}; exit 0 ;;\n"
                    "esac\nexit 0\n",
                    encoding="utf-8",
                )
                (vbin / "nvidia-smi").chmod(0o755)
                r = subprocess.run(
                    [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                    env={"PATH": f"{vbin}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(vlib)},
                    capture_output=True, text=True, check=True,
                )
                return json.loads(r.stdout.strip().splitlines()[-1])

            r41 = "0, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            r4a = "0, 00000000:4A:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            r_dom8 = "0, 00010000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
            d_v61 = _run_vl("WARNING: ECC fault on 0000:4A:00.0\n" + r4a, "0000:4a:00.0")
            self.assertFalse(d_v61["ok"])
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_v61["errors"]), d_v61["errors"])
            for line in (
                "WARNING: fault on 41:00.0",
                "WARNING: fault on PCI:0000:41:00.0",
                "WARNING: fault on GPU:0000:41:00.0",
                "WARNING: fault on BDF:0000:41:00.0",
                "WARNING: fault on PCI:41:00.0",
            ):
                d_w = _run_vl(line + "\n" + r41, "0000:41:00.0")
                self.assertFalse(d_w["ok"], line)
                self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_w["errors"]), d_w["errors"])
            d_d8 = _run_vl("WARNING: fault on 00010000:41:00.0\n" + r_dom8, "00010000:41:00.0")
            self.assertFalse(d_d8["ok"])
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_d8["errors"]))
            d_d8_other = _run_vl("WARNING: fault on 00010000:41:00.0\n" + r41, "0000:41:00.0")
            self.assertFalse(any("unreadable nvidia-smi row" in e for e in d_d8_other["errors"]))

            # 2. Special /dev/null config parity: no config-root split & no writes to real profile
            real_home = tdir / "home"
            real_prof = real_home / ".config" / "cimp" / "profiles" / "default"
            real_prof.mkdir(parents=True)
            (real_prof / "ssh_config").write_text("HostName keep.local\n", encoding="utf-8")
            sym_null = tdir / "sym_null"
            sym_null.symlink_to("/dev/null")
            for cfg_v in ("/dev/null", "//dev/null", "/dev/./null", str(sym_null), "/dev/zero"):
                with mock.patch.dict(os.environ, {"HOME": str(real_home), "CIMP_CONFIG": cfg_v}, clear=False):
                    os.environ.pop("CIMP_CONFIG_DIR", None)
                    self.assertTrue(cimp_mod._is_null_or_special_config())
                    self.assertEqual(
                        os.path.normpath(os.path.dirname(os.path.dirname(cimp_mod.profile_dir("default")))),
                        os.path.normpath(str(cimp_update._cimp_config_root())),
                    )
                    self.assertIsNone(cimp_mod.load_file())
                    buf = io.StringIO()
                    with mock.patch("sys.stdout", buf):
                        eff_chk, _, cards_chk = cimp_mod.resolve("default")
                        with mock.patch.object(cimp_mod, "generate", side_effect=AssertionError("special config must not call generate")): cimp_mod.run_checks("default", eff_chk, cards_chk)
            self.assertEqual((real_prof / "ssh_config").read_text(encoding="utf-8"), "HostName keep.local\n")

            # 3. _prompt_line exits cleanly after repeated -1 (EOF) returns without spinning
            class _EofScr:
                def __init__(self):
                    self.calls = 0
                def timeout(self, _v): pass
                def keypad(self, _v): pass
                def getmaxyx(self): return (24, 80)
                def addnstr(self, *a, **k): pass
                def addstr(self, *a, **k): pass
                def move(self, *a, **k): pass
                def refresh(self): pass
                def getch(self):
                    self.calls += 1
                    if self.calls > 64:
                        raise AssertionError("_prompt_line spun on repeated -1")
                    return -1
            scr = _EofScr()
            with mock.patch.object(cimp_ui.curses, "flushinp"),                  mock.patch.object(cimp_ui.curses, "noecho"),                  mock.patch.object(cimp_ui.curses, "curs_set"):
                res_eof = cimp_ui._prompt_line(scr, "TestEOF")
            self.assertEqual(res_eof, "")
            self.assertEqual(scr.calls, 16)

            # 4. conftest.py hardware audit guard blocks host PCI sysfs, /dev/nvidia*, and /run/lock/vfi-burn.lock
            if os.environ.get("PYTEST_CURRENT_TEST"):
                for forbidden in ("/sys/bus/pci/devices/0000:02:00.0/power/control", "/dev/nvidia0", "/run/lock/vfi-burn.lock"):
                    with self.assertRaises(PermissionError):
                        open(forbidden, "rb")

if __name__ == "__main__":
    unittest.main()
