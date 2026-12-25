"""Tests for b128-demo Kit 2: DHCP IP-shift in cimp cycle, cimp.cmd WSL launcher,
compact first-screen telemetry modal, shallow-clone build string, and stall-hold text."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)

import argparse
import fcntl
import contextlib
import io
import json
import os
import pty
import re
import select
import shlex
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
CIMP_DIR = REPO / "tools" / "cimp"
HUNTER_DIR = REPO / "tools" / "hunter"
for d in (CIMP_DIR, HUNTER_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import cimp as cimp_mod  # noqa: E402
import cimp_demo  # noqa: E402
import cimp_plan as cp_mod  # noqa: E402
import cimp_setup  # noqa: E402
import cimp_update as cupd  # noqa: E402
import goldilocks_hunt as gh  # noqa: E402

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[=>]")


def _strip_ansi(raw: str) -> str:
    return _ANSI_RE.sub("", raw)


class TestCycleDhcpShift(unittest.TestCase):
    """Verify cimp cycle finds a DHCP-moved bench by known MAC + pinned host key and never accepts a different key."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="cimp-cycle-dhcp-")
        self.root = Path(self._td.name)
        self.cfg_path = self.root / "config" / "config.json"
        self.bs_dir = self.root / "bench-state"
        self.bs_dir.mkdir(mode=0o700)
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cfg_path.write_text(json.dumps({
            "version": 1,
            "default_profile": "travel",
            "profiles": {
                "travel": {
                    "bench_host": "192.0.2.81",
                    "bench_addr": "192.0.2.81",
                    "bench_mac": "00:00:5e:00:53:01",
                    "wol_mac": "00:00:5e:00:53:01",
                    "bench_host_key_alias": "192.0.2.81",
                    "ssh_host_keys": "strict",
                    "power": "wol",
                },
            },
        }), encoding="utf-8")
        self._env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG": str(self.cfg_path),
            "CIMP_BENCH_STATE_DIR": str(self.bs_dir),
            "CIMP_TELEMETRY": "0",
            "DO_NOT_TRACK": "1",
        }, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._td.cleanup()

    def test_dhcp_probe_helper_distinguishes_verified_move_and_host_key_mismatch(self) -> None:
        out_json = self.root / "probe.json"
        with mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
            "ok": True, "changed": True, "ip": "192.0.2.101", "previous": "192.0.2.81",
            "mac": "00:00:5e:00:53:01", "alias": "192.0.2.81", "detail": "strict host key matched",
        }):
            rc = cimp_setup.run_cycle_dhcp_probe(cimp_mod, "travel", str(out_json))
        self.assertEqual(rc, 0)
        d = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(d["status"], "moved")
        self.assertEqual(d["ip"], "192.0.2.101")
        self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)

        out_bad = self.root / "probe-bad.json"
        with mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
            "ok": False, "mac": "00:00:5e:00:53:01", "candidates": ["192.0.2.101"],
            "detail": "strict host-key/identity check failed for 192.0.2.101 (Host key verification failed)",
        }):
            rc2 = cimp_setup.run_cycle_dhcp_probe(cimp_mod, "travel", str(out_bad))
        self.assertEqual(rc2, 2)
        d2 = json.loads(out_bad.read_text(encoding="utf-8"))
        self.assertEqual(d2["status"], "host_key_mismatch")
        self.assertIn("192.0.2.101", d2["candidates"])

    def test_cmd_cycle_offers_to_save_verified_moved_ip_and_refuses_different_host_key(self) -> None:
        # 1. Verified DHCP move -> interactive "y" saves new IP and completes cold-cycle verification
        def _fake_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "bash" and "cycle.sh" in cmd[1]:
                res_p = (kwargs.get("env") or {}).get("CIMP_DHCP_RESULT_FILE")
                if res_p:
                    Path(res_p).write_text(json.dumps({
                        "status": "moved",
                        "ip": "192.0.2.101",
                        "previous": "192.0.2.81",
                        "mac": "00:00:5e:00:53:01",
                        "alias": "192.0.2.81",
                        "detail": "strict host key matched",
                    }), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 8, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def _fake_find_save(_prof, _eff, _cards, update_config=False):
            if update_config:
                data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                data["profiles"]["travel"]["bench_host"] = "192.0.2.101"
                data["profiles"]["travel"]["bench_addr"] = "192.0.2.101"
                self.cfg_path.write_text(json.dumps(data), encoding="utf-8")
            return {
                "ok": True, "changed": True, "updated": bool(update_config),
                "ip": "192.0.2.101", "previous": "192.0.2.81",
                "mac": "00:00:5e:00:53:01", "alias": "192.0.2.81", "detail": "matched",
            }

        out, err = io.StringIO(), io.StringIO()
        out.isatty = lambda: True  # type: ignore[method-assign]
        a = argparse.Namespace(profile="travel", yes=True, save_moved_ip=False)
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch("builtins.input", return_value="y"),
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cp_mod, "bmc_recorded_mac_check", return_value=(True, "")),
            mock.patch.object(cp_mod, "enforce_bench_gate", return_value={"ok": True, "eff_live": cimp_mod.resolve("travel")[0], "live_macs": ["00:00:5e:00:53:01"], "identity": {"live_macs": ["00:00:5e:00:53:01"]}}),
            mock.patch.object(cp_mod, "read_bench_boot_id", side_effect=["boot-before-001", "boot-after-002"]),
            mock.patch.object(cp_mod, "record_cold_cycle", return_value={}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", side_effect=_fake_find_save),
            mock.patch.object(subprocess, "run", side_effect=_fake_run),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_mod.cmd_cycle(a)
        self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
        self.assertIn("BENCH MOVED VIA DHCP", out.getvalue())
        self.assertIn("192.0.2.101", out.getvalue())
        self.assertEqual(json.loads(self.cfg_path.read_text(encoding="utf-8"))["profiles"]["travel"]["bench_host"], "192.0.2.101")

        # 2. Host key mismatch on new IP -> REFUSED loudly, config NEVER mutated
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["profiles"]["travel"]["bench_host"] = "192.0.2.81"
        self.cfg_path.write_text(json.dumps(data), encoding="utf-8")

        def _fake_run_mismatch(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "bash" and "cycle.sh" in cmd[1]:
                res_p = (kwargs.get("env") or {}).get("CIMP_DHCP_RESULT_FILE")
                if res_p:
                    Path(res_p).write_text(json.dumps({
                        "status": "host_key_mismatch",
                        "candidates": ["192.0.2.101"],
                        "mac": "00:00:5e:00:53:01",
                        "detail": "Host key verification failed",
                    }), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        out2, err2 = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cp_mod, "bmc_recorded_mac_check", return_value=(True, "")),
            mock.patch.object(cp_mod, "enforce_bench_gate", return_value={"ok": True, "eff_live": cimp_mod.resolve("travel")[0], "live_macs": ["00:00:5e:00:53:01"], "identity": {"live_macs": ["00:00:5e:00:53:01"]}}),
            mock.patch.object(cp_mod, "read_bench_boot_id", return_value="boot-before-001"),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_mismatch),
            redirect_stdout(out2),
            redirect_stderr(err2),
        ):
            rc2 = cimp_mod.cmd_cycle(a)
        self.assertEqual(rc2, 1)
        self.assertIn("REFUSED", out2.getvalue())
        self.assertIn("different host key", out2.getvalue().lower())
        self.assertEqual(json.loads(self.cfg_path.read_text(encoding="utf-8"))["profiles"]["travel"]["bench_host"], "192.0.2.81")



    def test_power_sh_exits_8_when_dhcp_check_finds_moved_bench(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cimp-pow8-") as td:
            tdir = Path(td)
            fake_bin = tdir / "bin"
            fake_bin.mkdir(mode=0o700)
            for name, body in (
                ("ssh", "#!/bin/sh\nexit 255\n"),
                ("ping", "#!/bin/sh\nexit 1\n"),
                ("sleep", "#!/bin/sh\nexit 0\n"),
            ):
                f = fake_bin / name
                f.write_text(body, encoding="utf-8")
                os.chmod(f, 0o700)
            helper = tdir / "dhcp_helper.py"
            helper.write_text(
                "import json, sys\n"
                "out = sys.argv[sys.argv.index('--out') + 1]\n"
                "open(out, 'w').write(json.dumps({'status': 'moved', 'ip': '192.0.2.101'}))\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            res_f = tdir / "moved.json"
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
            env["CIMP_DHCP_CHECK_PY"] = sys.executable
            env["CIMP_DHCP_CHECK_SCRIPT"] = str(helper)
            env["CIMP_DHCP_CHECK_PROFILE"] = "travel"
            env["CIMP_DHCP_RESULT_FILE"] = str(res_f)
            script = (
                f"BENCH_SSH=cimp-bench BENCH_ADDR=192.0.2.81 POWER=manual OFFWAIT=1 MANUAL_WAIT=40; "
                f". {str(REPO / 'tools' / 'runner' / 'power.sh')!r}; power_cycle test"
            )
            p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(p.returncode, 8, p.stdout + p.stderr)
            self.assertIn("moved via DHCP", p.stdout)
            self.assertEqual(json.loads(res_f.read_text(encoding="utf-8"))["ip"], "192.0.2.101")


class TestShallowCloneBuildNumber(unittest.TestCase):
    """Verify a depth-1 shallow clone reports 'unknown (shallow clone)' instead of b1."""

    def test_depth1_clone_reports_unknown_shallow_clone_never_b1(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cimp-shallow-") as td:
            src_repo = Path(td) / "src"
            shallow_repo = Path(td) / "shallow"
            src_repo.mkdir()
            env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
                       GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", HOME=str(td), XDG_CONFIG_HOME=str(td))
            subprocess.run(["git", "init", "-q", str(src_repo)], check=True, env=env)
            for idx in range(3):
                (src_repo / f"f{idx}.txt").write_text(f"commit {idx}\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(src_repo), "add", "."], check=True, env=env)
                subprocess.run(["git", "-C", str(src_repo), "commit", "-q", "-m", f"c{idx}"], check=True, env=env)

            # Clone via file:// URL so --depth 1 actually creates a shallow clone.
            subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{src_repo}", str(shallow_repo)], check=True, env=env)

            with mock.patch.dict(os.environ, {"HOME": str(td), "XDG_CONFIG_HOME": str(td),
                                              "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}):
                info = cupd.local_build_info(shallow_repo)
                full_info = cupd.local_build_info(src_repo)
            self.assertTrue(info["shallow"])
            self.assertEqual(info["build_num"], 0)
            self.assertIn("unknown (shallow clone)", info["display"])
            self.assertIn("unknown (shallow clone)", info["short_display"])
            self.assertNotIn("b1 ", info["display"])
            self.assertNotIn("b1(", info["display"])
            self.assertFalse(full_info["shallow"])
            self.assertEqual(full_info["build_num"], 3)
            self.assertIn("b3", full_info["display"])


class TestWindowsLauncherAndBrowserHelper(unittest.TestCase):
    """Verify cimp.cmd launcher rules (CRLF, missing WSL/distro handling, zero silent installs, browser open)."""

    def test_cimp_cmd_structure_crlf_and_no_silent_install(self) -> None:
        cmd_path = REPO / "cimp.cmd"
        self.assertTrue(cmd_path.is_file(), "cimp.cmd missing at repo root")
        raw = cmd_path.read_bytes()
        self.assertIn(b"\r\n", raw, "cimp.cmd must use Windows CRLF line endings")
        text = raw.decode("ascii")
        self.assertIn("where wsl.exe", text)
        self.assertIn("wsl.exe -- true", text)
        self.assertIn("--open", text)
        self.assertIn("--open-browser", text)
        self.assertIn("cols=120 lines=40", text)
        # Ensure `wsl --install` NEVER executes (only appears inside `echo` guidance lines)
        for ln in text.splitlines():
            stripped = ln.strip().lower()
            if "--install" in stripped:
                self.assertTrue(stripped.startswith("echo "), f"silent install command found in cimp.cmd: {ln!r}")

    def test_open_loopback_browser_rejects_non_loopback_and_uses_wsl_cmd(self) -> None:
        with self.assertRaises(ValueError):
            cimp_demo.open_loopback_browser("http://192.0.2.42:8766/")
        with self.assertRaises(ValueError):
            cimp_demo.open_loopback_browser("https://example.com/")
        with (
            mock.patch.object(cimp_demo, "_is_wsl", return_value=True),
            mock.patch("shutil.which", side_effect=lambda x: "/mnt/c/Windows/System32/cmd.exe" if x == "cmd.exe" else None),
            mock.patch.object(subprocess, "Popen") as m_popen,
        ):
            ok = cimp_demo.open_loopback_browser("http://127.0.0.1:8766/")
        self.assertTrue(ok)
        m_popen.assert_called_once()
        self.assertEqual(m_popen.call_args[0][0], ["cmd.exe", "/c", "start", "", "http://127.0.0.1:8766/"])


class TestCompactFirstScreenTelemetryAndStallHold(unittest.TestCase):
    """Verify compact opt-in telemetry prompt at 120x40 with [D] details toggle, plus static-plan stall-hold text."""

    def test_first_screen_telemetry_modal_compact_and_details_toggle_at_120x40(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cimp-telem-pty-") as td:
            cfg = Path(td) / "config.json"
            cfg.write_text(json.dumps({
                "version": 1,
                "default_profile": "demo120",
                "profiles": {"demo120": {"bench_host": "192.0.2.10", "bench_mac": "00:00:5e:00:53:01"}},
            }), encoding="utf-8")
            master_fd, slave_fd = pty.openpty()
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
            env = dict(os.environ, TERM="xterm-256color", CIMP_CONFIG=str(cfg), CIMP_PROFILE="demo120")
            env.pop("DO_NOT_TRACK", None)
            env.pop("CIMP_TELEMETRY", None)
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "tools" / "cimp" / "cimp.py"), "start", "--mode", "8g"],
                stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, env=env, close_fds=True,
            )
            os.close(slave_fd)

            def _read_some(wait_s: float = 0.8) -> str:
                chunks = []
                deadline = time.monotonic() + wait_s
                while time.monotonic() < deadline:
                    r, _, _ = select.select([master_fd], [], [], 0.08)
                    if not r:
                        if chunks:
                            break
                        continue
                    try:
                        data = os.read(master_fd, 65536)
                        if not data:
                            break
                        chunks.append(data.decode("utf-8", errors="replace"))
                    except OSError:
                        break
                return _strip_ansi("".join(chunks))

            try:
                first = _read_some(2.5)
                self.assertIn("Default is OFF", first)
                self.assertIn("[D]", first)
                # Full PMBus field dump is hidden behind [D] on the compact first screen
                self.assertNotIn("PMBus regs", first)

                # Press [D] to reveal full details
                os.write(master_fd, b"d")
                details = _read_some(1.0)
                self.assertIn("PMBus regs", details)

                # Press Enter (default = keep OFF), then Q to exit cleanly
                os.write(master_fd, b"\r")
                _read_some(0.7)
                os.write(master_fd, b"q")
                proc.wait(timeout=8)
                self.assertEqual(proc.returncode, 0)

                saved = json.loads(cfg.read_text(encoding="utf-8"))
                self.assertEqual((saved.get("telemetry") or {}).get("consent"), "disabled")
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_static_plan_stall_hold_never_classifies_as_goldilocks(self) -> None:
        out = ">>> STALL DSOV0 HELD (card t): a goldilocks signature (DSOV 0, CRC 0x55, full mask) while GFW is stalled"
        what, step, text = gh.classify_boot(out, 15)
        self.assertEqual(what, "partial")
        self.assertIsNone(step)
        self.assertIn("STALL DSOV0 HELD", text)



class TestCycleWakeRecoveryWindowsAndWolUi(unittest.TestCase):
    """Cover C1 (unreachable != host_key_mismatch), C2 (keep-waiting prompt), W1/W2 (.gitattributes & cimp.cmd), and Stage 1 WoL [P]."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="cimp-c1c2-")
        self.root = Path(self._td.name)
        self.cfg_path = self.root / "config" / "config.json"
        self.bs_dir = self.root / "bench-state"
        self.bs_dir.mkdir(mode=0o700)
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cfg_path.write_text(json.dumps({
            "version": 1,
            "default_profile": "travel",
            "profiles": {
                "travel": {
                    "bench_host": "192.0.2.81",
                    "bench_addr": "192.0.2.81",
                    "bench_mac": "00:00:5e:00:53:01",
                    "wol_mac": "00:00:5e:00:53:01",
                    "wol_broadcast": "192.0.2.255",
                    "bench_host_key_alias": "192.0.2.81",
                    "ssh_host_keys": "strict",
                    "power": "wol",
                },
            },
        }), encoding="utf-8")
        self._env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG": str(self.cfg_path),
            "CIMP_BENCH_STATE_DIR": str(self.bs_dir),
            "CIMP_TELEMETRY": "0",
            "DO_NOT_TRACK": "1",
        }, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._td.cleanup()

    def test_c1_unreachable_bench_never_reported_as_host_key_mismatch(self) -> None:
        # 1. Classifier distinguishes unreachable vs real host-key mismatch
        self.assertEqual(
            cimp_mod._classify_ssh_probe_error("ssh: connect to host 192.0.2.81 port 22: Connection timed out"),
            "unreachable",
        )
        self.assertEqual(
            cimp_mod._classify_ssh_probe_error("ssh: connect to host 192.0.2.81 port 22: No route to host"),
            "unreachable",
        )
        self.assertEqual(
            cimp_mod._classify_ssh_probe_error("Host key verification failed."),
            "host_key_mismatch",
        )

        # 2. run_cycle_dhcp_probe returns rc=1 (NOT rc=2 host_key_mismatch) when stale neigh IP is unreachable
        out_json = self.root / "stale.json"
        with mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
            "ok": False, "mac": "00:00:5e:00:53:01", "candidates": ["192.0.2.99"],
            "failure_kind": "unreachable", "mismatch_candidates": [],
            "detail": "strict host-key/identity check failed for 192.0.2.99 (ssh: connect to host 192.0.2.99 port 22: Connection timed out)",
        }):
            rc = cimp_setup.run_cycle_dhcp_probe(cimp_mod, "travel", str(out_json))
        self.assertEqual(rc, 1)
        self.assertFalse(out_json.exists())

        # 3. cmd_cycle timeout prints wake checks (NOT host-key mismatch refusal)
        def _fake_timeout(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "bash" and "cycle.sh" in cmd[1]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        out, err = io.StringIO(), io.StringIO()
        a = argparse.Namespace(profile="travel", yes=True, save_moved_ip=False)
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=False),
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cp_mod, "bmc_recorded_mac_check", return_value=(True, "")),
            mock.patch.object(cp_mod, "enforce_bench_gate", return_value={"ok": True, "eff_live": cimp_mod.resolve("travel")[0], "live_macs": ["00:00:5e:00:53:01"], "identity": {"live_macs": ["00:00:5e:00:53:01"]}}),
            mock.patch.object(cp_mod, "read_bench_boot_id", return_value="boot-before-001"),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
                "ok": False, "mac": "00:00:5e:00:53:01", "candidates": ["192.0.2.81"],
                "failure_kind": "unreachable", "mismatch_candidates": [],
                "detail": "strict host-key/identity check failed for 192.0.2.81 (ssh: connect to host 192.0.2.81 port 22: No route to host)",
            }),
            mock.patch.object(subprocess, "run", side_effect=_fake_timeout),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc_c = cimp_mod.cmd_cycle(a)
        self.assertEqual(rc_c, 1)
        txt = out.getvalue()
        self.assertIn("was not found", txt.lower())
        self.assertIn("wake checks", txt.lower())
        self.assertIn("erp", txt.lower())
        self.assertIn("power button", txt.lower())
        self.assertIn("dhcp reservation", txt.lower())
        self.assertNotIn("host-key", txt.lower())

    def test_c2_cmd_cycle_offers_keep_waiting_and_records_cold_cycle_receipt(self) -> None:
        def _fake_timeout(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "bash" and "cycle.sh" in cmd[1]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        rec_calls = []
        out, err = io.StringIO(), io.StringIO()
        out.isatty = lambda: True  # type: ignore[method-assign]
        a = argparse.Namespace(profile="travel", yes=True, save_moved_ip=False)
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch("builtins.input", return_value="y"),
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cp_mod, "bmc_recorded_mac_check", return_value=(True, "")),
            mock.patch.object(cp_mod, "enforce_bench_gate", return_value={"ok": True, "eff_live": cimp_mod.resolve("travel")[0], "live_macs": ["00:00:5e:00:53:01"], "identity": {"live_macs": ["00:00:5e:00:53:01"]}}),
            mock.patch.object(cp_mod, "read_bench_boot_id", side_effect=["boot-before-001", "boot-after-002"]),
            mock.patch.object(cp_mod, "record_cold_cycle", side_effect=lambda *args, **kw: rec_calls.append(args) or {}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "candidates": [], "failure_kind": "unreachable", "detail": "no ARP"}),
            mock.patch.object(cimp_mod, "_cycle_manual_wait_for_boot", return_value={"status": "up", "boot_id": "boot-after-002"}),
            mock.patch.object(subprocess, "run", side_effect=_fake_timeout),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_mod.cmd_cycle(a)
        self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
        self.assertIn("COLD CYCLE VERIFIED", out.getvalue())
        self.assertEqual(len(rec_calls), 1)


    def test_c3_discover_sweeps_local_lan_when_neigh_empty_or_stale_old_ip(self) -> None:
        """C1/C3: neighbor table starts empty or holds only stale old IP; bounded /24 sweep populates new IP and orders live port-22 host first."""
        mac = "00:00:5e:00:53:01"
        # Case A: neighbor table starts empty; after port-22 sweep it contains the new DHCP IP
        neigh_state = {"swept": False}

        def _fake_sweep(*_a, **_kw):
            neigh_state["swept"] = True
            return {"192.0.2.104"}, True

        def _fake_run_empty(cmd, *args, **kwargs):
            if cmd == ["ip", "-4", "neigh", "show"]:
                if neigh_state["swept"]:
                    return subprocess.CompletedProcess(cmd, 0, f"192.0.2.104 dev eth0 lladdr {mac} REACHABLE\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"),
            mock.patch.object(cimp_mod, "sweep_local_lan_ssh_port22", side_effect=_fake_sweep),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_empty),
        ):
            ips = cimp_mod.discover_bench_ip_by_mac(mac)
        self.assertTrue(neigh_state["swept"])
        self.assertEqual(ips, ["192.0.2.104"])

        # Case B: neighbor table holds stale old IP (.81) BEFORE sweep; after sweep it holds both stale .81 and live .104
        # Live port-22 host (.104) MUST be ordered first before stale .81!
        neigh_state["swept"] = False

        def _fake_run_stale(cmd, *args, **kwargs):
            if cmd == ["ip", "-4", "neigh", "show"]:
                if neigh_state["swept"]:
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        f"192.0.2.81 dev eth0 lladdr {mac} STALE\n"
                        f"192.0.2.104 dev eth0 lladdr {mac} REACHABLE\n",
                        "",
                    )
                return subprocess.CompletedProcess(cmd, 0, f"192.0.2.81 dev eth0 lladdr {mac} STALE\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"),
            mock.patch.object(cimp_mod, "sweep_local_lan_ssh_port22", side_effect=_fake_sweep),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_stale),
        ):
            ips2 = cimp_mod.discover_bench_ip_by_mac(mac)
        self.assertEqual(ips2, ["192.0.2.104", "192.0.2.81"])

        # End-to-end find_bench_by_mac skips dead stale .81 and verifies moved .104 via strict host key + NIC check
        def _fake_verify(ip, alias, eff, prof, *, verify_identity=False):
            if ip == "192.0.2.104":
                return True, "strict host key + permanent NIC identity matched"
            return False, "ssh: connect to host 192.0.2.81 port 22: No route to host"

        eff, _src, cards = cimp_mod.resolve("travel")
        with (
            mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"),
            mock.patch.object(cimp_mod, "sweep_local_lan_ssh_port22", side_effect=_fake_sweep),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_stale),
            mock.patch.object(cimp_mod, "verify_bench_host_key_strict", side_effect=_fake_verify),
        ):
            res = cimp_mod.find_bench_by_mac("travel", eff, cards, update_config=False)
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])
        self.assertEqual(res["ip"], "192.0.2.104")


    def test_c1_sweep_rate_limited_to_15s_window(self) -> None:
        cimp_mod._LAST_LAN_SWEEP_T = 0.0
        cimp_mod._LAST_LAN_SWEEP_IPS = set()
        calls = {"n": 0}

        def _fake_targets(max_ifaces=2):
            calls["n"] += 1
            return ["192.0.2.104"]

        class _FakeSock:
            def settimeout(self, _t):
                pass
            def connect_ex(self, _addr):
                return 0
            def close(self):
                pass

        with (
            mock.patch.dict(os.environ, {"CIMP_DISABLE_LAN_SWEEP": "0", "CIMP_ALLOW_LAN_SWEEP_IN_TESTS": "1"}),
            mock.patch.object(cimp_mod, "_local_private_ipv4_targets", side_effect=_fake_targets),
            mock.patch("socket.socket", return_value=_FakeSock()),
        ):
            ips1, swept1 = cimp_mod.sweep_local_lan_ssh_port22(min_interval_s=15.0)
            ips2, swept2 = cimp_mod.sweep_local_lan_ssh_port22(min_interval_s=15.0)
            ips3, swept3 = cimp_mod.sweep_local_lan_ssh_port22(min_interval_s=15.0, force=True)
        self.assertTrue(swept1)
        self.assertEqual(ips1, {"192.0.2.104"})
        self.assertFalse(swept2, "second sweep within 15s must be rate-limited")
        self.assertEqual(ips2, {"192.0.2.104"})
        self.assertTrue(swept3)
        self.assertEqual(calls["n"], 2)

    def test_w1_w2_gitattributes_and_cimp_cmd_no_findstr_and_crlf_detector(self) -> None:
        ga = (REPO / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("* text=auto eol=lf", ga)
        self.assertIn("cimp text eol=lf", ga)
        self.assertIn("*.cmd text eol=crlf", ga)

        raw = (REPO / "cimp.cmd").read_bytes()
        self.assertIn(b"\r\n", raw)
        txt = raw.decode("utf-8")
        self.assertNotIn("findstr", txt.lower(), "cimp.cmd must not use findstr (causes FINDSTR: /- ignored)")
        self.assertIn("od -An -tx1", txt)
        self.assertIn("core.autocrlf=true", txt)
        self.assertIn('"%%~A"=="-h"', txt)
        self.assertIn('"%%~A"=="--json"', txt)

    def test_stage1_wol_power_on_sends_magic_packet_and_labels_wol(self) -> None:
        import collections
        import cimp_ui as ui  # noqa: E402

        st = ui.UIState(cimp_mod, "travel", start_stage=1)
        sent: list[tuple[bytes, tuple[str, int]]] = []

        class _FakeSock:
            def setsockopt(self, *_a):
                pass
            def sendto(self, data, addr):
                sent.append((data, addr))
                return len(data)
            def close(self):
                pass

        with (
            mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")),
            mock.patch.object(st, "hunt_alive", return_value=False),
            mock.patch.object(st, "_controller_lock_busy", return_value=False),
            mock.patch.object(st, "_armed_or_cold_cycle_required", return_value=False),
            mock.patch.object(st, "has_active_hold", return_value=False),
            mock.patch("socket.socket", return_value=_FakeSock()),
        ):
            ok = st.power_on_bench()
        self.assertTrue(ok)
        want_pkt = b"\xff" * 6 + bytes.fromhex("00005e005301") * 16
        self.assertEqual(
            sent,
            [
                (want_pkt, ("192.0.2.255", 9)),
                (want_pkt, ("192.0.2.255", 7)),
                (want_pkt, ("255.255.255.255", 9)),
                (want_pkt, ("255.255.255.255", 7)),
            ],
        )
        self.assertIn("Wake-on-LAN magic packet sent", st.status_msg)

        # Stage 1 screen shows WoL Wake instead of IPMI ON
        class _FakeScr:
            def __init__(self, h, w):
                self.h, self.w = h, w
                self.grid = [[" "] * w for _ in range(h)]
            def getmaxyx(self):
                return (self.h, self.w)
            def addnstr(self, y, x, s, n, _a=0):
                if 0 <= y < self.h:
                    for i, ch in enumerate(str(s)[:min(n, self.w - x)]):
                        if 0 <= x + i < self.w:
                            self.grid[y][x + i] = ch
            def addstr(self, y, x, s, _a=0):
                self.addnstr(y, x, s, self.w - x, _a)
            def text(self):
                return "\n".join("".join(r).rstrip() for r in self.grid)

        scr = _FakeScr(40, 120)
        col = collections.defaultdict(int)
        top, bot = ui._draw_header_and_footer(scr, st, col, "[P]Wake")
        ui._draw_stage1(scr, st, col, top, bot)
        canvas = scr.text()
        self.assertIn("[P] WoL Wake", canvas)
        self.assertNotIn("[P] IPMI ON", canvas)

    def test_f1_lan_sweep_blocked_by_default_in_test_harness(self) -> None:
        cimp_mod._LAST_LAN_SWEEP_T = 0.0
        cimp_mod._LAST_LAN_SWEEP_IPS = set()
        with (
            mock.patch.object(cimp_mod, "_local_private_ipv4_targets", side_effect=AssertionError("must not enumerate LAN interfaces in tests")),
            mock.patch("socket.socket", side_effect=AssertionError("must not open LAN sweep sockets in tests")),
        ):
            ips, swept = cimp_mod.sweep_local_lan_ssh_port22(force=True)
            self.assertEqual((ips, swept), (set(), False))
            # Even if a test clears CIMP_DISABLE_LAN_SWEEP from os.environ, the harness guard still blocks real sweeps.
            with mock.patch.dict(os.environ, {}, clear=True):
                ips2, swept2 = cimp_mod.sweep_local_lan_ssh_port22(force=True)
                self.assertEqual((ips2, swept2), (set(), False))

    def test_h5_detect_wsl_nat_mode_and_not_found_guidance(self) -> None:
        nat_out = "2: eth0    inet 172.26.112.1/20 brd 172.26.127.255 scope global eth0\n"
        mirrored_out = "2: eth0    inet 192.0.2.40/24 brd 192.0.2.255 scope global eth0\n"
        mixed_out = nat_out + "3: eth1    inet 192.0.2.40/24 brd 192.0.2.255 scope global eth1\n"

        # WSL + NAT-only interface -> detected, advises networkingMode=mirrored + wsl --shutdown
        is_nat, msg = cimp_mod.detect_wsl_nat_mode("192.0.2.79", is_wsl_override=True, ip_addr_stdout=nat_out)
        self.assertTrue(is_nat)
        self.assertIn("networkingMode=mirrored", msg)
        self.assertIn(".wslconfig", msg)
        self.assertIn("wsl --shutdown", msg)

        # WSL mirrored or mixed LAN -> not flagged
        self.assertEqual(cimp_mod.detect_wsl_nat_mode("192.0.2.79", is_wsl_override=True, ip_addr_stdout=mirrored_out), (False, ""))
        self.assertEqual(cimp_mod.detect_wsl_nat_mode("192.0.2.79", is_wsl_override=True, ip_addr_stdout=mixed_out), (False, ""))
        # Non-WSL Linux with 172.x -> not flagged
        self.assertEqual(cimp_mod.detect_wsl_nat_mode("192.0.2.79", is_wsl_override=False, ip_addr_stdout=nat_out), (False, ""))
        # WSL NAT when bench itself is on the same 172.26.112.0/20 subnet -> not flagged
        self.assertEqual(cimp_mod.detect_wsl_nat_mode("172.26.112.50", is_wsl_override=True, ip_addr_stdout=nat_out), (False, ""))

        # cmd_cycle "not found" text includes WSL NAT guidance and never creates/edits .wslconfig
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_p = root / "config.json"
            key_p = root / "id_ed25519"
            key_p.write_text("dummy\n", encoding="utf-8")
            key_p.chmod(0o600)
            wslcfg = root / ".wslconfig"
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "USERPROFILE": str(root)}):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "demo",
                    "profiles": {
                        "demo": {
                            "bench_host": "192.0.2.79",
                            "bench_user": "root",
                            "bench_dir": "/opt/vfi",
                            "bench_mac": "00:00:5e:00:53:01",
                            "wol_mac": "00:00:5e:00:53:01",
                            "power": "wol",
                            "ssh_auth": "key",
                            "ssh_key": str(key_p),
                            "ssh_host_keys": "strict",
                        }
                    },
                })
                eff, _src, cards = cimp_mod.resolve("demo")
                with (
                    mock.patch.object(cimp_mod, "discover_bench_ip_by_mac", return_value=[]),
                    mock.patch.object(cimp_mod, "detect_wsl_nat_mode", return_value=(True, msg)),
                ):
                    r_fb = cimp_mod.find_bench_by_mac("demo", eff, cards, update_config=False)
                self.assertFalse(r_fb["ok"])
                self.assertTrue(r_fb.get("wsl_nat"))
                self.assertIn("networkingMode=mirrored", r_fb["detail"])
                self.assertIn("wsl --shutdown", r_fb["detail"])

                # Also verify cmd_cycle not-found text surfaces WSL NAT guidance
                fake_rc1 = subprocess.CompletedProcess(["bash", "cycle.sh"], 1, stdout="", stderr="")
                fake_lock_ok = subprocess.CompletedProcess(["ssh"], 0, stdout="", stderr="")
                buf = io.StringIO()
                with (
                    mock.patch.object(cimp_mod, "detect_wsl_nat_mode", return_value=(True, msg)),
                    mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no live ARP"}),
                    mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
                    mock.patch.object(cp_mod, "enforce_bench_gate", return_value={"ok": True, "eff_live": eff, "live_macs": ["00:00:5e:00:53:01"], "identity": {"live_macs": ["00:00:5e:00:53:01"]}}),
                    mock.patch.object(cp_mod, "read_bench_boot_id", return_value="boot-before-1"),
                    mock.patch.object(cp_mod, "bmc_recorded_mac_check", return_value=(True, "")),
                    mock.patch("subprocess.run", side_effect=lambda cmd, *a, **kw: fake_rc1 if (isinstance(cmd, list) and cmd and cmd[0] == "bash") else fake_lock_ok),
                    mock.patch.object(sys.stdin, "isatty", return_value=False),
                    mock.patch.object(sys.stdout, "isatty", return_value=False),
                    contextlib.redirect_stdout(buf),
                ):
                    rc = cimp_mod.cmd_cycle(types.SimpleNamespace(profile="demo", yes=True))
                self.assertEqual(rc, 1)
                out_s = buf.getvalue()
                self.assertIn("networkingMode=mirrored", out_s)
                self.assertIn(".wslconfig", out_s)
                self.assertIn("wsl --shutdown", out_s)
                self.assertFalse(wslcfg.exists(), "must never create or edit .wslconfig")

    def test_b1_wol_targets_multi_subnet_multi_iface_and_no_iface_zero_real_packets(self) -> None:
        """B1: WoL targets merge saved + local private subnet broadcasts (filtered like sweep) + 255.255.255.255 with no duplicates."""
        # 1. Saved broadcast on another subnet -> includes saved + current local + 255.255.255.255
        out_other = "2: eth0    inet 198.51.100.20/24 brd 198.51.100.255 scope global eth0\n"
        t_other = cimp_mod.resolve_wol_broadcast_targets("192.0.2.255", ip_addr_stdout=out_other)
        self.assertEqual(t_other, ["192.0.2.255", "198.51.100.255", "255.255.255.255"])

        # 2. Several interfaces: 2 private LANs + docker0 + wg0 + lo + public 8.8.8.8 + duplicate saved
        out_multi = (
            "1: lo      inet 127.0.0.1/8 scope host lo\n"
            "2: eth0    inet 198.51.100.20/24 brd 198.51.100.255 scope global eth0\n"
            "3: wlan0   inet 203.0.113.15/24 brd 203.0.113.255 scope global wlan0\n"
            "4: docker0 inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
            "5: wg0     inet 10.200.0.2/24 scope global wg0\n"
            "6: wan0    inet 8.8.8.8/24 scope global wan0\n"
        )
        t_multi = cimp_mod.resolve_wol_broadcast_targets("192.0.2.255 198.51.100.255 255.255.255.255", ip_addr_stdout=out_multi)
        self.assertEqual(t_multi, ["192.0.2.255", "198.51.100.255", "255.255.255.255", "203.0.113.255"])
        self.assertEqual(len(t_multi), len(set(t_multi)))

        # 3. No interface found -> saved + 255.255.255.255 (or just 255.255.255.255 when blank)
        self.assertEqual(cimp_mod.resolve_wol_broadcast_targets("192.0.2.255", ip_addr_stdout=""), ["192.0.2.255", "255.255.255.255"])
        self.assertEqual(cimp_mod.resolve_wol_broadcast_targets("", ip_addr_stdout=""), ["255.255.255.255"])

        # 4. TUI [P] sends to all resolved targets and survives OSError on stale saved subnet (mocked socket, 0 real packets)
        import cimp_ui as ui  # noqa: E402
        st = ui.UIState(cimp_mod, "travel", start_stage=1)
        st.eff["wol_broadcast"] = "192.0.2.255"
        sent_tui = []

        class _MockUdpSock:
            def setsockopt(self, *_a):
                pass
            def sendto(self, pkt, dst):
                if dst[0] == "192.0.2.255":
                    raise OSError("Network is unreachable")
                sent_tui.append((len(pkt), dst))
            def close(self):
                pass

        with (
            mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")),
            mock.patch.object(st, "hunt_alive", return_value=False),
            mock.patch.object(st, "_controller_lock_busy", return_value=False),
            mock.patch.object(st, "_armed_or_cold_cycle_required", return_value=False),
            mock.patch.object(st, "has_active_hold", return_value=False),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255", "203.0.113.255"]),
            mock.patch("socket.socket", return_value=_MockUdpSock()),
        ):
            ok = st.power_on_bench()
        self.assertTrue(ok)
        sent_ips = []
        for ln_pkt, (ip_d, _port) in sent_tui:
            self.assertEqual(ln_pkt, 102)
            if ip_d not in sent_ips:
                sent_ips.append(ip_d)
        self.assertEqual(sent_ips, ["198.51.100.255", "203.0.113.255", "255.255.255.255"])
        self.assertIn("198.51.100.255", st.status_msg)
        self.assertIn("255.255.255.255", st.status_msg)

    def test_b1_power_sh_wol_and_observer_parse_with_mocked_socket_zero_real_packets(self) -> None:
        """B1: real power.sh wol() & power_cycle() send to saved + local subnets + 255.255.255.255 without sending any real packet."""
        import cimp_observer as cobs  # noqa: E402

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_site = root / "site"
            fake_site.mkdir()
            pkt_log = root / "wol_packets.jsonl"

            # Intercept socket.socket inside child python3 via sitecustomize so ZERO real packets are ever sent!
            (fake_site / "sitecustomize.py").write_text(
                "import json, os, socket\n"
                "_LOG = os.environ['CIMP_TEST_WOL_PKT_LOG']\n"
                "_FAIL_IP = os.environ.get('CIMP_TEST_WOL_FAIL_IP', '')\n"
                "class _FakeSock:\n"
                "    def __init__(self, *a, **kw): pass\n"
                "    def setsockopt(self, *a, **kw): pass\n"
                "    def sendto(self, data, addr):\n"
                "        if _FAIL_IP and addr[0] == _FAIL_IP:\n"
                "            raise OSError('Network is unreachable')\n"
                "        with open(_LOG, 'a', encoding='utf-8') as fh:\n"
                "            fh.write(json.dumps({'ip': addr[0], 'port': addr[1], 'len': len(data)}) + '\\n')\n"
                "        return len(data)\n"
                "    def close(self): pass\n"
                "socket.socket = _FakeSock\n",
                encoding="utf-8",
            )

            ip_stub = fake_bin / "ip"
            ip_stub.write_text(
                "#!/bin/sh\n"
                "printf '%s' \"$CIMP_TEST_IP_ADDR_OUT\"\n",
                encoding="utf-8",
            )
            ip_stub.chmod(0o755)

            power_sh = REPO / "tools/runner/power.sh"
            base_env = dict(os.environ)
            base_env["PATH"] = str(fake_bin) + os.pathsep + base_env.get("PATH", "")
            base_env["PYTHONPATH"] = str(fake_site)
            base_env["CIMP_TEST_WOL_PKT_LOG"] = str(pkt_log)

            cases = [
                (
                    "other_subnet",
                    "192.0.2.255",
                    "2: eth0 inet 198.51.100.20/24 brd 198.51.100.255 scope global eth0\n",
                    "",
                    ["192.0.2.255", "198.51.100.255", "255.255.255.255"],
                ),
                (
                    "multi_iface_and_stale_enotunreach",
                    "192.0.2.255",
                    (
                        "2: eth0 inet 198.51.100.20/24 scope global eth0\n"
                        "3: wlan0 inet 203.0.113.15/24 scope global wlan0\n"
                        "4: docker0 inet 172.17.0.1/16 scope global docker0\n"
                        "5: wg0 inet 10.99.0.2/24 scope global wg0\n"
                    ),
                    "192.0.2.255",
                    ["198.51.100.255", "203.0.113.255", "255.255.255.255"],
                ),
                (
                    "no_iface",
                    "192.0.2.255",
                    "",
                    "",
                    ["192.0.2.255", "255.255.255.255"],
                ),
            ]
            for name, saved_b, ip_out, fail_ip, want_ips in cases:
                with self.subTest(case=name):
                    if pkt_log.exists():
                        pkt_log.unlink()
                    ev = dict(base_env, CIMP_TEST_IP_ADDR_OUT=ip_out, CIMP_TEST_WOL_FAIL_IP=fail_ip,
                              WOL_MAC="00:00:5e:00:53:01", WOL_BROADCAST=saved_b)
                    p = subprocess.run(
                        ["bash", "-c", f". {shlex.quote(str(power_sh))}; u=$(wol); echo \"power on (Wake-on-LAN) 00:00:05${{u:+ via $u}}\""],
                        env=ev, capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(p.returncode, 0, p.stderr)
                    line = p.stdout.strip()
                    self.assertIn("power on (Wake-on-LAN) 00:00:05 via " + " ".join(want_ips), line)
                    # Observer ON regex must still parse the line cleanly
                    self.assertIsNotNone(cobs.ON.search(line), f"Observer ON regex failed on {line!r}")
                    recs = [json.loads(x) for x in pkt_log.read_text(encoding="utf-8").splitlines() if x.strip()]
                    got_ips = []
                    for r in recs:
                        self.assertEqual(r["len"], 102)
                        self.assertIn(r["port"], (7, 9))
                        if r["ip"] not in got_ips:
                            got_ips.append(r["ip"])
                    self.assertEqual(got_ips, want_ips)

    def test_b1_find_bench_and_cycle_update_stale_wol_broadcast_on_subnet_change(self) -> None:
        """B1: moving bench to another subnet updates old-subnet wol_broadcast and reports it, while keeping 255.255.255.255."""
        # Pure helper unit checks
        self.assertEqual(
            cimp_mod._update_stale_wol_broadcast("192.0.2.255", "192.0.2.79", "198.51.100.10", ip_addr_stdout=""),
            ("198.51.100.255", True),
        )
        self.assertEqual(
            cimp_mod._update_stale_wol_broadcast("192.0.2.255 255.255.255.255", "192.0.2.79", "198.51.100.10", ip_addr_stdout=""),
            ("198.51.100.255 255.255.255.255", True),
        )
        self.assertEqual(
            cimp_mod._update_stale_wol_broadcast("255.255.255.255", "192.0.2.79", "198.51.100.10", ip_addr_stdout=""),
            ("255.255.255.255", False),
        )
        self.assertEqual(
            cimp_mod._update_stale_wol_broadcast("192.0.2.255", "192.0.2.79", "192.0.2.80", ip_addr_stdout=""),
            ("192.0.2.255", False),
        )

        # End-to-end find_bench_by_mac(update_config=True) + cmd_config --find-bench output
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_p = root / "config.json"
            key_p = root / "id_ed25519"
            key_p.write_text("dummy\n", encoding="utf-8")
            key_p.chmod(0o600)
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p)}):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "travel",
                    "profiles": {
                        "travel": {
                            "bench_host": "192.0.2.79",
                            "bench_user": "root",
                            "bench_dir": "/opt/vfi",
                            "bench_mac": "00:00:5e:00:53:01",
                            "wol_mac": "00:00:5e:00:53:01",
                            "wol_broadcast": "192.0.2.255",
                            "power": "wol",
                            "ssh_auth": "key",
                            "ssh_key": str(key_p),
                            "ssh_host_keys": "strict",
                        }
                    },
                })
                buf = io.StringIO()
                a = argparse.Namespace(
                    profile="travel", list=False, set=None, unset=None, yes=False, show=False,
                    json=False, test=False, write_bench_conf=None, store_password=False,
                    find_bench=True, init_bench_id=False, reanchor_bench_id=False,
                )
                with (
                    mock.patch.object(cimp_mod, "discover_bench_ip_by_mac", return_value=["198.51.100.10"]),
                    mock.patch.object(cimp_mod, "verify_bench_host_key_strict", return_value=(True, "strict host key matched")),
                    contextlib.redirect_stdout(buf),
                ):
                    rc = cimp_mod.cmd_config(a)
                self.assertEqual(rc, 0)
                out_s = buf.getvalue()
                self.assertIn("192.0.2.79 -> 198.51.100.10", out_s)
                self.assertIn("updated wol_broadcast: 192.0.2.255 -> 198.51.100.255", out_s)
                saved = cimp_mod.load_file()["profiles"]["travel"]
                self.assertEqual(saved["bench_host"], "198.51.100.10")
                self.assertEqual(saved["wol_broadcast"], "198.51.100.255")
                # Generated bench.conf must also have the updated WOL_BROADCAST
                bconf = (Path(cimp_mod.profile_dir("travel")) / "bench.conf").read_text(encoding="utf-8")
                self.assertIn("WOL_BROADCAST='198.51.100.255'", bconf)

    def test_t1_every_cimp_command_in_public_guides_parses_with_real_cli_parsers(self) -> None:
        """T1: every `./cimp ...` command in WINDOWS.md, ONE_MACHINE.md, and SECOND_BENCH.md parses cleanly with real CLI parsers."""
        import cimp_10g as c10g  # noqa: E402
        import cimp_burn as cburn  # noqa: E402
        import cimp_demo as cdemo  # noqa: E402
        import cimp_diag as cdiag  # noqa: E402
        import cimp_doctor as cdoc  # noqa: E402
        import cimp_media as cmedia  # noqa: E402
        import cimp_pico as cpico  # noqa: E402
        import cimp_setup as csetup  # noqa: E402
        import cimp_ui as cui  # noqa: E402
        import cimp_update as cupd  # noqa: E402
        mem_dir = str(REPO / "tools" / "mem")
        if mem_dir not in sys.path:
            sys.path.insert(0, mem_dir)
        import badblk_plan as bp_mem  # noqa: E402
        import hbm_topo as ht_mem  # noqa: E402
        import cimp_mem as cmem  # noqa: E402

        guide_rels = ("docs/WINDOWS.md", "docs/ONE_MACHINE.md", "docs/SECOND_BENCH.md")
        top_parser = cimp_mod.build_parser()
        parsed_count = 0

        for rel in guide_rels:
            text = (REPO / rel).read_text(encoding="utf-8")
            # Hygiene invariants enforced by SEQ 71: no exclamation marks, no em/en dashes, no RFC 1918 private LAN IPs
            self.assertNotIn("!", text, f"{rel} must not contain exclamation marks")
            self.assertNotIn("\u2014", text, f"{rel} must not contain em dashes")
            self.assertNotIn("\u2013", text, f"{rel} must not contain en dashes")
            self.assertIsNone(
                re.search(r"\b(192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b", text),
                f"{rel} must not contain private LAN IPs",
            )

            # Collect all `./cimp ...` commands from backticks and fenced bash/text/powershell code blocks
            cmds: list[tuple[int, str]] = []
            in_fence = False
            for lineno, ln in enumerate(text.splitlines(), 1):
                stripped = ln.strip()
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    # Extract command after optional `sudo ` or `wsl.exe ... -- `
                    m_cmd = re.search(r"(?:^|\s)(\./cimp(?:\s+[^|;&#]+)?)", stripped)
                    if m_cmd:
                        cmds.append((lineno, m_cmd.group(1).strip()))
                else:
                    for m_bt in re.finditer(r"`([^`]+)`", ln):
                        seg = m_bt.group(1).strip()
                        if seg.startswith("sudo ./cimp"):
                            seg = seg[5:].strip()
                        if seg.startswith("./cimp "):
                            cmds.append((lineno, seg))

            self.assertGreater(len(cmds), 0, f"expected ./cimp commands in {rel}")
            for lineno, raw_cmd in cmds:
                # Replace placeholder tokens like <profile> or <bench1-profile> with valid tokens
                norm_cmd = re.sub(r"<[^>]+>", "demo", raw_cmd)
                toks = shlex.split(norm_cmd)
                self.assertEqual(toks[0], "./cimp", f"{rel}:{lineno}: {raw_cmd!r}")
                argv = toks[1:]
                if not argv:
                    continue
                if argv == ["--version"]:
                    vbuf = io.StringIO()
                    with contextlib.redirect_stdout(vbuf):
                        self.assertEqual(cimp_mod.main(["--version"]), 0)
                    self.assertIn("CiMP", vbuf.getvalue())
                    parsed_count += 1
                    continue
                with self.subTest(guide=rel, line=lineno, cmd=raw_cmd):
                    ns, rest = top_parser.parse_known_args(argv)
                    self.assertTrue(ns.cmd, f"missing subcommand in {raw_cmd!r}")
                    if ns.cmd in ("config", "cycle", "classify", "ladder", "test"):
                        top_parser.parse_args(argv)
                    elif ns.cmd == "burnstate":
                        cimp_mod.burnstate_parser().parse_args(rest)
                    elif ns.cmd == "setup":
                        csetup.build_parser().parse_args(rest)
                    elif ns.cmd == "demo":
                        cdemo.build_parser().parse_args(rest)
                    elif ns.cmd == "doctor":
                        cdoc.build_parser().parse_args(rest)
                    elif ns.cmd == "pico":
                        cpico.build_parser().parse_args(rest)
                    elif ns.cmd == "update":
                        cupd._build_update_parser().parse_args(rest)
                    elif ns.cmd == "version":
                        cupd._build_version_parser().parse_args(rest)
                    elif ns.cmd == "start":
                        cui.build_parser().parse_args(rest)
                    elif ns.cmd == "plan":
                        cp_mod.build_parser().parse_args(rest)
                    elif ns.cmd == "burn":
                        cburn.build_parser().parse_args(rest)
                    elif ns.cmd == "10g":
                        c10g.build_parser().parse_args(rest)
                    elif ns.cmd == "diag":
                        cdiag.build_parser().parse_args(rest)
                    elif ns.cmd == "media":
                        cmedia.build_parser().parse_args(rest)
                    elif ns.cmd == "mem":
                        if rest and rest[0] == "run":
                            cmem.build_run_parser().parse_args(rest[1:])
                        elif rest and rest[0] == "topo":
                            ht_mem.build_parser().parse_args(rest[1:])
                        elif rest and rest[0] == "plan":
                            bp_mem.build_parser().parse_args(rest[1:])
                        else:
                            bp_mem.build_parser().parse_args(rest)
                    elif ns.cmd in ("observe", "hunt"):
                        # Bare subcommand reference in feature table
                        self.assertEqual(rest, [], f"unexpected args for {ns.cmd}: {rest!r}")
                    else:
                        self.fail(f"Unhandled subcommand {ns.cmd!r} in {rel}:{lineno} ({raw_cmd!r})")
                    parsed_count += 1

        self.assertGreaterEqual(parsed_count, 40, f"expected >= 40 parsed guide commands, got {parsed_count}")


class TestRepoTrackedTextHygiene(unittest.TestCase):
    """P5: repo-wide privacy/hygiene check across every tracked text file (tests included)."""

    _SERIAL_RE = re.compile(r"\b132\d{10}\b")
    _GPU_UUID_RE = re.compile(
        r"\bGPU-([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{12})\b"
    )
    _MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
    _HEX12_RE = re.compile(r"\b[0-9a-fA-F]{12}\b")
    _ANY_UUID_RE = re.compile(
        r"\b(?:GPU-)?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
    )
    _PRIV_IP_RE = re.compile(
        r"(?<![0-9.])("
        r"10\.(?:\d{1,3}\.){2}\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3}"
        r")(?![0-9.])"
    )
    _INVENTED_SERIAL = "1320000000000"

    # Legacy pre-b128 files that use IANA 00:00:5e:xx:xx:xx (non-vendor OUI) outside 00:00:5e:00:53:xx.
    _LEGACY_IANA_5E_FILES = frozenset({
        "docs/CIMP.md",
        "tools/cimp/cimp.py",
        "tools/cimp/config.example.json",
        "tests/test_adaptive.py",
        "tests/test_cimp.py",
        "tests/test_cimp_phase3_tui.py",
        "tests/test_cimp_ui.py",
        "tests/test_diag.py",
        "tests/test_launchers.py",
        "tests/test_next_wave.py",
        "tests/test_red_a100.py",
    })

    # Synthetic locally administered MACs needed by existing LAA-rejection tests and static walkthrough captions.
    # Encoded as octet tuples so this hygiene file itself holds zero non-documentation MAC literals.
    _SYNTHETIC_LAA_ALLOW = {
        "docs/walkthrough/WALKTHROUGH.md": frozenset({
            (0x02, 0x00, 0x00, 0x00, 0x00, 0xA1),
        }),
        "tests/test_cimp.py": frozenset({
            (0x02, 0x42, 0xAC, 0x11, 0x00, 0x02),
            (0x02, 0x00, 0x00, 0x00, 0x0B, 0x01),
            (0x02, 0x00, 0x00, 0x00, 0x62, 0x8C),
            (0x06, 0x00, 0x00, 0x00, 0x00, 0x8C),
            (0x02, 0x00, 0x00, 0x00, 0x00, 0xFF),
            (0x02, 0x00, 0x00, 0x00, 0x00, 0x8D),
        }),
        "tests/test_cimp_phase3_tui.py": frozenset({
            (0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01),
            (0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE),
        }),
    }

    # Explicit, file-scoped RFC 1918 synthetic test/constant allow list (zero lab addresses).
    _SYNTHETIC_PRIV_IP_ALLOW = {
        "tools/cimp/cimp.py": frozenset({
            (172, 16, 0, 0),
        }),
        "tests/test_b128_demo_kit2.py": frozenset({
            (172, 26, 112, 0),
            (172, 26, 112, 1),
            (172, 26, 112, 50),
            (172, 26, 127, 255),
            (172, 17, 0, 1),
            (172, 17, 255, 255),
            (10, 200, 0, 2),
            (10, 99, 0, 2),
        }),
        "tests/test_cimp_doctor.py": frozenset({
            (172, 26, 112, 1),
        }),
        "tests/test_next_wave.py": frozenset({
            (10, 0, 0, 5),
        }),
    }

    _SYNTHETIC_UUID_GROUPS = frozenset({
        "12345678", "1234", "5678", "9abc", "def012345678", "123456789abc",
    })

    @classmethod
    def _is_synthetic_gpu_uuid(cls, groups: tuple[str, ...]) -> bool:
        low_groups = [g.lower() for g in groups]
        for g in low_groups:
            if g in cls._SYNTHETIC_UUID_GROUPS:
                continue
            if len(set(g)) == 1:
                continue
            if len(g) % 2 == 0 and g == g[:2] * (len(g) // 2):
                continue
            return False
        return True

    @classmethod
    def _is_allowed_mac_octets(cls, rel: str, octets: tuple[int, ...]) -> bool:
        if octets == (0, 0, 0, 0, 0, 0):
            return True
        if octets == (0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF):
            return True
        if octets[0] & 1:
            return True  # multicast
        if octets[:5] == (0x00, 0x00, 0x5E, 0x00, 0x53):
            return True  # RFC 7042 unicast documentation block
        if octets[:3] == (0x00, 0x00, 0x5E) and rel in cls._LEGACY_IANA_5E_FILES:
            return True  # pre-b128 IANA 00:00:5e fixture
        if octets in cls._SYNTHETIC_LAA_ALLOW.get(rel, frozenset()):
            return True
        return False

    @classmethod
    def _scan_text(cls, rel: str, text: str) -> list[str]:
        hits: list[str] = []
        allowed_ips = cls._SYNTHETIC_PRIV_IP_ALLOW.get(rel, frozenset())
        for lineno, line in enumerate(text.splitlines(), 1):
            for s in cls._SERIAL_RE.findall(line):
                if s != cls._INVENTED_SERIAL:
                    hits.append(f"{rel}:{lineno}: 13-digit serial {s}")
            for m in cls._GPU_UUID_RE.finditer(line):
                if not cls._is_synthetic_gpu_uuid(m.groups()):
                    hits.append(f"{rel}:{lineno}: real-looking GPU UUID {m.group(0)}")
            for mac in cls._MAC_RE.findall(line):
                octets = tuple(int(x, 16) for x in mac.replace("-", ":").split(":"))
                if not cls._is_allowed_mac_octets(rel, octets):
                    hits.append(f"{rel}:{lineno}: non-documentation MAC {mac}")
            cleaned = cls._ANY_UUID_RE.sub("", line)
            low = cleaned.lower()
            if any(w in low for w in ("mac", "wol", "magic", "ether", "lladdr", "permaddr", "fromhex")):
                for m in cls._HEX12_RE.finditer(cleaned):
                    s = m.start()
                    if s >= 2 and cleaned[s - 2:s].lower() == "0x":
                        continue
                    tok = m.group(0)
                    octets = tuple(int(tok[i:i + 2], 16) for i in range(0, 12, 2))
                    if not cls._is_allowed_mac_octets(rel, octets):
                        hits.append(f"{rel}:{lineno}: non-documentation 12-hex MAC {tok}")
            for ip in cls._PRIV_IP_RE.findall(line):
                parts = tuple(int(p) for p in ip.split("."))
                if all(0 <= p <= 255 for p in parts) and parts not in allowed_ips:
                    hits.append(f"{rel}:{lineno}: non-allowlisted private IPv4 {ip}")
        return hits

    @staticmethod
    def _tracked_files() -> list[str]:
        if (REPO / ".git").exists():
            git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", HOME=str(REPO), XDG_CONFIG_HOME=str(REPO))
            p = subprocess.run(
                ["git", "-C", str(REPO), "ls-files"],
                capture_output=True,
                text=True,
                check=True,
                env=git_env,
            )
            return [line for line in p.stdout.splitlines() if line]
        out: list[str] = []
        skip = {".git", "__pycache__", ".pytest_cache", ".venv", "venv"}
        for path in sorted(REPO.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO)
            if any(part in skip for part in rel.parts):
                continue
            out.append(rel.as_posix())
        return out

    def test_p5_detectors_catch_synthetic_violations(self) -> None:
        bad_serial = "132" + "9" * 10
        bad_uuid = "GPU-" + "a1b2c3d4" + "-e5f6-4789-9abc-def012345678"
        bad_mac = ":".join(("00", "aa", "bb", "cc", "dd", "ee"))
        bad_hex12 = "".join(("00", "aa", "bb", "cc", "dd", "ee"))
        bad_ip = ".".join(("192", "168", "1", "10"))
        self.assertTrue(self._scan_text("tests/example.py", f"serial={bad_serial}"))
        self.assertFalse(self._scan_text("tests/example.py", f"serial={self._INVENTED_SERIAL}"))
        self.assertTrue(self._scan_text("tests/example.py", bad_uuid))
        self.assertFalse(self._scan_text("tests/example.py", "GPU-12345678-1234-5678-9abc-def012345678"))
        self.assertTrue(self._scan_text("tests/example.py", f"mac={bad_mac}"))
        self.assertFalse(self._scan_text("tests/example.py", "mac=00:00:5e:00:53:01"))
        self.assertFalse(self._scan_text("tests/example.py", "mac=00:00:00:00:00:00"))
        self.assertFalse(self._scan_text("tests/example.py", "mac=ff:ff:ff:ff:ff:ff"))
        self.assertFalse(self._scan_text("tests/example.py", "mac=01:00:5e:00:00:01"))
        self.assertTrue(self._scan_text("tests/example.py", f'bytes.fromhex("{bad_hex12}")'))
        self.assertFalse(self._scan_text("tests/example.py", 'bytes.fromhex("00005e005301")'))
        self.assertTrue(self._scan_text("tests/example.py", f"host={bad_ip}"))
        self.assertFalse(self._scan_text("tests/example.py", "host=192.0.2.10"))

    def test_p5_repo_tracked_text_files_hygiene(self) -> None:
        violations: list[str] = []
        scanned = 0
        for rel in self._tracked_files():
            fp = REPO / rel
            if not fp.is_file():
                continue
            raw = fp.read_bytes()
            if b"\x00" in raw[:8192]:
                continue
            try:
                txt = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            scanned += 1
            violations.extend(self._scan_text(rel, txt))
        self.assertGreater(scanned, 100, "Expected to scan full repository text files")
        self.assertEqual(violations, [], "Repo hygiene violations:\n" + "\n".join(violations[:40]))


if __name__ == "__main__":
    unittest.main()
