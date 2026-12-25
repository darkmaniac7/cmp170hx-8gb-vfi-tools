"""Tests for read-only `cimp doctor` ("What's wrong?") diagnostic and TUI [H] overlay."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)

import collections
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
CIMP_DIR = REPO / "tools" / "cimp"
if str(CIMP_DIR) not in sys.path:
    sys.path.insert(0, str(CIMP_DIR))

import cimp as cimp_mod  # noqa: E402
import cimp_doctor as cdoc  # noqa: E402
import cimp_ui as ui  # noqa: E402


class TestCimpDoctor(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="cimp-doctor-test-")
        self.root = Path(self._td.name)
        self.cfg_path = self.root / "config" / "config.json"
        self.bs_dir = self.root / "bench-state"
        self.log_dir = self.root / "logs"
        self.bs_dir.mkdir(mode=0o700)
        self.log_dir.mkdir(mode=0o700)
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._write_profile({
            "bench_host": "192.0.2.10",
            "bench_addr": "192.0.2.10",
            "bench_user": "root",
            "bench_port": 22,
            "bench_mac": "00:00:5e:00:53:01",
            "wol_mac": "00:00:5e:00:53:01",
            "wol_broadcast": "192.0.2.255",
            "ssh_auth": "key",
            "ssh_host_keys": "strict",
            "power": "wol",
            "pico_port": "/dev/serial/by-id/usb-MicroPython_Pico-if00",
            "log_dir": str(self.log_dir),
        })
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

    def _write_profile(self, prof: dict) -> None:
        self.cfg_path.write_text(json.dumps({
            "version": 1,
            "default_profile": "travel",
            "profiles": {"travel": prof},
        }, indent=2) + "\n", encoding="utf-8")
        os.chmod(self.cfg_path, 0o600)

    def _by_key(self, res: dict) -> dict[str, dict]:
        return {c["key"]: c for c in res["checks"]}

    def test_bench_off_marks_downstream_not_checked(self) -> None:
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={
                "ok": False, "kind": "unreachable", "err": "ssh: connect to host 192.0.2.10 port 22: No route to host",
            }),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
                "ok": False, "candidates": [], "failure_kind": "unreachable", "detail": "no ARP",
            }),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["settings"]["status"], cdoc.OK)
        self.assertEqual(by_k["bench_reachable"]["status"], cdoc.PROBLEM)
        # Everything behind the unreachable bench MUST be NOT CHECKED (never PROBLEM or OK)
        for k in ("ssh_host_key", "power", "card", "driver", "pico", "temperature"):
            self.assertEqual(by_k[k]["status"], cdoc.NOT_CHECKED, f"{k} should be NOT CHECKED when bench off")
        # Burnstate is local and still checked
        self.assertEqual(by_k["burnstate"]["status"], cdoc.OK)
        self.assertIn("power", res["next_step"].lower())
        self.assertLess(res["elapsed_s"], 5.0)

    def test_moved_address_found_via_sweep_offered_not_saved(self) -> None:
        orig_cfg = self.cfg_path.read_text(encoding="utf-8")
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={
                "ok": False, "kind": "unreachable", "err": "Connection timed out",
            }),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={
                "ok": True, "changed": True, "updated": False,
                "ip": "192.0.2.104", "previous": "192.0.2.10",
                "mac": "00:00:5e:00:53:01", "alias": "192.0.2.10", "detail": "strict host key matched",
            }) as m_fb,
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        # Must call find_bench_by_mac strictly read-only (update_config=False) and NEVER modify config.json!
        m_fb.assert_called_once()
        self.assertFalse(m_fb.call_args.kwargs.get("update_config", True))
        self.assertEqual(self.cfg_path.read_text(encoding="utf-8"), orig_cfg)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["bench_reachable"]["status"], cdoc.PROBLEM)
        self.assertIn("192.0.2.104", by_k["bench_reachable"]["detail"])
        self.assertIn("config --find-bench", res["next_command"])

    def test_wrong_host_key_refused_and_downstream_not_checked(self) -> None:
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={
                "ok": False, "kind": "host_key_mismatch", "err": "Host key verification failed.",
            }),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["bench_reachable"]["status"], cdoc.OK)
        self.assertEqual(by_k["ssh_host_key"]["status"], cdoc.PROBLEM)
        for k in ("power", "card", "driver", "pico", "temperature"):
            self.assertEqual(by_k[k]["status"], cdoc.NOT_CHECKED)
        self.assertIn("ssh-keygen -lf", res["next_step"])

    def test_8gb_card_without_pico_reports_problem(self) -> None:
        probe_8g_nopico = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": False,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x20c2", "driver": ""}],
            "pico": "missing",
            "nv_temp_c": None,
        }
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_8g_nopico),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=4)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["card"]["status"], cdoc.OK)
        self.assertEqual(by_k["driver"]["status"], cdoc.OK)
        self.assertEqual(by_k["pico"]["status"], cdoc.PROBLEM)
        self.assertIn("pico", res["next_step"].lower())

    def test_10gb_card_without_pico_reports_not_needed_and_passes(self) -> None:
        probe_10g = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": False,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x2082", "driver": ""}],
            "pico": "missing",
            "nv_temp_c": None,
        }
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_10g),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res["exit_code"], 0)
        by_k = self._by_key(res)
        self.assertEqual(by_k["card"]["status"], cdoc.OK)
        self.assertIn("10GB", by_k["card"]["detail"])
        self.assertEqual(by_k["pico"]["status"], cdoc.OK)
        self.assertIn("not needed", by_k["pico"]["detail"].lower())

    def test_nvidia_driver_loaded_in_glitch_stage_reports_problem(self) -> None:
        probe_drv = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": True,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x20c2", "driver": "nvidia"}],
            "pico": "present",
            "nv_temp_c": 41.0,
        }
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_drv),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=4)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["driver"]["status"], cdoc.PROBLEM)
        self.assertIn("nvidia", by_k["driver"]["detail"].lower())
        self.assertIn("driverless", res["next_step"].lower())

    def test_locked_bench_reports_busy_and_leaves_card_and_pico_untouched(self) -> None:
        probe_busy = {
            "ok": True,
            "busy": True,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": None,
            "gpus": [],
            "pico": "",
            "nv_temp_c": None,
        }
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=True),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_busy),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=4)
        self.assertTrue(res["busy"])
        self.assertEqual(res["exit_code"], 0)
        by_k = self._by_key(res)
        for k in ("card", "driver", "pico", "temperature"):
            self.assertEqual(by_k[k]["status"], cdoc.NOT_CHECKED)
            self.assertIn("busy", by_k[k]["detail"].lower())
        self.assertIn("busy", res["next_step"].lower())

    def test_write_path_guard_fails_if_any_mutating_path_is_called(self) -> None:
        """Fail immediately if doctor invokes ANY write/power/driver/flash/config-save path."""
        forbidden_calls: list[str] = []

        def _forbid(name: str):
            def _boom(*_a, **_kw):
                forbidden_calls.append(name)
                raise AssertionError(f"cimp doctor called forbidden write path: {name}")
            return _boom

        def _guarded_run(cmd, *args, **kwargs):
            flat = " ".join(str(x) for x in (cmd if isinstance(cmd, (list, tuple)) else [cmd]))
            low = flat.lower()
            for bad_tok in (
                "power on", "power off", "power cycle", "systemctl poweroff",
                "modprobe", "rmmod", "insmod", "nvflash", "picotool", "vfi_burn", "setpci",
            ):
                if bad_tok in low:
                    forbidden_calls.append(f"subprocess:{bad_tok}")
                    raise AssertionError(f"cimp doctor ran forbidden mutating subprocess: {flat}")
            # Simulate clean read-only SSH probe output
            for tok in (cmd if isinstance(cmd, (list, tuple)) else []):
                if "DOC_OK_" in str(tok):
                    import re as _re
                    m = _re.search(r"DOC_OK_([0-9a-f]+)", str(tok))
                    nonce = m.group(1) if m else "0"
                    stdout = (
                        f"DOC_OK_{nonce}\n"
                        f"DOC_BUSY_{nonce}:0\n"
                        f"DOC_NIC_{nonce}:enp3s0|00:00:5e:00:53:01|g\n"
                        f"DOC_NVMOD_{nonce}:0\n"
                        f"DOC_GPU_{nonce}:0000:01:00.0|0x20c2|\n"
                        f"DOC_PICO_{nonce}:present\n"
                    )
                    return subprocess.CompletedProcess(cmd, 0, stdout, "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        orig_cfg = self.cfg_path.read_text(encoding="utf-8")
        with (
            mock.patch.object(cimp_mod, "save_file", side_effect=_forbid("save_file")),
            mock.patch.object(cimp_mod, "write_private", side_effect=_forbid("write_private")),
            mock.patch.object(cimp_mod, "generate", side_effect=_forbid("generate")),
            mock.patch.object(cimp_mod, "cmd_cycle", side_effect=_forbid("cmd_cycle")),
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(subprocess, "run", side_effect=_guarded_run),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)

        self.assertEqual(forbidden_calls, [])
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(self.cfg_path.read_text(encoding="utf-8"), orig_cfg)

    def test_sanitization_and_80x24_tui_overlay_fit(self) -> None:
        raw = (
            "serial 1320000000000 GPU-12345678-1234-1234-1234-123456789abc "
            "die=deadbeefcafebabe0123456789abcdef ecid=LABCD12345678-W7-X11-Y22 "
            "password=topsecret123 mysecretpw"
        )
        clean = cdoc.sanitize_doctor_text(raw, secrets=("mysecretpw",))
        self.assertNotIn("1320000000000", clean)
        self.assertNotIn("GPU-12345678", clean)
        self.assertNotIn("deadbeefcafebabe", clean)
        self.assertNotIn("LABCD12345678-W7-X11-Y22", clean)
        self.assertNotIn("topsecret123", clean)
        self.assertNotIn("mysecretpw", clean)

        # Render TUI [!] Doctor overlay into an exact 80x24 canvas
        class _FakeScr:
            def __init__(self, rows: int, cols: int) -> None:
                self.rows, self.cols = rows, cols
                self.grid = [[" "] * cols for _ in range(rows)]
            def getmaxyx(self):
                return (self.rows, self.cols)
            def erase(self):
                self.grid = [[" "] * self.cols for _ in range(self.rows)]
            def addnstr(self, y, x, s, n, _a=0):
                if 0 <= y < self.rows:
                    for i, ch in enumerate(str(s)[:min(n, self.cols - x)]):
                        if 0 <= x + i < self.cols:
                            self.grid[y][x + i] = ch
            def addstr(self, y, x, s, _a=0):
                self.addnstr(y, x, s, self.cols - x, _a)
            def refresh(self):
                pass
            def text(self):
                return "\n".join("".join(r).rstrip() for r in self.grid)

        st = ui.UIState(cimp_mod, "travel", start_stage=1, demo_mode=True)
        res = cdoc.run_doctor(cimp_mod, "travel", stage=1, demo_mode=True)
        lines = cdoc.format_doctor_lines(res, width=78)
        self.assertLessEqual(len(lines), 20)
        for ln in lines:
            self.assertLessEqual(len(ln), 78)

        scr = _FakeScr(24, 80)
        ui._render_doctor_canvas(scr, st, collections.defaultdict(int), res)
        canvas = scr.text()
        self.assertIn("CiMP DOCTOR", canvas)
        self.assertIn("Settings", canvas)
        self.assertIn("Burnstate", canvas)
        self.assertIn("NEXT STEP:", canvas)



    def test_wol_disabled_ipmi_readonly_and_cli_exit_codes(self) -> None:
        # 1. Wake-on: d (missing 'g') reports PROBLEM on power check
        probe_no_wol = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "d"}],
            "nv_loaded": False,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x20c2", "driver": ""}],
            "pico": "present",
            "nv_temp_c": None,
        }
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_no_wol),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["power"]["status"], cdoc.PROBLEM)
        self.assertIn("missing 'g'", by_k["power"]["detail"])

        # 2. Local lock forces skip_hw=True in SSH probe command
        cmd_locked = cdoc._build_readonly_ssh_probe_cmd({"pico_port": "/dev/ttyACM0"}, "abc123", skip_hw=True)
        self.assertIn("BUSY=1;", cmd_locked)

        # 3. CLI `cimp doctor --json` returns rc=2 cleanly when config JSON is unreadable
        self.cfg_path.write_text("{corrupt json", encoding="utf-8")
        import io as _io
        from contextlib import redirect_stdout as _ro, redirect_stderr as _re
        out_j, err_j = _io.StringIO(), _io.StringIO()
        with _ro(out_j), _re(err_j):
            rc_bad = cimp_mod.main(["--profile", "travel", "doctor", "--json"])
        self.assertEqual(rc_bad, 2)

    def test_h1_wraps_problem_and_next_step_and_never_truncates_run(self) -> None:
        long_next = (
            "Verify the bench SSH host key on its console "
            "(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and re-run setup."
        )
        long_prob = (
            "host key mismatch or unpinned (REMOTE HOST IDENTIFICATION HAS CHANGED for 192.0.2.79; "
            "refusing to accept an unverified fingerprint)"
        )
        long_cmd = "./cimp --profile travel-demo-bench-extra-long-profile-name config --find-bench"
        res = {
            "profile": "travel",
            "stage": 1,
            "exit_code": 1,
            "busy": False,
            "elapsed_s": 0.4,
            "checks": [
                cdoc._make_check("settings", "Settings", cdoc.OK, "192.0.2.79 (strict SSH, power=wol)"),
                cdoc._make_check("bench_reachable", "Bench reachable", cdoc.OK, "192.0.2.79 answered SSH"),
                cdoc._make_check("ssh_host_key", "SSH host key", cdoc.PROBLEM, long_prob, next_step=long_next, command=long_cmd),
                cdoc._make_check("power", "Power control", cdoc.NOT_CHECKED, "fix the step above first"),
                cdoc._make_check("card", "Card & family", cdoc.NOT_CHECKED, "fix the step above first"),
                cdoc._make_check("driver", "Driver state", cdoc.NOT_CHECKED, "fix the step above first"),
                cdoc._make_check("pico", "Pico glitcher", cdoc.NOT_CHECKED, "fix the step above first"),
                cdoc._make_check("temperature", "Temperature", cdoc.NOT_CHECKED, "fix the step above first"),
                cdoc._make_check("burnstate", "Burnstate", cdoc.OK, "clean; no owed safety gates"),
            ],
            "next_step": long_next,
            "next_command": long_cmd,
        }
        cli_lines = cdoc.format_doctor_lines(res, width=78)
        cli_blob = " ".join(ln.strip() for ln in cli_lines)
        # Every key token of long_prob, long_next, and long_cmd must appear completely untruncated!
        self.assertIn("ssh_host_ed25519_key.pub`) and re-run setup.", cli_blob)
        self.assertIn("unverified fingerprint)", cli_blob)
        # RUN line must stay unbroken and untruncated on CLI
        run_lines = [ln for ln in cli_lines if ln.startswith("RUN:")]
        self.assertEqual(run_lines, ["RUN:       " + long_cmd])
        # NEXT STEP wrapped across >= 2 lines at width=78 without cutting off
        ns_idx = next(i for i, ln in enumerate(cli_lines) if ln.startswith("NEXT STEP:"))
        self.assertTrue(cli_lines[ns_idx + 1].startswith("           "))

        # TUI canvas at 80x24 and 80x30 allows >2 lines of NEXT STEP and never truncates RUN
        very_long_next = (
            "WSL appears to be in default NAT mode (eth0 172.26.112.1/20), which cannot see LAN MAC addresses. "
            "Set networkingMode=mirrored in %USERPROFILE%\\.wslconfig, then run `wsl --shutdown` in PowerShell. "
            "After restarting WSL, confirm your LAN IP with `ip -4 addr` and re-run Doctor."
        )
        res_4ln = dict(res, next_step=very_long_next)
        lay = cdoc.build_doctor_tui_rows(res_4ln, 30, 80)
        self.assertGreaterEqual(len(lay["next_lines"]), 3, "TUI must allow >2 wrapped NEXT STEP lines when height permits")
        joined_ns = " ".join(ln.strip() for ln in lay["next_lines"])
        self.assertIn("and re-run Doctor.", joined_ns)
        joined_run = " ".join(ln.replace("RUN: ", "", 1).strip() for ln in lay["run_lines"])
        self.assertEqual(joined_run, long_cmd)

        class _Scr:
            def __init__(self, r: int, c: int) -> None:
                self.r, self.c = r, c
                self.grid = [[" "] * c for _ in range(r)]
            def getmaxyx(self):
                return (self.r, self.c)
            def erase(self):
                self.grid = [[" "] * self.c for _ in range(self.r)]
            def addnstr(self, y, x, s, n, _a=0):
                if 0 <= y < self.r:
                    for i, ch in enumerate(str(s)[:min(n, self.c - x)]):
                        if 0 <= x + i < self.c:
                            self.grid[y][x + i] = ch
            def addstr(self, y, x, s, _a=0):
                self.addnstr(y, x, s, self.c - x, _a)
            def refresh(self):
                pass
            def text(self):
                return "\n".join("".join(row).rstrip() for row in self.grid)

        st8 = ui.UIState(cimp_mod, "travel", start_stage=1, demo_mode=False)
        s8 = _Scr(24, 80)
        ui._render_doctor_canvas(s8, st8, collections.defaultdict(int), res)
        t8 = " ".join(ln.strip() for ln in s8.text().splitlines())
        self.assertIn("ssh_host_ed25519_key.pub`) and re-run setup.", t8)
        self.assertIn("config --find-bench", t8)

    def test_h2_every_suggested_command_parses_with_real_cli_parsers(self) -> None:
        import ast
        import shlex
        import cimp_pico as cpico  # noqa: E402
        import cimp_plan as cp_mod  # noqa: E402
        import cimp_setup as csetup  # noqa: E402

        # 0. Zero stale `burnstate status` strings anywhere in cimp_doctor.py
        doc_text = (REPO / "tools/cimp/cimp_doctor.py").read_text(encoding="utf-8")
        self.assertNotIn("burnstate status", doc_text)

        # 1. Collect every emitted command across all burnstate & doctor problem scenarios
        emitted: set[str] = set()
        bs_cases = [
            {"armed_boot_id": "__corrupt__", "reason": "bad json"},
            {"partial_pending": [{"card": "a1", "row": 299}]},
            {"suspect": [{"card": "a1", "reason": "fault"}]},
            {"armed_boot_id": "boot-abc"},
            {"verify_required": [{"card": "a1", "plan_sha256": "deadbeef"}]},
            {},
        ]
        for bs_obj in bs_cases:
            with (
                mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
                mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={"ok": False, "kind": "unreachable", "err": "timed out"}),
                mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no ARP"}),
                mock.patch.object(cp_mod, "load_burnstate", return_value=bs_obj),
            ):
                r = cdoc.run_doctor(cimp_mod, "travel", stage=1)
            for chk in r["checks"]:
                if chk.get("command"):
                    emitted.add(chk["command"])
            if r.get("next_command"):
                emitted.add(r["next_command"])

        # Burnstate read exception case
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={"ok": False, "kind": "unreachable", "err": "timed out"}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no ARP"}),
            mock.patch.object(cp_mod, "load_burnstate", side_effect=RuntimeError("conflict")),
        ):
            r_exc = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        bs_chk = self._by_key(r_exc)["burnstate"]
        self.assertIn("burnstate show", bs_chk["command"])
        emitted.add(bs_chk["command"])

        # 2. Also scan cimp_doctor.py AST for every ./cimp command literal/f-string
        tree = ast.parse(doc_text)
        joined_children = {
            v for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values
        }
        for node in ast.walk(tree):
            if node in joined_children:
                continue
            if isinstance(node, ast.JoinedStr):
                parts = []
                for v in node.values:
                    if isinstance(v, ast.Constant) and isinstance(v.value, str):
                        parts.append(v.value)
                    else:
                        parts.append("travel")
                s = "".join(parts).strip()
                if s.startswith("./cimp "):
                    emitted.add(s)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                s = node.value.strip()
                if s.startswith("./cimp "):
                    emitted.add(s)

        self.assertGreaterEqual(len(emitted), 6, f"expected >= 6 distinct commands, got {emitted}")
        top_parser = cimp_mod.build_parser()
        for cmd_str in sorted(emitted):
            self.assertNotIn("burnstate status", cmd_str)
            toks = shlex.split(cmd_str)
            self.assertEqual(toks[0], "./cimp", f"unexpected prefix in {cmd_str!r}")
            argv = toks[1:]
            ns, rest = top_parser.parse_known_args(argv)
            self.assertTrue(ns.cmd, f"missing subcommand in {cmd_str!r}")
            if ns.cmd == "burnstate":
                bp = cimp_mod.burnstate_parser()
                bns = bp.parse_args(rest)
                self.assertEqual(bns.bs_cmd, "show")
                with self.assertRaises(SystemExit):
                    bp.parse_args(["status"])
            elif ns.cmd == "setup":
                csetup.build_parser().parse_args(rest)
            elif ns.cmd == "pico":
                cpico.build_parser().parse_args(rest)
            elif ns.cmd == "doctor":
                cdoc.build_parser().parse_args(rest)
            elif ns.cmd in ("config", "cycle", "start"):
                # Verify top parser accepts full argv cleanly with no unknown flags (start uses add_help=False passthrough)
                if ns.cmd in ("config", "cycle"):
                    top_parser.parse_args(argv)
            else:
                self.fail(f"Unhandled suggested subcommand {ns.cmd!r} in {cmd_str!r}")

    def test_h3_doctor_hotkey_bang_in_both_tuis_and_10g_h_hold_untouched(self) -> None:
        import cimp_10g_ui as ui10  # noqa: E402

        # 1. Verify 8 GB TUI dispatches [!] to Doctor and NOT [h]/[H]
        ui8_src = (REPO / "tools/cimp/cimp_ui.py").read_text(encoding="utf-8")
        self.assertIn('if ch == ord("!"):\n            _draw_doctor_overlay(scr, st, col)', ui8_src)
        self.assertNotIn('if ch in (ord("h"), ord("H")):\n            _draw_doctor_overlay', ui8_src)

        # 2. Verify 10 GB TUI dispatches [!] to Doctor while Stage 4 [H] stays ECID Partial-Burn Hold!
        ui10_src = (REPO / "tools/cimp/cimp_10g_ui.py").read_text(encoding="utf-8")
        self.assertIn('if ch == ord("!"):\n            _draw_doctor_overlay(scr, st, col)', ui10_src)
        self.assertIn('elif ch in (ord("h"), ord("H")):\n                ans = _prompt_line(scr, col, "ECID Partial-Burn Hold"', ui10_src)

        # 3. Render 10 GB Doctor overlay on an 80x24 canvas and verify [!] / [Q] close works
        class _Fake10gScr:
            def __init__(self, keys: list[int]) -> None:
                self.keys = list(keys)
                self.grid = [[" "] * 80 for _ in range(24)]
            def getmaxyx(self):
                return (24, 80)
            def erase(self):
                self.grid = [[" "] * 80 for _ in range(24)]
            def addnstr(self, y, x, s, n, _a=0):
                if 0 <= y < 24:
                    for i, ch in enumerate(str(s)[:min(n, 80 - x)]):
                        if 0 <= x + i < 80:
                            self.grid[y][x + i] = ch
            def addstr(self, y, x, s, _a=0):
                self.addnstr(y, x, s, 80 - x, _a)
            def refresh(self):
                pass
            def getch(self):
                return self.keys.pop(0) if self.keys else ord("!")
            def text(self):
                return "\n".join("".join(r).rstrip() for r in self.grid)

        st10 = ui10.TenGBUIState(
            cimp_mod=cimp_mod,
            profile="travel",
            state_dir=str(Path(self._td.name) / "ws10g"),
        )
        st10.stage = 6
        probe_10g_qual = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": True,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x20f1", "driver": "nvidia"}],
            "pico": "none",
            "nv_temp_c": 42.0,
        }
        scr10 = _Fake10gScr([ord("!")])
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_10g_qual),
            mock.patch.object(ui10, "_stdin_hung_up", return_value=False),
        ):
            ui10._draw_doctor_overlay(scr10, st10, collections.defaultdict(int))
        canvas10 = scr10.text()
        self.assertIn("CiMP DOCTOR", canvas10)
        self.assertIn("10 GB Stage: 6", canvas10)
        self.assertIn("[!]/[Q]/[Esc] Close", canvas10)
        # 10 GB Stage 6 Qualify with nvidia driver loaded must be OK (not flagged as glitch-stage error)
        self.assertIn("No blocking problems found", canvas10)

    def test_h4_downstream_not_checked_says_fix_step_above_when_moved_or_untrusted(self) -> None:
        scenarios = [
            (
                "host_key_mismatch",
                {"ok": False, "kind": "host_key_mismatch", "err": "Host key verification failed"},
                {"ok": False, "detail": "unused"},
            ),
            (
                "auth",
                {"ok": False, "kind": "auth", "err": "Permission denied (publickey)"},
                {"ok": False, "detail": "unused"},
            ),
            (
                "moved_ip",
                {"ok": False, "kind": "unreachable", "err": "timed out"},
                {"ok": True, "changed": True, "ip": "192.0.2.104", "previous": "192.0.2.79", "mac": "00:00:5e:00:53:01"},
            ),
            (
                "moved_mismatch",
                {"ok": False, "kind": "unreachable", "err": "timed out"},
                {"ok": False, "failure_kind": "host_key_mismatch", "detail": "Host key verification failed"},
            ),
        ]
        for name, probe_res, fb_res in scenarios:
            with self.subTest(scenario=name):
                with (
                    mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
                    mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_res),
                    mock.patch.object(cimp_mod, "find_bench_by_mac", return_value=fb_res),
                ):
                    res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
                by_k = self._by_key(res)
                for k in ("power", "card", "driver", "pico", "temperature"):
                    self.assertEqual(by_k[k]["status"], cdoc.NOT_CHECKED)
                    self.assertEqual(by_k[k]["detail"], "fix the step above first", f"{name} -> {k}: {by_k[k]}")
                    self.assertNotIn("bench unreachable", by_k[k]["detail"])

        # Truly unreachable bench still says "bench unreachable"
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={"ok": False, "kind": "unreachable", "err": "timed out"}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no live ARP"}),
        ):
            res_u = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        by_u = self._by_key(res_u)
        self.assertIn("bench unreachable", by_u["power"]["detail"])
        for k in ("card", "driver", "pico", "temperature"):
            self.assertEqual(by_u[k]["detail"], "bench unreachable")

    def test_h5_doctor_detects_wsl_nat_mode_and_never_edits_wslconfig(self) -> None:
        wslcfg = Path(self._td.name) / ".wslconfig"
        nat_msg = (
            "WSL appears to be in default NAT mode (eth0 172.26.112.1/20), which cannot see LAN MAC addresses. "
            "Set networkingMode=mirrored in %USERPROFILE%\\.wslconfig, then run `wsl --shutdown` in PowerShell."
        )
        with (
            mock.patch.dict(os.environ, {"USERPROFILE": self._td.name}),
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={"ok": False, "kind": "unreachable", "err": "timed out"}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no live ARP"}),
            mock.patch.object(cimp_mod, "detect_wsl_nat_mode", return_value=(True, nat_msg)),
        ):
            res = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res["exit_code"], 1)
        by_k = self._by_key(res)
        self.assertEqual(by_k["bench_reachable"]["status"], cdoc.PROBLEM)
        self.assertIn("WSL NAT mode", by_k["bench_reachable"]["detail"])
        self.assertIn("networkingMode=mirrored", res["next_step"])
        self.assertIn(".wslconfig", res["next_step"])
        self.assertIn("wsl --shutdown", res["next_step"])
        self.assertEqual(res["next_command"], "")
        self.assertFalse(wslcfg.exists(), "Doctor must never create or modify .wslconfig")
        # CLI output must keep full untruncated WSL NAT advice
        cli_blob = " ".join(ln.strip() for ln in cdoc.format_doctor_lines(res, width=78))
        self.assertIn("networkingMode=mirrored", cli_blob)
        self.assertIn("wsl --shutdown", cli_blob)

    def test_b1_doctor_flags_stale_wol_broadcast_and_accepts_255_or_matching_subnet(self) -> None:
        probe_ok = {
            "ok": True,
            "busy": False,
            "nics": [{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "g"}],
            "nv_loaded": False,
            "gpus": [{"bdf": "0000:01:00.0", "device": "0x20c2", "driver": ""}],
            "pico": "present",
            "nv_temp_c": None,
        }
        # 1. Stale only (192.0.2.255 while local is 198.51.100.255) -> OK + note, exit 0 (never PROBLEM)
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_ok),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_stale = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_stale["exit_code"], 0)
        pwr = self._by_key(res_stale)["power"]
        self.assertEqual(pwr["status"], cdoc.OK)
        self.assertIn("another network", pwr["detail"])
        self.assertIn("also sends to this one", pwr["detail"])

        # 2. Stale plus 255.255.255.255 -> OK, NO note
        data = cimp_mod.load_file()
        data["profiles"]["travel"]["wol_broadcast"] = "192.0.2.255 255.255.255.255"
        cimp_mod.save_file(data)
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_ok),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_stale_255 = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_stale_255["exit_code"], 0)
        pwr_255 = self._by_key(res_stale_255)["power"]
        self.assertEqual(pwr_255["status"], cdoc.OK)
        self.assertNotIn("another network", pwr_255["detail"])

        # 3. Local only (or stale + current local) -> OK, NO note
        data["profiles"]["travel"]["wol_broadcast"] = "198.51.100.255"
        cimp_mod.save_file(data)
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_ok),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_local = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_local["exit_code"], 0)
        pwr_loc = self._by_key(res_local)["power"]
        self.assertEqual(pwr_loc["status"], cdoc.OK)
        self.assertNotIn("another network", pwr_loc["detail"])

        data["profiles"]["travel"]["wol_broadcast"] = "192.0.2.255 198.51.100.255"
        cimp_mod.save_file(data)
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_ok),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_both = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_both["exit_code"], 0)
        self.assertNotIn("another network", self._by_key(res_both)["power"]["detail"])

        # 4. Bench unreachable with stale broadcast -> unreachable row is the first problem; power stays NOT CHECKED (not PROBLEM)
        data["profiles"]["travel"]["wol_broadcast"] = "192.0.2.255"
        cimp_mod.save_file(data)
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value={"ok": False, "kind": "unreachable", "err": "timed out"}),
            mock.patch.object(cimp_mod, "find_bench_by_mac", return_value={"ok": False, "detail": "no ARP"}),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_off = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_off["exit_code"], 1)
        first_prob = next(c for c in res_off["checks"] if c["status"] == cdoc.PROBLEM)
        self.assertEqual(first_prob["key"], "bench_reachable")
        self.assertEqual(self._by_key(res_off)["power"]["status"], cdoc.NOT_CHECKED)
        self.assertIn("another network", self._by_key(res_off)["power"]["detail"])

        # 5. Missing Wake-on 'g' stays PROBLEM even with stale broadcast
        probe_no_g = dict(probe_ok, nics=[{"dev": "enp3s0", "mac": "00:00:5e:00:53:01", "wol": "d"}])
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_no_g),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=["198.51.100.255"]),
        ):
            res_nog = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_nog["exit_code"], 1)
        self.assertEqual(self._by_key(res_nog)["power"]["status"], cdoc.PROBLEM)

        # 6. No local interface found -> OK, NO note
        with (
            mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
            mock.patch.object(cdoc, "_run_readonly_ssh_probe", return_value=probe_ok),
            mock.patch.object(cimp_mod, "local_private_ipv4_broadcasts", return_value=[]),
        ):
            res_noif = cdoc.run_doctor(cimp_mod, "travel", stage=1)
        self.assertEqual(res_noif["exit_code"], 0)
        self.assertEqual(self._by_key(res_noif)["power"]["status"], cdoc.OK)
        self.assertNotIn("another network", self._by_key(res_noif)["power"]["detail"])

    def test_x1_real_pty_overlay_hangup_sighup_and_sigterm_exit_promptly(self) -> None:
        """X1: closing PTY master (or sending SIGHUP/SIGTERM) while Doctor or Help is open exits promptly (<= 5 s) in both 8 GB and 10 GB TUIs."""
        import fcntl
        import pty
        import re as _re
        import select
        import signal
        import struct
        import termios
        import time

        ansi_re = _re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")

        def _strip(b: bytes) -> str:
            return ansi_re.sub("", b.decode("utf-8", errors="replace"))

        def _read_until(mfd: int, needle: str, timeout_s: float = 8.0) -> str:
            buf = bytearray()
            end = time.monotonic() + timeout_s
            while time.monotonic() < end:
                r, _, _ = select.select([mfd], [], [], 0.1)
                if r:
                    try:
                        chunk = os.read(mfd, 65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if needle in _strip(bytes(buf)):
                            return _strip(bytes(buf))
                    except OSError:
                        break
            return _strip(bytes(buf))

        def _run_pty_case(
            argv: list[str],
            env_extra: dict[str, str],
            ready_needle: str,
            keys_to_send: list[bytes],
            overlay_needle: str,
            close_action: str,
        ) -> None:
            mfd, sfd = pty.openpty()
            fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
            env = dict(os.environ)
            env.update({
                "TERM": "xterm-256color",
                "CIMP_TELEMETRY": "0",
                "DO_NOT_TRACK": "1",
                "CIMP_NO_UPDATE_CHECK": "1",
            })
            env.update(env_extra)
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "tools/cimp/cimp.py"), *argv],
                stdin=sfd,
                stdout=sfd,
                stderr=sfd,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            os.close(sfd)
            master_closed = False
            try:
                boot_txt = _read_until(mfd, ready_needle, timeout_s=8.0)
                self.assertIn(ready_needle, boot_txt, f"TUI did not reach {ready_needle!r}; got tail: {boot_txt[-300:]!r}")
                for k in keys_to_send:
                    os.write(mfd, k)
                    time.sleep(0.15)
                ov_txt = _read_until(mfd, overlay_needle, timeout_s=8.0)
                self.assertIn(overlay_needle, ov_txt, f"Overlay did not show {overlay_needle!r}; got tail: {ov_txt[-300:]!r}")

                t0 = time.monotonic()
                if close_action == "close_pty":
                    os.close(mfd)
                    master_closed = True
                elif close_action == "sighup":
                    os.kill(proc.pid, signal.SIGHUP)
                elif close_action == "sigterm":
                    os.kill(proc.pid, signal.SIGTERM)
                else:
                    raise ValueError(close_action)

                rc = proc.wait(timeout=5.0)
                dt = time.monotonic() - t0
                self.assertLessEqual(dt, 5.0, f"process took {dt:.2f}s to exit after {close_action}")
                self.assertIsNotNone(rc)
            finally:
                if not master_closed:
                    try:
                        os.close(mfd)
                    except OSError:
                        pass
                if proc.poll() is None:
                    try:
                        os.kill(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass

        # Minimal empty-bench config for instant 10 GB TUI startup + instant Doctor checks
        empty_cfg = Path(self._td.name) / "pty_empty_cfg.json"
        empty_cfg.write_text(json.dumps({
            "version": 1,
            "default_profile": "ptytest",
            "profiles": {"ptytest": {"bench_host": "", "power": "manual"}},
        }), encoding="utf-8")
        empty_cfg.chmod(0o600)
        ws10 = Path(self._td.name) / "pty_ws10g"
        ws10.mkdir(parents=True, exist_ok=True)

        cases = [
            # 8 GB demo hunt -> S -> ! (Doctor) -> close master PTY
            ("8g_doctor_close_pty", ["demo", "--scene", "hunt", "--no-observer"], {}, "SIMULATED EXAMPLE", [b"S", b"!"], "DOCTOR (What's Wrong?", "close_pty"),
            # 8 GB Help overlay -> close master PTY
            ("8g_help_close_pty", ["demo", "--scene", "hunt", "--no-observer"], {}, "SIMULATED EXAMPLE", [b"?"], "Close Help", "close_pty"),
            # 8 GB Doctor open -> SIGHUP
            ("8g_doctor_sighup", ["demo", "--scene", "hunt", "--no-observer"], {}, "SIMULATED EXAMPLE", [b"!"], "DOCTOR (What's Wrong?", "sighup"),
            # 8 GB Doctor open -> SIGTERM
            ("8g_doctor_sigterm", ["demo", "--scene", "hunt", "--no-observer"], {}, "SIMULATED EXAMPLE", [b"!"], "DOCTOR (What's Wrong?", "sigterm"),
            # 10 GB Doctor overlay -> close master PTY
            ("10g_doctor_close_pty", ["--profile", "ptytest", "start", "--mode", "10g", "--state-dir", str(ws10)], {"CIMP_CONFIG": str(empty_cfg)}, "10 GB", [b"!"], "DOCTOR (What's Wrong?", "close_pty"),
            # 10 GB Help overlay -> close master PTY
            ("10g_help_close_pty", ["--profile", "ptytest", "start", "--mode", "10g", "--state-dir", str(ws10)], {"CIMP_CONFIG": str(empty_cfg)}, "10 GB", [b"?"], "Software AIO Help", "close_pty"),
            # 10 GB Doctor open -> SIGHUP
            ("10g_doctor_sighup", ["--profile", "ptytest", "start", "--mode", "10g", "--state-dir", str(ws10)], {"CIMP_CONFIG": str(empty_cfg)}, "10 GB", [b"!"], "DOCTOR (What's Wrong?", "sighup"),
            # 10 GB Doctor open -> SIGTERM
            ("10g_doctor_sigterm", ["--profile", "ptytest", "start", "--mode", "10g", "--state-dir", str(ws10)], {"CIMP_CONFIG": str(empty_cfg)}, "10 GB", [b"!"], "DOCTOR (What's Wrong?", "sigterm"),
        ]
        for name, argv, env_extra, ready_n, keys, ov_n, action in cases:
            with self.subTest(case=name):
                _run_pty_case(argv, env_extra, ready_n, keys, ov_n, action)


if __name__ == "__main__":
    unittest.main()
