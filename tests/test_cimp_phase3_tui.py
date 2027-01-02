"""Comprehensive unit, safety, auto-detect, remote, signal-deferral, and TUI tests for Phase 3."""
from __future__ import annotations

import re
import shlex
import contextlib
import io
import json
import fcntl
import os
import pty
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"
for _p in (str(TOOLS), str(TOOLS / "cimp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)
import _hw_guard as _HW_GUARD  # noqa: E402

_HW_GUARD.bootstrap_test_process(__file__)

import cimp as cimp_mod  # noqa: E402
import cimp_10g_ui as ui10  # noqa: E402
import cimp_diag  # noqa: E402
import cimp_ui  # noqa: E402
from ten_gb import a100_vbios as AV  # noqa: E402
from ten_gb import inforom as IF  # noqa: E402
from ten_gb import intake as IN  # noqa: E402
from ten_gb import state as ST  # noqa: E402
from ten_gb.sim import SimMachine, sim_session  # noqa: E402
from ten_gb.state import FleetWorkspace  # noqa: E402

_ORIG_DET_DETAILED = ui10.detect_local_ga100_cards_detailed


def _make_fake_sysfs(root: Path, entries: list[tuple[str, str, str]]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for bdf, vendor, device in entries:
        d = root / bdf
        d.mkdir(parents=True, exist_ok=True)
        (d / "vendor").write_text(vendor + "\n", encoding="ascii")
        (d / "device").write_text(device + "\n", encoding="ascii")
    return root


class _FakeScreen:
    """Minimal curses window stub for offline layout and run_interactive testing."""

    def __init__(self, h: int = 32, w: int = 120) -> None:
        self.h = h
        self.w = w
        self.lines: dict[int, list[str]] = {}
        self.refreshes: int = 0

    def getmaxyx(self) -> tuple[int, int]:
        return self.h, self.w

    def erase(self) -> None:
        self.lines = {}

    def refresh(self) -> None:
        self.refreshes += 1

    def addnstr(self, y: int, x: int, text: str, lim: int, attr: int = 0) -> None:
        self.lines.setdefault(y, []).append(text[:lim])

    def full_text(self) -> str:
        return "\n".join(" ".join(self.lines[k]) for k in sorted(self.lines))


class TestAutoDetectAndRouting(unittest.TestCase):
    def test_detect_local_ga100_supports_5digit_domain_a800_and_ignores_non_ga100(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs = _make_fake_sysfs(Path(td), [
                ("0000:01:00.0", "0x10de", "0x2082"),   # 10 GB CMP
                ("0000:02:00.0", "0x10de", "0x20c2"),   # 8 GB CMP
                ("0000:03:00.0", "0x10de", "0x20f1"),   # A100-40GB
                ("0000:04:00.0", "0x10de", "0x20b5"),   # A100-80GB
                ("10000:05:00.0", "0x10de", "0x20f5"),  # A800 80GB on 5-digit domain
                ("0000:41:00.0", "0x10de", "0x27b8"),   # L4 ignored
                ("0000:00:1f.0", "0x8086", "0x2082"),   # non-NVIDIA ignored
                ("not-a-bdf", "0x10de", "0x2082"),      # invalid name ignored
            ])
            cards, unr, other = ui10.detect_local_ga100_cards_detailed(sysfs)
            self.assertEqual(unr, 0)
            self.assertEqual(other, ["0x27B8"])
            self.assertEqual([c["bdf"] for c in cards], [
                "0000:01:00.0", "0000:02:00.0", "0000:03:00.0", "0000:04:00.0", "10000:05:00.0",
            ])
            by_bdf = {c["bdf"]: c for c in cards}
            self.assertFalse(by_bdf["0000:01:00.0"]["pico_required"])
            self.assertTrue(by_bdf["0000:01:00.0"]["rir_supported"])
            self.assertTrue(by_bdf["0000:02:00.0"]["pico_required"])
            self.assertFalse(by_bdf["10000:05:00.0"]["pico_required"])
            self.assertEqual(by_bdf["10000:05:00.0"]["family"], "8g")

    def test_unreadable_sysfs_entry_fails_safe_and_blocks_auto_10g_route(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs = _make_fake_sysfs(Path(td), [("0000:01:00.0", "0x10de", "0x2082")])
            # Add a second BDF directory missing vendor/device -> unreadable!
            (sysfs / "0000:02:00.0").mkdir()
            cards, unr, _ = ui10.detect_local_ga100_cards_detailed(sysfs)
            self.assertEqual(len(cards), 1)
            self.assertEqual(unr, 1)
            mode, cls = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=sysfs)
            self.assertEqual(mode, "8g", "unreadable sysfs entry must fail safe and not auto-skip Pico")
            self.assertEqual(cls["unreadable_count"], 1)
            self.assertIn("unreadable", cls["summary"])

    def test_resolve_start_mode_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s_10g = _make_fake_sysfs(root / "only10", [("0000:01:00.0", "0x10de", "0x2082")])
            s_40g = _make_fake_sysfs(root / "only40", [("0000:01:00.0", "0x10de", "0x20f1")])
            s_8g = _make_fake_sysfs(root / "only8", [("0000:01:00.0", "0x10de", "0x20c2")])
            s_mix = _make_fake_sysfs(root / "mix", [
                ("0000:01:00.0", "0x10de", "0x2082"),
                ("0000:02:00.0", "0x10de", "0x20c2"),
            ])
            s_none = _make_fake_sysfs(root / "none", [("0000:41:00.0", "0x10de", "0x27b8")])

            m, cls = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_10g)
            self.assertEqual(m, "10g")
            self.assertFalse(cls["pico_required"])

            m, _ = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_40g)
            self.assertEqual(m, "10g")

            m, cls = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_8g)
            self.assertEqual(m, "8g")
            self.assertTrue(cls["pico_required"])

            m, cls = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_mix)
            self.assertEqual(m, "8g")
            self.assertEqual(cls["mode"], "mixed")

            m, cls = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_none)
            self.assertEqual(m, "8g")
            self.assertIn("0x27B8", cls["summary"])

            # Remote bench & explicit 8g flags keep 8g under auto
            m, _ = ui10.resolve_start_mode("auto", has_remote_bench=True, explicit_8g_flags=False, sysfs_root=s_10g)
            self.assertEqual(m, "8g")
            m, _ = ui10.resolve_start_mode("auto", has_remote_bench=False, explicit_8g_flags=True, sysfs_root=s_10g)
            self.assertEqual(m, "8g")
            m, _ = ui10.resolve_start_mode("10g", has_remote_bench=True, explicit_8g_flags=True, sysfs_root=s_8g)
            self.assertEqual(m, "10g")
            m, _ = ui10.resolve_start_mode("8g", has_remote_bench=False, explicit_8g_flags=False, sysfs_root=s_10g)
            self.assertEqual(m, "8g")

    def test_parse_probe_gpu_tokens_validation(self) -> None:
        tokens = [
            "up", "nopico",
            "gpu:0000:01:00.0:0x2082",
            "gpu:0000:01:00.0:0x2082",
            "gpu:10000:02:00.0:0x20f5",
            "gpu:0000:03:00.0:0x27b8",
            "gpu:bad-bdf:0x2082",
            "gpu:0000:04:00.0:nothex",
        ]
        parsed = ui10.parse_probe_gpu_tokens(tokens)
        self.assertEqual([(c["bdf"], c["device_hex"]) for c in parsed], [
            ("0000:01:00.0", "0x2082"),
            ("10000:02:00.0", "0x20F5"),
        ])


class TestRemoteBenchChecksCycleAndSwitch(unittest.TestCase):
    def _make_remote_profile(self, root: Path) -> tuple[Path, Path]:
        cfg_dir = root / "cfg"
        cfg_dir.mkdir(parents=True)
        cfg_file = cfg_dir / "config.json"
        key_file = root / "id_test"
        key_file.write_text("dummy\n", encoding="ascii")
        os.chmod(key_file, 0o600)
        ipmi_pw = root / "ipmi.pw"
        ipmi_pw.write_text("dummy\n", encoding="ascii")
        os.chmod(ipmi_pw, 0o600)
        cfg_file.write_text(json.dumps({
            "version": 1,
            "default_profile": "b1",
            "profiles": {
                "b1": {
                    "bench_host": "192.0.2.10",
                    "bench_user": "root",
                    "bench_port": 22,
                    "ssh_auth": "key",
                    "ssh_key": str(key_file),
                    "power": "ipmi",
                    "ipmi_host": "192.0.2.20",
                    "ipmi_user": "ADMIN",
                    "ipmi_passfile": str(ipmi_pw),
                    "bench_mac": "00:00:5e:dd:ee:01",
                },
            },
        }), encoding="utf-8")
        os.chmod(cfg_file, 0o600)
        return cfg_dir, cfg_file

    def _run_checks_with_reply(self, reply: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as td:
            cfg_dir, cfg_file = self._make_remote_profile(Path(td))
            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                eff, _src, cards = cimp_mod.resolve("b1")
                buf = io.StringIO()
                with (
                    mock.patch.object(
                        cimp_mod.subprocess, "run",
                        return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=reply, stderr=""),
                    ),
                    mock.patch.object(cimp_mod, "_read_bench_identity", return_value={"ok": True, "macs": ["00:00:5e:dd:ee:01"], "usb_only": False}),
                    mock.patch.object(cimp_mod, "_check_configured_mac_live", return_value=(True, "00:00:5e:dd:ee:01")),
                    mock.patch.object(cimp_mod, "_usb_only_identity_note", return_value=""),
                    mock.patch.object(cimp_mod, "_identity_preflight", return_value=(True, "matched")),
                    contextlib.redirect_stdout(buf),
                ):
                    fails = cimp_mod.run_checks("b1", eff, cards)
                return fails, buf.getvalue()

    def test_run_checks_skips_missing_pico_for_10gb_only_and_fails_safe_on_unreadable_or_8gb(self) -> None:
        fails_10, out_10 = self._run_checks_with_reply(
            "up nopico py node:v22.1.0 dir nonvidia hotplug_nocard:- gpu:0000:01:00.0:0x2082\n"
        )
        self.assertEqual(fails_10, 0, out_10)
        self.assertIn("SKIP  Pico port present on the bench", out_10)

        # Unreadable sysfs entry MUST prevent SKIP (fail safe!)
        fails_unr, out_unr = self._run_checks_with_reply(
            "up nopico py node:v22.1.0 dir nonvidia hotplug_nocard:- gpu:0000:01:00.0:0x2082 gpu_unreadable:1\n"
        )
        self.assertEqual(fails_unr, 1, out_unr)
        self.assertIn("FAIL  Pico port present on the bench", out_unr)

        # 8 GB or mixed -> Pico check fails when nopico
        fails_8, _ = self._run_checks_with_reply(
            "up nopico py node:v22.1.0 dir nonvidia hotplug_nocard:- gpu:0000:01:00.0:0x20c2\n"
        )
        self.assertEqual(fails_8, 1)

    def test_uistate_bench_checks_clears_stale_detected_cls_on_later_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_dir, cfg_file = self._make_remote_profile(Path(td))
            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                st = cimp_ui.UIState(cimp_mod, "b1")
                with (
                    mock.patch.object(st, "_refresh_bench_conflict", return_value=False),
                    mock.patch.object(st, "_controller_lock_busy", return_value=False),
                    mock.patch.object(
                        cimp_mod, "run_checks",
                        side_effect=lambda *a: (print("PASS  GA100 GPU detected on bench  10 GB family detected: 0000:01:00.0 (0x2082)"), 0)[1],
                    ),
                ):
                    st.run_bench_checks()
                self.assertIsNotNone(st.detected_cls)
                self.assertEqual(st.detected_cls["mode"], "10g")

                # Subsequent failed check with no GPU output must clear stale detected_cls!
                with (
                    mock.patch.object(st, "_refresh_bench_conflict", return_value=False),
                    mock.patch.object(st, "_controller_lock_busy", return_value=False),
                    mock.patch.object(
                        cimp_mod, "run_checks",
                        side_effect=lambda *a: (print("FAIL  ssh to the bench  unreachable"), 1)[1],
                    ),
                ):
                    st.run_bench_checks()
                self.assertIsNone(st.detected_cls)

    def test_cmd_cycle_refuses_when_bench_reports_10gb_hold_or_in_progress(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_dir, cfg_file = self._make_remote_profile(Path(td))
            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                import argparse
                import cimp_plan as cp
                for rc_probe, expect_tok in ((42, "partial-burn hold"), (43, "burn-in-progress")):
                    buf = io.StringIO()
                    args = argparse.Namespace(profile="b1", yes=True)
                    r_fd, w_fd = os.pipe()
                    os.close(w_fd)
                    with (
                        mock.patch.object(cp, "require_bench_identity", return_value=(True, "")),
                        mock.patch.object(cp, "check_unidentified_owed_records", return_value=(True, "")),
                        mock.patch.object(cp, "check_no_extended_state", return_value=(True, "")),
                        mock.patch.object(cp, "get_partial_pending", return_value=[]),
                        mock.patch.object(cp, "bmc_recorded_mac_check", return_value=(True, "")),
                        mock.patch.object(cp, "load_burnstate", return_value={}),
                        mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False),
                        mock.patch.object(cimp_mod, "acquire_controller_lock", return_value=r_fd),
                        mock.patch.object(cp, "bench_locked", return_value=contextlib.nullcontext()),
                        mock.patch.object(
                            cimp_mod.subprocess, "run",
                            return_value=subprocess.CompletedProcess(["ssh"], rc_probe, stdout="", stderr=""),
                        ),
                        contextlib.redirect_stdout(buf),
                    ):
                        rc = cimp_mod.cmd_cycle(args)
                    self.assertEqual(rc, 1)
                    out = buf.getvalue()
                    self.assertIn("DO NOT COLD-BOOT", out)
                    self.assertIn(expect_tok, out)

    def test_intake_infer_stage_and_cimp_diag_help(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = FleetWorkspace(Path(td) / "sim_mix")
            SimMachine.init(ws, preset="mixed2", start_driverless=True)
            with sim_session(ws):
                snaps = IN.intake_fleet(ws)
            by_sku = {s["sku_id"]: s for s in snaps}
            self.assertEqual(ws.load_card(by_sku[0x2082]["ecid"])["stage"], "LOCKED_NEEDS_RIR")
            self.assertEqual(ws.load_card(by_sku[0x20C2]["ecid"])["stage"], "LOCKED_NEEDS_VFI")
            self.assertIn("(80G max)", by_sku[0x20C2]["hbm"]["stack_diagnosis"])

        for sub in ("sm-check", "qualify"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as ctx:
                    cimp_diag.main([sub, "--help"])
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("%smid", buf.getvalue())
            self.assertNotIn("'help':", buf.getvalue())


class TestTenGBUIStateHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._gstate_td = tempfile.TemporaryDirectory()
        self._prev_gstate = ST._TEST_GLOBAL_STATE_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = Path(self._gstate_td.name)

    def tearDown(self) -> None:
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._prev_gstate
        self._gstate_td.cleanup()

    def _seed_card(self, ws_root: Path, ecid: str, bdf: str, *, sku_id: int = 0x2082, dsov: int = 0, utc: str = "2026-12-20T12:00:00Z") -> Path:
        ws = FleetWorkspace.open(ws_root)
        ip = ws.card_dir(ecid) / f"intake_{utc.replace(':', '')}.json"
        ip.parent.mkdir(parents=True, exist_ok=True)
        ip.write_text(json.dumps({"ecid": ecid, "bdf": bdf, "sku_id": sku_id, "dsov": dsov, "utc": utc}), encoding="utf-8")
        ws.save_card(ecid, {
            "ecid": ecid,
            "last_bdf": bdf,
            "sku_id": sku_id,
            "sku_name": "CMP 170HX 10GB" if sku_id == 0x2082 else "NVIDIA A100-PCIE-40GB",
            "dsov": dsov,
            "stage": "GATE_OPEN_READY_TO_PLAN" if dsov == 0 else "LOCKED_NEEDS_RIR",
            "latest_intake": str(ip),
        })
        return ip

    def test_high1_plan_cleared_on_toggle_failed_rebuild_card_switch_and_disk_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [
                ("0000:01:00.0", "0x10de", "0x2082"),
                ("0000:02:00.0", "0x10de", "0x2082"),
            ])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            self._seed_card(root / "ws", "ECID-A", "0000:01:00.0")
            self._seed_card(root / "ws", "ECID-B", "0000:02:00.0")
            plan_file = root / "plan_a.json"
            plan_file.write_text('{"plan": 1}\n', encoding="utf-8")
            plan_sha = ST.sha256_bytes(plan_file.read_bytes())

            calls: list[list[str]] = []
            plan_rc = [0]

            def fake_run(cmd, **kw):
                calls.append(list(cmd))
                if "plan" in cmd:
                    if plan_rc[0] != 0:
                        return subprocess.CompletedProcess(cmd, plan_rc[0], stdout="", stderr="REFUSED: --48g defective\n")
                    payload = {
                        "ecid": "ECID-A",
                        "pass_kind": "pass1_a100_40g_ff",
                        "plan_path": str(plan_file),
                        "plan_sha256": plan_sha,
                        "ff": {"records": [{"row": 251, "record": 0x1, "fields": ["devida"]}], "summary": {"sm_before": 70, "sm_after": 128, "fbp_before": "0x840", "fbp_after": "0x840", "devida_before": "0x2082", "devida_after": "0x20F1"}},
                        "column": {"pending_count": 0, "ecc_locked_11": False, "ops": [], "problems": []},
                    }
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            st = ui10.TenGBUIState(state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods, runner=fake_run)
            st.refresh_state()
            st.opt_mig = True
            st.opt_nvlink = True
            self.assertEqual(st.action_plan(1), 0)
            self.assertIsNotNone(st.active_plan)
            self.assertIn("--json", calls[-1])

            # 1. Toggling an option MUST clear active_plan and cause [B] to refuse!
            st.toggle_plan_option("opt_mig", "--mig")
            self.assertIsNone(st.active_plan)
            burn_calls_before = len(calls)
            self.assertEqual(st.action_burn(None, execute=True), 1)
            self.assertEqual(len(calls), burn_calls_before)

            # 2. Rebuilding then hitting a REFUSED rebuild (--48g) MUST leave active_plan cleared!
            self.assertEqual(st.action_plan(1), 0)
            self.assertIsNotNone(st.active_plan)
            plan_rc[0] = 1
            self.assertEqual(st.action_plan(1), 1)
            self.assertIsNone(st.active_plan)
            self.assertEqual(st.action_burn(None, execute=True), 1)

            # 3. Switching selected card MUST clear active_plan!
            plan_rc[0] = 0
            self.assertEqual(st.action_plan(1), 0)
            self.assertIsNotNone(st.active_plan)
            st.select_index(1)
            self.assertIsNone(st.active_plan)

            # 4. Tampering with plan file on disk MUST cause [B] to refuse!
            st.select_index(0)
            self.assertEqual(st.action_plan(1), 0)
            plan_file.write_text('{"plan": "tampered"}\n', encoding="utf-8")
            self.assertEqual(st.action_burn(None, execute=True), 1)
            self.assertIn("changed on disk", st.status_msg)

    def test_high2_cold_cycle_refused_on_any_bench_hold_or_burn_in_progress(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [
                ("0000:01:00.0", "0x10de", "0x2082"),
                ("0000:02:00.0", "0x10de", "0x2082"),
            ])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            self._seed_card(root / "ws", "ECID-A", "0000:01:00.0")
            self._seed_card(root / "ws", "ECID-B", "0000:02:00.0")
            # Put burn-in-progress marker on ECID-B while ECID-A is selected!
            ST.set_burn_in_progress("ECID-B", {"ecid": "ECID-B", "bdf": "0000:02:00.0", "plan_path": "plan.json"})

            calls: list[list[str]] = []
            st = ui10.TenGBUIState(
                eff={"bench_host": "192.0.2.10", "power": "ipmi"},
                state_dir=str(root / "ws"),
                target_mode="local",
                sysfs_root=sysfs,
                modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0))[1],
            )
            st.refresh_state()
            self.assertEqual(st.selected_row()["ecid"], "ECID-A")
            # [C] MUST refuse because ECID-B on the same bench has burn_in_progress!
            self.assertEqual(st.action_cold_cycle(None), 1)
            self.assertIn("DO NOT COLD-BOOT", st.status_msg)
            self.assertEqual(calls, [])
            nxt, ncol = ui10._next_guidance(st)
            self.assertIn("DO NOT COLD-BOOT", nxt)
            self.assertEqual(ncol, "red")

            # Stage 4 renders InProg=YES visibly!
            st.select_index(1)
            st.stage = 4
            scr = _FakeScreen(32, 120)
            col = {k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act")}
            ui10._draw_10g_ui(scr, st, col)
            self.assertIn("InProg=YES", scr.full_text())

    def test_high3_ctrlc_does_not_sigkill_child_deferring_sigint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ready_file = root / "armed"
            done_file = root / "committed"
            child_py = root / "defer_child.py"
            child_py.write_text(
                "import os, signal, sys, time\n"
                "from pathlib import Path\n"
                "got = [False]\n"
                "def h(s, f): got[0] = True\n"
                "signal.signal(signal.SIGINT, h)\n"
                f"Path({str(ready_file)!r}).write_text(str(os.getpid()))\n"
                "t0 = time.monotonic()\n"
                "while not got[0] and time.monotonic() - t0 < 5.0:\n"
                "    time.sleep(0.02)\n"
                "time.sleep(0.45)\n"
                f"Path({str(done_file)!r}).write_text('ROW_COMMITTED')\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            import threading

            def _send_sigint() -> None:
                t0 = time.monotonic()
                while not ready_file.is_file() and time.monotonic() - t0 < 5.0:
                    time.sleep(0.02)
                cpid = int(ready_file.read_text().strip())
                # Signal BOTH child and parent (simulating terminal Ctrl-C to process group!)
                os.kill(cpid, signal.SIGINT)
                os.kill(os.getpid(), signal.SIGINT)

            th = threading.Thread(target=_send_sigint, daemon=True)
            th.start()
            rc = ui10._run_popen_uninterruptible([sys.executable, "-I", str(child_py)])
            th.join(timeout=5.0)
            self.assertEqual(rc, 0)
            self.assertTrue(done_file.is_file(), "child must complete deferred write without being SIGKILLed")
            self.assertEqual(done_file.read_text(), "ROW_COMMITTED")

    def test_medium1_remote_10g_tui_with_real_cimp_module_bench_env_and_error_surfacing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            key_file = root / "id_test"
            key_file.write_text("dummy\n", encoding="ascii")
            os.chmod(key_file, 0o600)
            cfg_file.write_text(json.dumps({
                "version": 1,
                "default_profile": "b1",
                "profiles": {
                    "b1": {
                        "bench_host": "192.0.2.10",
                        "bench_user": "root",
                        "bench_port": 22,
                        "ssh_auth": "key",
                        "ssh_key": str(key_file),
                        "bench_mac": "00:00:5e:dd:ee:01",
                    },
                },
            }), encoding="utf-8")
            os.chmod(cfg_file, 0o600)

            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                eff, _src, cards_cfg = cimp_mod.resolve("b1")
                seen_cmds: list[list[str]] = []
                remote_snap = {
                    "state_dir": "/root/.config/cimp/ten-gb",
                    "driver_ok": True,
                    "driver_detail": "driverless (OK)",
                    "pci_cards": [ui10.build_detected_card("0000:01:00.0", 0x2082)],
                    "unreadable_count": 0,
                    "other_nvidia_ids": [],
                    "workspace_cards": [],
                }

                def fake_ssh_ok(cmd, **kw):
                    seen_cmds.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, 0, stdout=(json.dumps(remote_snap) + "\n").encode(), stderr=b"")

                st = ui10.TenGBUIState(
                    cimp_mod=cimp_mod, profile="b1", eff=eff, cards_cfg=cards_cfg,
                    target_mode="bench", runner=fake_ssh_ok,
                )
                self.assertTrue(st.refresh_state())
                self.assertEqual(len(st.rows), 1)
                self.assertEqual(st.rows[0]["device_hex"], "0x2082")
                # Must NOT silently fall back to non-root workspace
                self.assertNotIn("2>/dev/null ||", seen_cmds[-1][-1])

                # Remote refresh failure MUST surface error and cause print_10g_summary to return rc=1!
                st_fail = ui10.TenGBUIState(
                    cimp_mod=cimp_mod, profile="b1", eff=eff, cards_cfg=cards_cfg,
                    target_mode="bench",
                    runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 255, stdout=b"", stderr=b"Permission denied (publickey)\n"),
                )
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc_sum = ui10.print_10g_summary(st_fail)
                self.assertEqual(rc_sum, 1)
                self.assertIn("Permission denied", err_buf.getvalue())
                self.assertFalse(st_fail.last_refresh_ok)

    def test_medium2_slot_swap_ambiguity_and_stable_ecid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x2082")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            # Two DIFFERENT saved cards claiming 0000:01:00.0!
            self._seed_card(root / "ws", "ECID-OLD", "0000:01:00.0", utc="2026-12-19T01:00:00Z")
            self._seed_card(root / "ws", "ECID-NEW", "0000:01:00.0", utc="2026-12-20T01:00:00Z")

            calls: list[list[str]] = []
            st = ui10.TenGBUIState(
                state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""))[1],
            )
            st.refresh_state()
            row0 = st.selected_row()
            self.assertTrue(row0["ambiguous"])
            self.assertEqual(row0["ecid"], "")
            self.assertEqual(row0["stage"], "AMBIGUOUS:RUN_INTAKE")
            # Every ECID-bound action MUST refuse while ambiguous!
            self.assertEqual(st.action_plan(1), 1)
            self.assertEqual(st.action_tpc_matrix(None), 1)
            self.assertEqual(st.action_burn(None, execute=True), 1)
            self.assertEqual(st.action_verify_cold(), 1)
            self.assertEqual(st.action_clear_hold(None, execute=False), 1)
            self.assertEqual(calls, [])

            # Offline row MUST refuse [I] Intake (never re-intakes all other cards!)
            st.select_index(1)  # offline saved record
            self.assertTrue(st.selected_row().get("offline"))
            self.assertEqual(st.action_intake(), 1)
            self.assertEqual(calls, [])

    def test_medium3_remote_controller_lock_acquired_for_interactive_and_busy_lock_handled(self) -> None:
        with tempfile.TemporaryDirectory():
            lock_events: list[str] = []
            r_fd, w_fd = os.pipe()
            os.close(w_fd)

            class FakeCimp:
                def bench_env(self, p, e, c):
                    return {"ssh_config": "/tmp/fake_ssh_cfg"}, dict(os.environ), ["-o", "BatchMode=yes"]

                def acquire_controller_lock(self, p):
                    lock_events.append(f"acquire:{p}")
                    return r_fd

            seen: list[list[str]] = []
            st = ui10.TenGBUIState(
                cimp_mod=FakeCimp(), profile="b1", eff={"bench_host": "192.0.2.10"}, target_mode="bench",
                runner=lambda cmd, **kw: (seen.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, stdout=b"/tmp/cimp-10g-stage.ABC123\n", stderr=b""))[1],
            )
            scr = _FakeScreen()
            with (
                mock.patch.object(ui10.curses, "def_prog_mode"),
                mock.patch.object(ui10.curses, "endwin"),
                mock.patch.object(ui10.curses, "reset_prog_mode"),
                mock.patch("builtins.input", return_value=""),
            ):
                rc = st.run_interactive(scr, "cimp_10g", ["rir", "burn", "--bdf", "0000:01:00.0", "--yes-burn"])
            self.assertEqual(rc, 0)
            self.assertEqual(lock_events, ["acquire:b1"])
            # Remote interactive command includes trap cleanup AND -t PTY!
            self.assertTrue(any("-t" in c and "trap 'rm -rf" in c[-1] for c in seen))

            # Busy controller lock must return rc=75 gracefully without crashing!
            class BusyCimp(FakeCimp):
                def acquire_controller_lock(self, p):
                    raise SystemExit("bench lock busy")

            st_busy = ui10.TenGBUIState(cimp_mod=BusyCimp(), profile="b1", eff={"bench_host": "192.0.2.10"}, target_mode="bench")
            self.assertEqual(st_busy.run_interactive(None, "cimp_10g", ["intake"]), 75)
            self.assertIn("lock busy", st_busy.status_msg)

    def test_medium4_flash_and_inforom_refused_while_pending_verify_or_hold_tui_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x20f1")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            self._seed_card(root / "ws", "ECID-PEND", "0000:01:00.0", sku_id=0x20F1)
            ST.set_pending_cold_verify("ECID-PEND", {"ecid": "ECID-PEND", "bdf": "0000:01:00.0", "plan_path": str(root / "p1.json")})

            # TUI refuses [F] and [K]
            calls: list[list[str]] = []
            st = ui10.TenGBUIState(
                state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0))[1],
            )
            st.refresh_state()
            st.rom_path = "/opt/roms/9200900008.rom"
            self.assertEqual(st.action_a100_flash(None, execute=True), 1)
            self.assertEqual(st.action_a100_inforom(None, execute=True), 1)
            self.assertEqual(calls, [])

            # CLI flash_a100_vbios & provision_inforom ALSO refuse in SimMachine while pending_cold_verify is set!
            ws_sim = FleetWorkspace(root / "sim_gate")
            sim = SimMachine.init(ws_sim, preset="clean", card_count=1, start_driverless=True)
            bdf = next(iter(sim.data["cards"].keys()))
            with sim_session(ws_sim):
                snaps = IN.intake_fleet(ws_sim)
                ecid = snaps[0]["ecid"]
                ST.set_pending_cold_verify(ecid, {"ecid": ecid, "bdf": bdf, "plan_path": str(root / "p1.json")})
                rom = root / "test.rom"
                rom.write_bytes(b"\x55\xaa" + b"\x00" * 1024)
                with self.assertRaises(RuntimeError) as ctx_f:
                    AV.flash_a100_vbios(bdf, "a100-40g", rom, ws_sim, yes_flash=False)
                self.assertIn("cold-boot verification is still pending", str(ctx_f.exception))
                with self.assertRaises(RuntimeError) as ctx_i:
                    IF.provision_inforom(bdf, root / "ifr_bk", dry_run=True)
                self.assertIn("cold-boot verification is still pending", str(ctx_i.exception))

    def test_medium5_qualify_omits_snapshot_uses_dynamic_timeout_and_survives_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x20f1")])
            mods = root / "modules"
            mods.write_text("nvidia 100 0 - Live 0x0\n", encoding="ascii")
            self._seed_card(root / "ws", "ECID-OK", "0000:01:00.0", sku_id=0x20F1, dsov=0)

            seen: list[tuple[list[str], dict]] = []

            def fake_run(cmd, **kw):
                seen.append((list(cmd), dict(kw)))
                return subprocess.CompletedProcess(cmd, 0, stdout="PASS\n", stderr="")

            st = ui10.TenGBUIState(
                eff={"diag_idle_settle_s": 700, "diag_min_pcie_gen": 4, "diag_min_pcie_width": 8},
                state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods, runner=fake_run,
            )
            st.refresh_state()
            self.assertEqual(st.action_diag("qualify"), 0)
            argv, kw = seen[-1]
            self.assertNotIn("--snapshot", argv)
            self.assertEqual(kw.get("stdin"), subprocess.DEVNULL)
            self.assertGreaterEqual(kw.get("timeout", 0), 1000)

            # TimeoutExpired must return rc=124 cleanly without crashing the TUI!
            st_to = ui10.TenGBUIState(
                state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 10)),
            )
            st_to.refresh_state()
            self.assertEqual(st_to.action_diag("qualify"), 124)
            self.assertIn("FAILED/REFUSED (rc=124)", st_to.status_msg)

    def test_medium6_exact_argvs_rom_staging_8gb_intake_refusal_and_clear_hold_reason(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [
                ("0000:01:00.0", "0x10de", "0x2082"),
                ("0000:02:00.0", "0x10de", "0x20c2"),
            ])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            self._seed_card(root / "ws", "ECID-10G", "0000:01:00.0", sku_id=0x2082, dsov=0)
            rom = root / "hpe.rom"
            rom.write_bytes(b"ROMDATA")

            calls: list[list[str]] = []
            st = ui10.TenGBUIState(
                state_dir=str(root / "ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr=""))[1],
            )
            st.refresh_state()
            st.rom_path = str(rom)

            # 1. 8 GB card MUST be refused even for [I] Intake in 10 GB TUI!
            st.select_index(1)
            self.assertEqual(st.action_intake(), 1)
            self.assertEqual(calls, [])

            # 2. Switch back to 10 GB card: verify exact InfoROM flags (--match-img-ids --no-ecc vs --enable-ecc)
            st.select_index(0)
            self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
            self.assertIn("--match-img-ids", calls[-1])
            self.assertIn("--no-ecc", calls[-1])
            self.assertIn("cold power cycle", st.status_msg)

            st.inforom_enable_ecc = True
            self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
            self.assertIn("--enable-ecc", calls[-1])

            # 3. Multi-card flash requires explicit --index and emits --allow-multi-card --index N
            self.assertEqual(st.action_a100_flash(None, execute=True), 1)  # no index yet!
            self.assertEqual(st.action_a100_flash(None, execute=True, adapter_index=0), 0)
            self.assertIn("--allow-multi-card", calls[-1])
            self.assertIn("--index", calls[-1])
            self.assertIn("cold power cycle", st.status_msg)

            # 4. Bridge repair/restore exact argvs
            self.assertEqual(st.action_a100_bridge(None, mode="repair"), 0)
            self.assertEqual(calls[-1][-2:], ["--repair", "--yes"])
            self.assertEqual(st.action_a100_bridge(None, mode="restore"), 0)
            self.assertEqual(calls[-1][-3:], ["--restore-lnkctl2", "auto", "--yes"])

            # 5. Clear-hold rejects empty/short reason and forwards explicit operator reason
            self.assertEqual(st.action_clear_hold(None, execute=True, reason="ok"), 1)
            self.assertEqual(st.action_clear_hold(None, execute=True, reason="journal_verified_zero_writes"), 0)
            self.assertIn("journal_verified_zero_writes", calls[-1])

            # 6. Remote ROM staging bundles local ROM cleanly into tarball
            tb = ui10._build_stage_tarball(extra_rom_path=rom)
            with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
                names = tf.getnames()
            self.assertIn("staged_vbios.rom", names)
            self.assertFalse(any(n.endswith((".pyc", ".tmp", ".bak")) for n in names))

    def test_cimp_ui_main_auto_routes_local_10g_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({"version": 1, "default_profile": "local", "profiles": {"local": {}}}), encoding="utf-8")
            s_10g = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x2082")])
            buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}),
                mock.patch.object(ui10, "detect_local_ga100_cards_detailed", side_effect=lambda *a, **kw: _ORIG_DET_DETAILED(s_10g)),
                mock.patch.object(ui10, "read_local_driver_status", return_value=(True, "driverless (OK)")),
                contextlib.redirect_stdout(buf),
            ):
                rc = cimp_ui.main(cimp_mod, "local", ["--state-dir", str(root / "ws"), "--summary"])
            self.assertEqual(rc, 0)
            self.assertIn("CiMP 10 GB Software AIO Summary", buf.getvalue())
            self.assertIn("NO Pico required", buf.getvalue())


class TestRound3RegressionAndRestoredGuards(unittest.TestCase):
    def setUp(self) -> None:
        self._gstate_td = tempfile.TemporaryDirectory()
        self._prev_gstate = ST._TEST_GLOBAL_STATE_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = Path(self._gstate_td.name)
        from ten_gb import bar0 as _bar0
        empty_sysfs = str(Path(self._gstate_td.name) / "empty_sysfs")
        self._p_sysfs_b = mock.patch.object(_bar0, "_PCI_SYSFS_DEVICES_ROOT", empty_sysfs)
        self._p_sysfs_av = mock.patch.object(AV, "_PCI_SYSFS_DEVICES_ROOT", empty_sysfs)
        self._p_sysfs_b.start()
        self._p_sysfs_av.start()

    def tearDown(self) -> None:
        self._p_sysfs_av.stop()
        self._p_sysfs_b.stop()
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._prev_gstate
        self._gstate_td.cleanup()

    def test_r3_medium1_remote_cold_cycle_never_self_deadlocks_real_controller_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            key_file = root / "id_test"
            key_file.write_text("dummy\n", encoding="ascii")
            os.chmod(key_file, 0o600)
            ipmi_pw = root / "ipmi.pw"
            ipmi_pw.write_text("dummy\n", encoding="ascii")
            os.chmod(ipmi_pw, 0o600)
            cfg_file.write_text(json.dumps({
                "version": 1,
                "default_profile": "b1",
                "profiles": {
                    "b1": {
                        "bench_host": "192.0.2.10",
                        "bench_user": "root",
                        "bench_port": 22,
                        "ssh_auth": "key",
                        "ssh_key": str(key_file),
                        "power": "ipmi",
                        "ipmi_host": "192.0.2.20",
                        "ipmi_user": "ADMIN",
                        "ipmi_passfile": str(ipmi_pw),
                        "bench_mac": "00:00:5e:dd:ee:01",
                    },
                },
            }), encoding="utf-8")
            os.chmod(cfg_file, 0o600)

            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                eff, _src, cards_cfg = cimp_mod.resolve("b1")
                lock_states: list[tuple[str, bool]] = []

                def fake_cycle_runner(argv, **kw):
                    kind = "cycle" if any(str(a) == "cycle" for a in argv) else "refresh"
                    lock_states.append((kind, cimp_mod.controller_lock_busy("b1")))
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

                st = ui10.TenGBUIState(
                    cimp_mod=cimp_mod, profile="b1", eff=eff, cards_cfg=cards_cfg,
                    target_mode="bench", runner=fake_cycle_runner,
                )
                # Before refresh succeeds, [C] MUST refuse fail-closed (never cold-cycle on stale hold state)!
                self.assertEqual(st.action_cold_cycle(None), 1)
                self.assertIn("DO NOT COLD-BOOT", st.status_msg)
                self.assertEqual(lock_states, [])
                st.last_refresh_ok = True
                rc = st.action_cold_cycle(None)
                self.assertEqual(rc, 0)
                self.assertIn(("cycle", False), lock_states, "cimp_cycle must not see TUI holding controller lock")
                self.assertIn(("refresh", True), lock_states, "post-cycle remote refresh must still hold controller lock")
                self.assertFalse(cimp_mod.controller_lock_busy("b1"), "controller lock must be released after return")

    def test_r3_medium2_non_sim_flash_live_fusebank_renumbered_cross_workspace_and_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rom = root / "a100.rom"
            rom.write_bytes(b"\x55\xaa" + b"\x00" * 1024)
            ws_other = FleetWorkspace.open(root / "different_ws")
            ST.set_pending_cold_verify("ECID-RENUM", {"ecid": "ECID-RENUM", "bdf": "0000:01:00.0", "plan_path": str(root / "p1.json")})

            fake_pf = {
                "ready": True, "issues": [], "warnings": [], "live_devid": "0x20F1", "expected_devid": "0x20F1",
                "detected_ga100_count": 1, "nvflashk": "/fake/nvflashk",
                "rom": {"sha256": "0" * 64, "versions": ["92.00.90.00.08"]},
            }

            class _FakeBank:
                def __init__(self, bdf, allow_writes=False):
                    self.bdf = bdf
                def close(self):
                    pass
                def read_prom(self, off, length):
                    return b"\x55\xaaPCIR" + b"\x00" * (length - 6)

            # 1. Card renumbered to 0000:02:00.0 AND run from different_ws -> live FuseBank catches pending verify!
            with (
                mock.patch.object(AV, "a100_preflight", return_value=fake_pf),
                mock.patch.object(AV, "resolve_adapter_index_for_bdf", return_value=(0, 0x20F1, {})),
                mock.patch.object(AV, "FuseBank", _FakeBank),
                mock.patch.object(AV, "read_ecid", return_value=("ECID-RENUM", "0" * 24, {})),
                mock.patch.object(AV, "hardware_lock", return_value=contextlib.nullcontext()),
            ):
                with self.assertRaises(RuntimeError) as ctx_d:
                    AV.flash_a100_vbios("0000:02:00.0", "a100-40g", rom, ws_other, yes_flash=False)
                self.assertIn("cold-boot verification is still pending", str(ctx_d.exception))

                with self.assertRaises(RuntimeError) as ctx_e:
                    AV.flash_a100_vbios("0000:02:00.0", "a100-40g", rom, ws_other, yes_flash=True, interactive_tty=True)
                self.assertIn("cold-boot verification is still pending", str(ctx_e.exception))

            # 2. Unreadable FuseBank MUST fail closed!
            with (
                mock.patch.object(AV, "a100_preflight", return_value=fake_pf),
                mock.patch.object(AV, "resolve_adapter_index_for_bdf", return_value=(0, 0x20F1, {})),
                mock.patch.object(AV, "FuseBank", side_effect=OSError("BAR0 mmap denied")),
                mock.patch.object(AV, "hardware_lock", return_value=contextlib.nullcontext()),
            ):
                with self.assertRaises(RuntimeError) as ctx_u:
                    AV.flash_a100_vbios("0000:02:00.0", "a100-40g", rom, ws_other, yes_flash=False)
                self.assertIn("unable to read live silicon ECID", str(ctx_u.exception))

            # 3. TUI Stage 5 [D]/[F]/[K] refuses an un-intaken row (no ECID yet)!
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:02:00.0", "0x10de", "0x20f1")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            calls: list[list[str]] = []
            st = ui10.TenGBUIState(
                state_dir=str(ws_other.root), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0))[1],
            )
            st.refresh_state()
            st.rom_path = str(rom)
            self.assertEqual(st.action_a100_flash(None, execute=False), 1)
            self.assertEqual(st.action_a100_flash(None, execute=True), 1)
            self.assertEqual(st.action_a100_inforom(None, execute=True), 1)
            self.assertEqual(calls, [])

    def test_r3_medium3_stage1_0_refused_during_bench_identity_conflict_and_corrupt_burnstate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({
                "version": 1, "default_profile": "b1",
                "profiles": {"b1": {"bench_host": "192.0.2.10", "bench_mac": "00:00:5e:dd:ee:01"}},
            }), encoding="utf-8")
            with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "CIMP_CONFIG": str(cfg_file)}):
                st = cimp_ui.UIState(cimp_mod, "b1")
                # Drive real _curses_main loop sending '0' then 'q' while bench conflict is active!
                keys = iter([ord("0"), ord("q")])
                scr = _FakeScreen(32, 120)
                scr.getch = lambda: next(keys, ord("q"))  # type: ignore[attr-defined]
                scr.keypad = lambda _v: None  # type: ignore[attr-defined]
                scr.timeout = lambda _v: None  # type: ignore[attr-defined]
                with (
                    mock.patch.object(cimp_ui, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act", "ok", "warn", "err", "hdr", "sel", "muted", "bold")}),
                    mock.patch.object(cimp_ui.curses, "noecho"),
                    mock.patch.object(cimp_ui.curses, "cbreak"),
                    mock.patch.object(cimp_ui.curses, "has_colors", return_value=False),
                    mock.patch.object(cimp_ui.curses, "curs_set", side_effect=lambda *a: None),
                    mock.patch.object(cimp_ui, "_ui_tick", side_effect=lambda *a, **k: None),
                    mock.patch.object(st, "start_background_update_check", side_effect=lambda *a, **k: None),
                    mock.patch.object(st, "needs_telemetry_prompt", return_value=False),
                    mock.patch.object(st, "_refresh_bench_conflict", return_value=True),
                    mock.patch.object(st, "_bench_conflict_refusal", return_value="REFUSED: bench identity conflict"),
                    mock.patch.object(cimp_ui, "_draw_header_and_footer", return_value=(3, 28)),
                    mock.patch.object(cimp_ui, "_draw_bench_conflict_panel"),
                    mock.patch.object(cimp_ui, "_read_key_no_paste", side_effect=lambda _s: next(keys, ord("q"))),
                ):
                    cimp_ui._curses_main(scr, st)
                self.assertFalse(st.switch_to_10g, "[0] MUST be refused during bench identity conflict")

                # Corrupt burnstate check names bench-burnstate.json explicitly
                st2 = cimp_ui.UIState(cimp_mod, "b1")
                keys2 = iter([ord("0"), ord("q")])
                with (
                    mock.patch.object(cimp_ui, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act", "ok", "warn", "err", "hdr", "sel", "muted", "bold")}),
                    mock.patch.object(cimp_ui.curses, "noecho"),
                    mock.patch.object(cimp_ui.curses, "cbreak"),
                    mock.patch.object(cimp_ui.curses, "has_colors", return_value=False),
                    mock.patch.object(cimp_ui.curses, "curs_set", side_effect=lambda *a: None),
                    mock.patch.object(cimp_ui, "_ui_tick", side_effect=lambda *a, **k: None),
                    mock.patch.object(st2, "start_background_update_check", side_effect=lambda *a, **k: None),
                    mock.patch.object(st2, "needs_telemetry_prompt", return_value=False),
                    mock.patch.object(st2, "_refresh_bench_conflict", return_value=False),
                    mock.patch.object(st2, "_persisted_armed_boot_id", return_value="__corrupt__"),
                    mock.patch.object(cimp_ui, "_draw_header_and_footer", return_value=(3, 28)),
                    mock.patch.object(cimp_ui, "_draw_stage1"),
                    mock.patch.object(cimp_ui, "_read_key_no_paste", side_effect=lambda _s: next(keys2, ord("q"))),
                ):
                    cimp_ui._curses_main(scr, st2)
                self.assertFalse(st2.switch_to_10g)
                self.assertIn("bench-burnstate.json", st2.status_msg)

                # A burned card also has a hold on record: say what the burn needs, never "type DISCARD HOLD"
                for fault, want in (("", "Stage 7 [C] cold cycle first"), ("KEEP THE POWER ON: x", "KEEP THE POWER ON: x")):
                    st3 = cimp_ui.UIState(cimp_mod, "b1")
                    keys3 = iter([ord("0"), ord("q")])
                    with (
                        mock.patch.object(cimp_ui, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act", "ok", "warn", "err", "hdr", "sel", "muted", "bold")}),
                        mock.patch.object(cimp_ui.curses, "noecho"),
                        mock.patch.object(cimp_ui.curses, "cbreak"),
                        mock.patch.object(cimp_ui.curses, "has_colors", return_value=False),
                        mock.patch.object(cimp_ui.curses, "curs_set", side_effect=lambda *a: None),
                        mock.patch.object(cimp_ui, "_ui_tick", side_effect=lambda *a, **k: None),
                        mock.patch.object(st3, "start_background_update_check", side_effect=lambda *a, **k: None),
                        mock.patch.object(st3, "needs_telemetry_prompt", return_value=False),
                        mock.patch.object(st3, "_refresh_bench_conflict", return_value=False),
                        mock.patch.object(st3, "has_active_hold", return_value=True),
                        mock.patch.object(st3, "_armed_or_cold_cycle_required", return_value=True),
                        mock.patch.object(st3, "_burn_fault_uncycled", return_value=fault),
                        mock.patch.object(cimp_ui, "_draw_header_and_footer", return_value=(3, 28)),
                        mock.patch.object(cimp_ui, "_draw_stage1"),
                        mock.patch.object(cimp_ui, "_read_key_no_paste", side_effect=lambda _s: next(keys3, ord("q"))),
                    ):
                        cimp_ui._curses_main(scr, st3)
                    self.assertFalse(st3.switch_to_10g)
                    self.assertIn(want, st3.status_msg)
                    self.assertNotIn("DISCARD HOLD", st3.status_msg)

    def test_r3_medium4_restored_8gb_refusals_isolated_python_readonly_validation_80x24_and_mixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # (d) collect_host_10g_snapshot is strictly read-only (does not mkdir workspace)
            missing_ws = root / "must_not_exist"
            s_10 = _make_fake_sysfs(root / "s10", [("0000:01:00.0", "0x10de", "0x2082")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            snap_ro = ui10.collect_host_10g_snapshot(missing_ws, sysfs_root=s_10, modules_path=mods)
            self.assertFalse(missing_ws.exists())
            self.assertEqual(snap_ro["classification"]["mode"], "10g")

            # (a) 8 GB card WITH a seeded ECID refused by the 8 GB family guard on ALL 15 actions (0 commands run)
            s_8 = _make_fake_sysfs(root / "s8", [("0000:02:00.0", "0x10de", "0x20c2")])
            ws8 = FleetWorkspace.open(root / "ws8")
            ws8.save_card("ECID-8G-SEEDED", {"ecid": "ECID-8G-SEEDED", "last_bdf": "0000:02:00.0", "sku_id": 0x20C2, "dsov": 0})
            calls: list[list[str]] = []
            st8 = ui10.TenGBUIState(
                state_dir=str(root / "ws8"), target_mode="local", sysfs_root=s_8, modules_path=mods,
                runner=lambda cmd, **kw: (calls.append(list(cmd)), subprocess.CompletedProcess(cmd, 0))[1],
            )
            st8.refresh_state()
            self.assertEqual(st8.selected_row()["ecid"], "ECID-8G-SEEDED")
            st8.rom_path = "/opt/roms/a100.rom"
            for name, fn in (
                ("intake", lambda: st8.action_intake()),
                ("open_plm", lambda: st8.action_rir_open_plm(None)),
                ("rir_dry", lambda: st8.action_rir_burn(None, execute=False)),
                ("rir_exec", lambda: st8.action_rir_burn(None, execute=True)),
                ("plan1", lambda: st8.action_plan(1)),
                ("plan2", lambda: st8.action_plan(2)),
                ("burn_dry", lambda: st8.action_burn(None, execute=False)),
                ("burn_exec", lambda: st8.action_burn(None, execute=True)),
                ("verify_cold", lambda: st8.action_verify_cold()),
                ("flash_dry", lambda: st8.action_a100_flash(None, execute=False)),
                ("flash_exec", lambda: st8.action_a100_flash(None, execute=True)),
                ("inforom_dry", lambda: st8.action_a100_inforom(None, execute=False)),
                ("inforom_exec", lambda: st8.action_a100_inforom(None, execute=True)),
                ("probe48g_screen", lambda: st8.action_probe48g_screen()),
                ("probe48g_run", lambda: st8.action_probe48g_run(None, execute=True)),
            ):
                self.assertEqual(fn(), 1, f"8 GB action {name} must refuse")
                self.assertIn("8 GB family", st8.status_msg, f"8 GB action {name} must hit 8 GB family guard, got: {st8.status_msg}")
            self.assertEqual(calls, [])

            # (b) -I on built argvs, no --non-interactive-confirm, builders refuse that flag
            st10 = ui10.TenGBUIState(state_dir=str(root / "ws10"), target_mode="local", sysfs_root=s_10, modules_path=mods)
            for tool, args in (("cimp_10g", ["intake"]), ("cimp_diag", ["qualify"]), ("cimp_cycle", ["cycle"])):
                av = st10._build_local_argv(tool, args)
                self.assertIn("-I", av)
                self.assertNotIn("--non-interactive-confirm", av)
            with self.assertRaises(ValueError):
                st10._build_local_argv("cimp_10g", ["burn", "--non-interactive-confirm"])
            with self.assertRaises(ValueError):
                st10._build_remote_python_cmd("$d", "cimp_10g", ["burn", "--non-interactive-confirm"])

            # (c) local [C] with no hold spawns nothing + 6-stage render at 120x32 and 80x24
            c_calls: list[list[str]] = []
            st_loc = ui10.TenGBUIState(
                state_dir=str(root / "ws10"), target_mode="local", sysfs_root=s_10, modules_path=mods,
                runner=lambda cmd, **kw: c_calls.append(list(cmd)),
            )
            st_loc.refresh_state()
            self.assertEqual(st_loc.action_cold_cycle(None), 0)
            self.assertEqual(c_calls, [])
            col = {k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act")}
            for h, w in ((32, 120), (24, 80)):
                for stage in range(1, 7):
                    st_loc.stage = stage
                    scr = _FakeScreen(h=h, w=w)
                    ui10._draw_10g_ui(scr, st_loc, col)
                    txt = scr.full_text()
                    self.assertIn("NO PICO", txt)
                    self.assertIn(f"[{stage}:", txt)

            # (e) ROM path and ECID validation
            self.assertFalse(ui10._validate_rom_path("")[0])
            self.assertFalse(ui10._validate_rom_path("-flag.rom")[0])
            self.assertFalse(ui10._validate_rom_path("/tmp/a\nb.rom")[0])
            self.assertTrue(ui10._validate_rom_path("/opt/roms/9200900008.rom")[0])
            with self.assertRaises(ValueError):
                ui10._validate_ecid("-bad")
            with self.assertRaises(ValueError):
                ui10._validate_ecid("ECID;id")
            self.assertEqual(ui10._validate_ecid("LB0901C1-W2-X511-Y5"), "LB0901C1-W2-X511-Y5")

            # (f) remote python3 -I quoting + tarball contains CLIs
            st_rem = ui10.TenGBUIState(eff={"bench_host": "192.0.2.10"}, target_mode="bench", state_dir="/tmp/ws 10")
            rcmd = st_rem._build_remote_python_cmd("$d", "cimp_10g", ["intake", "--bdf", "0000:01:00.0"])
            self.assertIn('python3 -I "$d/tools/cimp/cimp_10g.py"', rcmd)
            self.assertIn("'/tmp/ws 10'", rcmd)
            tb = ui10._build_stage_tarball()
            with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
                tnames = tf.getnames()
            for req_f in ("tools/cimp/cimp_10g.py", "tools/cimp/cimp_diag.py", "tools/cimp/cimp_10g_ui.py"):
                self.assertIn(req_f, tnames)
            self.assertTrue(any(n.startswith("tools/ten_gb/") for n in tnames))

            # (g) mixed bench (0x2082 + 0x20C2) with nopico -> run_checks FAILS!
            t_rc = TestRemoteBenchChecksCycleAndSwitch()
            fails_mix, out_mix = t_rc._run_checks_with_reply(
                "up nopico py node:v22.1.0 dir nonvidia hotplug_nocard:- gpu:0000:01:00.0:0x2082 gpu:0000:02:00.0:0x20c2\n"
            )
            self.assertEqual(fails_mix, 1, out_mix)
            self.assertIn("Mixed bench:", out_mix)
            self.assertIn("FAIL  Pico port present on the bench", out_mix)

            # (LOW) --mode parser + 0x20F1 -> 10g / 0x20B5 -> 8g family asserts
            ap = cimp_ui.build_parser()
            pa = ap.parse_args(["--mode", "10g", "--state-dir", "/tmp/w10", "--summary"])
            self.assertEqual(pa.mode, "10g")
            self.assertEqual(pa.state_dir, "/tmp/w10")
            self.assertTrue(pa.summary)
            self.assertEqual(ui10.build_detected_card("0000:01:00.0", 0x20F1)["family"], "10g")
            self.assertEqual(ui10.build_detected_card("0000:01:00.0", 0x20B5)["family"], "8g")

    def test_r3_low_symlink_rom_resolved_cross_ws_hold_ctrlc_captured_and_verify_unminted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Symlinked controller ROM MUST be staged as real bytes, never a symlink!
            real_rom = root / "real_9200900008.rom"
            real_rom.write_bytes(b"REALROMBYTES1234")
            sym_rom = root / "link.rom"
            sym_rom.symlink_to(real_rom)
            tb = ui10._build_stage_tarball(extra_rom_path=sym_rom)
            with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
                ti = tf.getmember("staged_vbios.rom")
                self.assertTrue(ti.isfile(), "staged_vbios.rom must be a regular file, not a symlink")
                self.assertFalse(ti.issym())
                self.assertEqual(tf.extractfile(ti).read(), b"REALROMBYTES1234")

            # 2. Cross-workspace global hold in _global_holds_dir() blocks [C] ColdCycle!
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x2082")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            hdir = ST._global_holds_dir()
            hdir.mkdir(parents=True, exist_ok=True)
            (hdir / "hold_OTHER_WS_CARD.json").write_text('{"ecid": "OTHER_WS_CARD"}', encoding="utf-8")
            st = ui10.TenGBUIState(state_dir=str(root / "empty_ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods)
            st.refresh_state()
            self.assertEqual(st.action_cold_cycle(None), 1)
            self.assertIn("DO NOT COLD-BOOT", st.status_msg)

            # 3. Ctrl-C during run_captured returns rc=130 cleanly without crashing TUI!
            st_ci = ui10.TenGBUIState(
                state_dir=str(root / "empty_ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: (_ for _ in ()).throw(KeyboardInterrupt()),
            )
            rc_ci, _, err_ci = st_ci.run_captured("cimp_10g", ["intake"])
            self.assertEqual(rc_ci, 130)
            self.assertIn("Ctrl-C", err_ci)

            # 4. verify-cold warns yellow when Pass-1 receipt was NOT minted!
            (hdir / "hold_OTHER_WS_CARD.json").unlink()
            ws = FleetWorkspace.open(root / "vc_ws")
            ws.save_card("ECID-VC", {
                "ecid": "ECID-VC", "last_bdf": "0000:01:00.0", "sku_id": 0x2082, "dsov": 0,
                "latest_plan": str(root / "p.json"),
            })
            (root / "p.json").write_text("{}", encoding="utf-8")
            st_vc = ui10.TenGBUIState(
                state_dir=str(root / "vc_ws"), target_mode="local", sysfs_root=sysfs, modules_path=mods,
                runner=lambda cmd, **kw: subprocess.CompletedProcess(
                    cmd, 0, stdout="Cold Verify: passed=True\n  WARNING: host-global Pass-1 receipt was NOT minted\n", stderr=""
                ),
            )
            st_vc.refresh_state()
            self.assertEqual(st_vc.action_verify_cold(), 0)
            self.assertEqual(st_vc.status_color, "yellow")
            self.assertIn("NOT minted", st_vc.status_msg)

            # 5. Converted family classification: 0x20F1 -> 10g, 0x20B5 -> 8g
            c_f1 = ui10.classify_detected_cards([ui10.build_detected_card("0000:01:00.0", 0x20F1)])
            self.assertEqual(c_f1["mode"], "10g")
            self.assertEqual(c_f1["cards"][0]["family"], "10g")
            c_b5 = ui10.classify_detected_cards([ui10.build_detected_card("0000:01:00.0", 0x20B5)])
            self.assertEqual(c_b5["mode"], "8g")
            self.assertEqual(c_b5["cards"][0]["family"], "8g")

            # 6. cimp_ui.main parses --mode auto|8g|10g and --state-dir end-to-end
            cfg_mode = root / "cfg_mode.json"
            with (
                mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_mode), "CIMP_BENCH_STATE_DIR": str(root / "bs_mode")}),
                mock.patch.object(ui10, "collect_host_10g_snapshot", return_value=ui10.collect_host_10g_snapshot(root / "ws_mode", sysfs_root=sysfs, modules_path=mods)),
                mock.patch.object(ui10, "detect_local_ga100_cards", return_value=([ui10.build_detected_card("0000:01:00.0", 0x2082)], 0, [])),
                mock.patch.object(ui10, "detect_local_ga100_cards_detailed", return_value=([ui10.build_detected_card("0000:01:00.0", 0x2082)], 0, [])),
            ):
                buf10 = io.StringIO()
                with contextlib.redirect_stdout(buf10):
                    rc_m10 = cimp_ui.main(cimp_mod, "default", ["--mode", "10g", "--state-dir", str(root / "ws_mode"), "--summary"])
                self.assertEqual(rc_m10, 0)
                self.assertIn("NO Pico", buf10.getvalue())
                buf8 = io.StringIO()
                with contextlib.redirect_stdout(buf8):
                    rc_m8 = cimp_ui.main(cimp_mod, "default", ["--mode", "8g", "--summary"])
                self.assertEqual(rc_m8, 0)
                self.assertIn("CiMP AIO SUMMARY", buf8.getvalue())
                with self.assertRaises(SystemExit) as bad_m:
                    with contextlib.redirect_stderr(io.StringIO()):
                        cimp_ui.main(cimp_mod, "default", ["--mode", "bogus", "--summary"])
                self.assertEqual(bad_m.exception.code, 2)

            # 7. Symlinked controller ROM is dereferenced into a regular file in the stage tarball
            real_rom = root / "real_9200900008.rom"
            real_rom.write_bytes(b"\x55\xaaTESTROM" + b"\x00" * 128)
            sym_rom = root / "link_a100.rom"
            sym_rom.symlink_to(real_rom)
            st_rem = ui10.TenGBUIState(eff={"bench_host": "192.0.2.10", "bench_py": "/opt/vfi/venv/bin/python3"}, target_mode="bench")
            eff_a, staged_p, tok = st_rem._maybe_stage_local_rom(["a100", "flash", "--rom", str(sym_rom)])
            self.assertEqual(staged_p, real_rom.resolve())
            self.assertEqual(tok, "__CIMP_STAGED_ROM__")
            tb = ui10._build_stage_tarball(extra_rom_path=sym_rom)
            with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
                mi = tf.getmember("staged_vbios.rom")
                self.assertTrue(mi.isreg())
                self.assertFalse(mi.issym())
                self.assertEqual(tf.extractfile(mi).read(), real_rom.read_bytes())

            # 8. bench_py respected + remote plan_sha_check embedded
            rcmd = st_rem._build_remote_python_cmd(
                "$d", "cimp_10g", ["burn", "--plan", "/tmp/p.json"], plan_sha_check=("/tmp/p.json", "a" * 64)
            )
            self.assertIn("/opt/vfi/venv/bin/python3 -I", rcmd)
            self.assertIn("a" * 64, rcmd)
            self.assertIn("exit 41", rcmd)

            # 9. _curses_10g_main stays alive on idle -1 timeouts and exits on real EOF or _terminated_signal
            idle_seq = iter([-1, -1, 3, ord("q")])
            scr_idle = _FakeScreen()
            scr_idle.getch = lambda: next(idle_seq)  # type: ignore[attr-defined]
            scr_idle.keypad = lambda _v: None  # type: ignore[attr-defined]
            scr_idle.timeout_vals = []  # type: ignore[attr-defined]
            scr_idle.timeout = lambda ms: scr_idle.timeout_vals.append(ms)  # type: ignore[attr-defined]
            with (
                mock.patch.object(ui10, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act")}),
                mock.patch.object(ui10.curses, "curs_set", side_effect=lambda *a: None),
                mock.patch.object(ui10, "_stdin_hung_up", return_value=False),
            ):
                self.assertEqual(ui10._curses_10g_main(scr_idle, st_vc), 0)
            self.assertEqual(scr_idle.timeout_vals, [250])
            self.assertIn("Ctrl-C", st_vc.status_msg)
            scr_eof = _FakeScreen()
            scr_eof._eof_on_minus1 = True  # type: ignore[attr-defined]
            scr_eof.getch = lambda: -1  # type: ignore[attr-defined]
            scr_eof.keypad = lambda _v: None  # type: ignore[attr-defined]
            with (
                mock.patch.object(ui10, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act")}),
                mock.patch.object(ui10.curses, "curs_set", side_effect=lambda *a: None),
            ):
                self.assertEqual(ui10._curses_10g_main(scr_eof, st_vc), 0)
            st_vc._terminated_signal = True
            scr_boom = _FakeScreen()
            scr_boom.getch = lambda: (_ for _ in ()).throw(AssertionError("must not call getch after SIGTERM/SIGHUP"))  # type: ignore[attr-defined]
            scr_boom.keypad = lambda _v: None  # type: ignore[attr-defined]
            with (
                mock.patch.object(ui10, "_init_colors", return_value={k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bar", "stage_act")}),
                mock.patch.object(ui10.curses, "curs_set", side_effect=lambda *a: None),
            ):
                self.assertEqual(ui10._curses_10g_main(scr_boom, st_vc), 0)


class TestRound4RealShellPtyReadOnlyAndVMD(unittest.TestCase):
    """Round-4 regressions: real /bin/sh probe_cmd & remote $d, real PTY [0]+idle/Ctrl-C/HUP, read-only snapshot, VMD BDF, post-cycle."""

    def setUp(self) -> None:
        self._gdir = tempfile.TemporaryDirectory()
        self._prev_g = ST._TEST_GLOBAL_STATE_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = Path(self._gdir.name)

    def tearDown(self) -> None:
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._prev_g
        self._gdir.cleanup()

    def test_r4_high1_probe_cmd_real_sh_root_and_nonroot_sudo_all_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            holds = root / "holds"
            inprog = root / "in_progress"
            holds.mkdir()
            inprog.mkdir()
            burn_lk = root / "burn.lock"
            pico_lk = root / "pico.lock"
            cmd = cimp_mod._build_cycle_hold_probe_cmd(
                holds_dir=str(holds),
                in_progress_dir=str(inprog),
                burn_lock=str(burn_lk),
                pico_lock=str(pico_lk),
            )

            def make_bin(uid_str: str, sudo_ok: bool = True) -> Path:
                bd = root / f"bin_{uid_str}_{int(sudo_ok)}"
                bd.mkdir(exist_ok=True)
                id_sh = bd / "id"
                id_sh.write_text(f"#!/bin/sh\necho {uid_str}\n", encoding="ascii")
                id_sh.chmod(0o755)
                sudo_sh = bd / "sudo"
                if sudo_ok:
                    sudo_sh.write_text("#!/bin/sh\n[ \"$1\" = \"-n\" ] && shift\nexec \"$@\"\n", encoding="ascii")
                else:
                    sudo_sh.write_text("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n", encoding="ascii")
                sudo_sh.chmod(0o755)
                return bd

            def run_probe(bin_dir: Path) -> subprocess.CompletedProcess:
                env = dict(os.environ)
                env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
                return subprocess.run(["/bin/sh", "-c", cmd], env=env, capture_output=True, text=True, check=False)

            bin_root = make_bin("0", True)
            bin_user_ok = make_bin("1000", True)
            bin_user_fail = make_bin("1000", False)

            # 1. Clean empty dirs + leftover .tmp files -> rc 0 for both root and non-root
            (holds / "partial.json.tmp").write_text("{}", encoding="utf-8")
            (inprog / "bip.json.tmp").write_text("{}", encoding="utf-8")
            self.assertEqual(run_probe(bin_root).returncode, 0)
            self.assertEqual(run_probe(bin_user_ok).returncode, 0)

            # 2. Non-root without passwordless sudo -> rc 45 with sudo stderr preserved!
            p_nosudo = run_probe(bin_user_fail)
            self.assertEqual(p_nosudo.returncode, 45)
            self.assertIn("password is required", p_nosudo.stderr)

            # 3. Real hold *.json -> rc 42 for BOTH root and non-root!
            hold_f = holds / "ECID-HOLD.json"
            hold_f.write_text('{"ecid":"ECID-HOLD"}', encoding="utf-8")
            self.assertEqual(run_probe(bin_root).returncode, 42)
            self.assertEqual(run_probe(bin_user_ok).returncode, 42)
            hold_f.unlink()

            # 4. Real in_progress *.json -> rc 43 for BOTH root and non-root!
            bip_f = inprog / "ECID-BIP.json"
            bip_f.write_text('{"ecid":"ECID-BIP"}', encoding="utf-8")
            self.assertEqual(run_probe(bin_root).returncode, 43)
            self.assertEqual(run_probe(bin_user_ok).returncode, 43)
            bip_f.unlink()

            # 5. Held burn flock -> rc 1 (NOT masked into 44!) for BOTH root and non-root!
            with open(burn_lk, "w") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    self.assertEqual(run_probe(bin_root).returncode, 1)
                    self.assertEqual(run_probe(bin_user_ok).returncode, 1)
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    def test_r4_low_remote_burn_dryrun_nonroot_stage_d_and_rc41_disarm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage_d = root / "stage_dir"
            (stage_d / "tools" / "cimp").mkdir(parents=True)
            marker = root / "ran.txt"
            (stage_d / "tools" / "cimp" / "cimp_10g.py").write_text(
                f"import pathlib, sys\npathlib.Path({str(marker)!r}).write_text(' '.join(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            plan_f = root / "plan.json"
            plan_bytes = b'{"pass": 1}'
            plan_f.write_bytes(plan_bytes)
            good_sha = ui10.sha256_bytes(plan_bytes)

            bin_nonroot = root / "bin_nr"
            bin_nonroot.mkdir()
            (bin_nonroot / "id").write_text("#!/bin/sh\necho 1000\n", encoding="ascii")
            (bin_nonroot / "id").chmod(0o755)
            (bin_nonroot / "sudo").write_text("#!/bin/sh\n[ \"$1\" = \"-n\" ] && shift\nexec \"$@\"\n", encoding="ascii")
            (bin_nonroot / "sudo").chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{bin_nonroot}:{env.get('PATH', '/usr/bin:/bin')}"

            st = ui10.TenGBUIState(eff={"bench_host": "192.0.2.10", "bench_py": sys.executable}, target_mode="bench")
            inner = st._build_remote_python_cmd(
                "$d", "cimp_10g", ["burn", "--bdf", "0000:01:00.0", "--plan", str(plan_f)],
                plan_sha_check=(str(plan_f), good_sha),
            )
            res_ok = subprocess.run(["/bin/sh", "-c", f'd={str(stage_d)!r}; {inner}'], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("burn --bdf 0000:01:00.0", marker.read_text(encoding="utf-8"))

            marker.unlink()
            plan_f.write_bytes(b'{"pass": 2, "tampered": true}')
            res_bad = subprocess.run(["/bin/sh", "-c", f'd={str(stage_d)!r}; {inner}'], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(res_bad.returncode, 41)
            self.assertFalse(marker.exists())

            st_b = ui10.TenGBUIState(
                cimp_mod=types.SimpleNamespace(ssh_base=lambda _e: ["ssh", "bench"]),
                eff={"bench_host": "192.0.2.10"}, target_mode="bench",
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 41, stdout="", stderr="changed"),
            )
            st_b.rows = [{
                "bdf": "0000:01:00.0", "device_id": 0x2082, "device_hex": "0x2082", "family": "10g",
                "ecid": "ECID-41", "offline": False, "ambiguous": False, "ws": {},
            }]
            st_b.selected_idx = 0
            st_b.active_plan = {
                "path": str(plan_f), "sha256": good_sha, "ecid": "ECID-41", "pass_num": 1,
                "plan_kind": "pass1", "options": st_b.current_plan_options(),
                "ff_count": 5, "col_pending": 0, "target_devida": "0x20F1", "target_fbp": "0x840",
            }
            self.assertEqual(st_b.action_burn(None, execute=False), 41)
            self.assertIsNone(st_b.active_plan)
            self.assertIn("changed on bench", st_b.status_msg)

    def test_r4_low_collect_snapshot_truly_readonly_vmd_bdf_and_post_cycle_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            absent_global = root / "must_not_create_global"
            prev = ST._TEST_GLOBAL_STATE_OVERRIDE
            ST._TEST_GLOBAL_STATE_OVERRIDE = absent_global
            try:
                sysfs_vmd = _make_fake_sysfs(root / "sysfs_vmd", [("10000:01:00.0", "0x10de", "0x2082")])
                mods = root / "modules"
                mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
                snap = ui10.collect_host_10g_snapshot(root / "absent_ws", sysfs_root=sysfs_vmd, modules_path=mods)
                self.assertFalse(absent_global.exists(), "collect_host_10g_snapshot must never create /var/lib/cimp")
                self.assertEqual(snap["global_blockers"], [])

                ws = FleetWorkspace.open(root / "ws_vmd")
                ws.save_card("ECID-VMD", {"ecid": "ECID-VMD", "last_bdf": "00010000:01:00.0", "sku_id": 0x2082, "dsov": 0, "stage": "DSOV_OPEN"})
                st = ui10.TenGBUIState(
                    state_dir=str(ws.root), target_mode="local", sysfs_root=sysfs_vmd, modules_path=mods,
                    runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr=""),
                )
                st.refresh_state()
                self.assertEqual(st.selected_row()["ecid"], "ECID-VMD")
                self.assertTrue(st._is_cached_row(st.selected_row()))
                self.assertEqual(st.action_intake(), 0)
                self.assertFalse(st._is_cached_row(st.selected_row()), "VMD cached marker must clear after [I]")

                st.session_intaked_bdfs.clear()
                st._cold_cycle_needs_reintake = True
                self.assertEqual(st.action_plan(1), 1)
                self.assertIn("cold power cycle completed", st.status_msg)
                self.assertEqual(st.action_intake(), 0)
                self.assertFalse(st._is_cached_row(st.selected_row()))
            finally:
                ST._TEST_GLOBAL_STATE_OVERRIDE = prev

    def test_r4_medium1_real_pty_idle_3s_after_timeout_ctrlc_and_hangup(self) -> None:
        """Real PTY child test: 1000ms inherited timeout reset, 2.5s idle stays alive, Ctrl-C stays alive, HUP exits 0 cleanly."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = _make_fake_sysfs(root / "sysfs", [("0000:01:00.0", "0x10de", "0x2082")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            harness = root / "pty_harness.py"
            harness.write_text(
                f"""import curses, pathlib, sys
sys.path.insert(0, {str(TOOLS)!r})
sys.path.insert(0, {str(TOOLS / 'cimp')!r})
import ten_gb.state as ST
import cimp_10g_ui as ui10
ST._TEST_GLOBAL_STATE_OVERRIDE = pathlib.Path({str(root / 'gstate')!r})
scr = curses.initscr()
scr.timeout(1000)
curses.endwin()
rc = ui10.run_10g_tui(state_dir={str(root / 'ws')!r}, target_mode="local", sysfs_root={str(sysfs)!r}, modules_path={str(mods)!r})
sys.exit(int(rc or 0))
""",
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["TERM"] = "xterm-256color"

            m_fd, s_fd = pty.openpty()
            proc = subprocess.Popen(
                [sys.executable, "-I", str(harness)],
                stdin=s_fd, stdout=s_fd, stderr=s_fd, env=env, close_fds=True, start_new_session=True,
            )
            os.close(s_fd)
            try:
                time.sleep(2.3)
                self.assertIsNone(proc.poll(), "10 GB TUI exited prematurely during idle after 1000ms timeout!")
                os.write(m_fd, b"\x03")
                time.sleep(0.6)
                self.assertIsNone(proc.poll(), "10 GB TUI exited on idle Ctrl-C instead of staying up!")
                os.write(m_fd, b"q")
                rc = proc.wait(timeout=5)
                self.assertEqual(rc, 0)
            finally:
                try:
                    os.close(m_fd)
                except OSError:
                    pass
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)

            m_fd2, s_fd2 = pty.openpty()
            err_log = root / "hup_stderr.txt"
            with open(err_log, "wb") as ef:
                proc2 = subprocess.Popen(
                    [sys.executable, "-I", str(harness)],
                    stdin=s_fd2, stdout=s_fd2, stderr=ef, env=env, close_fds=True, start_new_session=True,
                )
            os.close(s_fd2)
            try:
                time.sleep(0.5)
                os.close(m_fd2)
                rc2 = proc2.wait(timeout=5)
                self.assertEqual(rc2, 0)
                err_txt = err_log.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn("Traceback", err_txt, f"Unexpected traceback on PTY hangup:\n{err_txt}")
            finally:
                if proc2.poll() is None:
                    proc2.kill()
                    proc2.wait(timeout=3)


    def test_r5_medium1_8gb_probe_bench_locks_free_stage7_cycle_and_per_card_post_cycle_guidance(self) -> None:
        """MEDIUM 1 + LOWs: probe_bench_locks_free checks 10 GB holds (42-45) & lock rc 10/11 via real /bin/sh; bootrun/cycle guard; per-card post-[C] & cached guidance."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            holds = root / "holds"
            inprog = root / "in_progress"
            holds.mkdir()
            inprog.mkdir()
            burn_lk = root / "burn.lock"
            pico_lk = root / "pico.lock"

            # 1. Real /bin/sh verification of _build_cycle_hold_probe_cmd(burn_rc=10, pico_rc=11)
            cmd = cimp_mod._build_cycle_hold_probe_cmd(
                holds_dir=str(holds), in_progress_dir=str(inprog),
                burn_lock=str(burn_lk), pico_lock=str(pico_lk),
                burn_rc=10, pico_rc=11,
            )
            bd = root / "bin_root"
            bd.mkdir()
            (bd / "id").write_text("#!/bin/sh\necho 0\n", encoding="ascii")
            (bd / "id").chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{bd}:{env.get('PATH', '/usr/bin:/bin')}"

            self.assertEqual(subprocess.run(["/bin/sh", "-c", cmd], env=env, check=False).returncode, 0)
            with open(burn_lk, "w") as bf:
                fcntl.flock(bf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    self.assertEqual(subprocess.run(["/bin/sh", "-c", cmd], env=env, check=False).returncode, 10)
                finally:
                    fcntl.flock(bf.fileno(), fcntl.LOCK_UN)
            with open(pico_lk, "w") as pf:
                fcntl.flock(pf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    self.assertEqual(subprocess.run(["/bin/sh", "-c", cmd], env=env, check=False).returncode, 11)
                finally:
                    fcntl.flock(pf.fileno(), fcntl.LOCK_UN)
            hf = holds / "hold_X.json"
            hf.write_text('{"ecid":"X"}', encoding="utf-8")
            self.assertEqual(subprocess.run(["/bin/sh", "-c", cmd], env=env, check=False).returncode, 42)
            hf.unlink()
            bf2 = inprog / "bip_X.json"
            bf2.write_text('{"ecid":"X"}', encoding="utf-8")
            self.assertEqual(subprocess.run(["/bin/sh", "-c", cmd], env=env, check=False).returncode, 43)
            bf2.unlink()

            # 2. Extract and run the EXACT 10 GB hold probe from bootrun.sh via real /bin/sh (root + non-root)
            br_txt = (TOOLS / "runner" / "bootrun.sh").read_text(encoding="utf-8")
            self.assertIn("CIMP_10G_HOLD_EOF", br_txt)
            self.assertIn("CIMP_10G_HOLD_EOF", (TOOLS / "runner" / "cycle.sh").read_text(encoding="utf-8"))
            hd_start = br_txt.index("<<'CIMP_10G_HOLD_EOF' || true\n") + len("<<'CIMP_10G_HOLD_EOF' || true\n")
            hd_end = br_txt.index("\nCIMP_10G_HOLD_EOF\n", hd_start)
            br_probe = br_txt[hd_start:hd_end].replace("/var/lib/cimp", str(root / "cimp_state"))
            # Absent /var/lib/cimp returns 0 even for non-root without sudo!
            bd_nosudo = root / "bin_nosudo"
            bd_nosudo.mkdir()
            (bd_nosudo / "id").write_text("#!/bin/sh\necho 1000\n", encoding="ascii")
            (bd_nosudo / "id").chmod(0o755)
            (bd_nosudo / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="ascii")
            (bd_nosudo / "sudo").chmod(0o755)
            env_ns = dict(os.environ)
            env_ns["PATH"] = f"{bd_nosudo}:{env_ns.get('PATH', '/usr/bin:/bin')}"
            self.assertEqual(subprocess.run(["/bin/sh", "-c", br_probe], env=env_ns, check=False).returncode, 0)
            (root / "cimp_state" / "holds").mkdir(parents=True)
            self.assertEqual(subprocess.run(["/bin/sh", "-c", br_probe], env=env_ns, check=False).returncode, 45)
            (root / "cimp_state" / "holds" / "h1.json").write_text("{}", encoding="utf-8")
            self.assertEqual(subprocess.run(["/bin/sh", "-c", br_probe], env=env, check=False).returncode, 42)

            # 3. probe_bench_locks_free maps 42/43/44/45 to DO NOT COLD-BOOT refusals AND invokes _build_cycle_hold_probe_cmd
            cfg_p = root / "cfg.json"
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "CIMP_BENCH_STATE_DIR": str(root / "bs")}):
                cfg_p.write_text(json.dumps({
                    "profiles": {"b1": {"bench_host": "192.0.2.10", "bench_user": "root", "ssh_auth": "key", "power": "ipmi", "bench_mac": "00:00:5e:00:53:01"}},
                }), encoding="utf-8")
                eff, _src, cards_cfg = cimp_mod.resolve("b1")
                for rc_code, want_sub in (
                    (0, "bench locks free"),
                    (10, "vfi-burn.lock"),
                    (11, "vfi-pico.lock"),
                    (42, "DO NOT COLD-BOOT"),
                    (43, "DO NOT COLD-BOOT"),
                    (44, "DO NOT COLD-BOOT"),
                    (45, "DO NOT COLD-BOOT"),
                ):
                    seen_cmds: list[str] = []

                    def _fake_ssh(argv, **kw):
                        seen_cmds.append(str(argv[-1]))
                        return subprocess.CompletedProcess(argv, rc_code, stdout="", stderr="sudo: password required")

                    with mock.patch.object(cimp_ui.subprocess, "run", side_effect=_fake_ssh):
                        ok, msg = cimp_ui.probe_bench_locks_free(cimp_mod, "b1", eff, cards_cfg)
                    self.assertEqual(ok, rc_code == 0, msg)
                    self.assertIn(want_sub, msg)
                    self.assertIn("/var/lib/cimp/holds", seen_cmds[0])

                # 4. 8 GB Stage 7 [C] (run_cold_ipmi_cycle_screen) refuses on rc=42 hold WITHOUT running cycle.sh!
                st8 = cimp_ui.UIState(cimp_mod, "b1")
                with (
                    mock.patch.object(cimp_ui.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 42, "", "")) as m_sub,
                    mock.patch("builtins.input", return_value=""),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertFalse(cimp_ui.run_cold_ipmi_cycle_screen(st8))
                self.assertIn("DO NOT COLD-BOOT", st8.status_msg)
                self.assertEqual(m_sub.call_count, 1)

            # 5. Per-card post-[C] re-intake guard on multi-card bench + cached _next_guidance + no [R] typo!
            sysfs2 = _make_fake_sysfs(root / "s2", [("0000:01:00.0", "0x10de", "0x2082"), ("0000:02:00.0", "0x10de", "0x2082")])
            mods = root / "modules"
            mods.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
            ws2 = FleetWorkspace.open(root / "ws2")
            ws2.save_card("ECID-A", {"ecid": "ECID-A", "last_bdf": "0000:01:00.0", "sku_id": 0x2082, "dsov": 0, "stage": "DSOV_OPEN"})
            ws2.save_card("ECID-B", {"ecid": "ECID-B", "last_bdf": "0000:02:00.0", "sku_id": 0x2082, "dsov": 0, "stage": "DSOV_OPEN"})
            st2 = ui10.TenGBUIState(
                state_dir=str(ws2.root), target_mode="local", sysfs_root=sysfs2, modules_path=mods,
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout='{"path":"/tmp/p.json","ff":{"records":[],"summary":{}},"column":{"pending_count":0}}', stderr=""),
            )
            self.assertEqual(st2.action_cold_cycle(None), 1)
            self.assertNotIn("[R]", st2.status_msg)

            st2.refresh_state()
            g1, c1 = ui10._next_guidance(st2)
            self.assertEqual(c1, "yellow")
            self.assertIn("CACHED", g1)
            self.assertNotIn("skip RIR", g1)
            st2.stage = 2
            g2, c2 = ui10._next_guidance(st2)
            self.assertEqual(c2, "yellow")
            self.assertIn("CACHED", g2)
            st2.stage = 1

            st2._cold_cycle_needs_reintake = True
            st2.session_intaked_bdfs.clear()
            st2.select_index(0)
            self.assertEqual(st2.action_intake(), 0)
            self.assertFalse(st2._is_cached_row(st2.selected_row()))
            st2.select_index(1)
            self.assertTrue(st2._is_cached_row(st2.selected_row()))
            self.assertEqual(st2.action_plan(1), 1)
            self.assertIn("cold power cycle completed", st2.status_msg)

            # "Card is finished" is about the card in the slot: not an absent one, not another card put in its place, and not
            # one with a repair or an extra loaded. The plan of the last pass stays loaded after a normal finish.
            row_f = {"bdf": "0000:01:00.0", "ecid": "ECID-A", "device_id": 0x20F1, "dsov": 0, "stage": "QUALIFIED_READY", "ws": {"sku_id": 0x20F1}}
            for extra, plan, done in (
                ({}, None, True), ({"stage": "BURNED_NEEDS_QUALIFY"}, None, True), ({"stage": "GATE_OPEN_READY_TO_PLAN"}, None, False),
                ({"offline": True}, None, False), ({"device_id": 0x2082}, None, False),
                ({}, {"ecid": "ECID-A", "pass_num": 1, "ff_count": 1}, False), ({}, {"ecid": "ECID-A", "pass_num": 2, "ff_count": 0}, True),
                ({}, {"ecid": "ECID-B", "pass_num": 1, "ff_count": 1}, True),
            ):
                st2.active_plan = plan
                with (
                    mock.patch.object(st2, "selected_row", return_value=dict(row_f, **extra)),
                    mock.patch.object(st2, "bench_hold_blockers", return_value=[]),
                    mock.patch.object(st2, "_is_cached_row", return_value=False),
                ):
                    self.assertEqual("Card is finished" in ui10._next_guidance(st2)[0], done, (extra, plan))



class TestRound6PolishItems(unittest.TestCase):
    """Coverage for live-matrix polish items 1..5."""

    @staticmethod
    def _base_live_report(**overrides):
        checks = {
            "name": "NVIDIA A100-PCIE-40GB",
            "bdf": "00000000:01:00.0",
            "pci_device_id": "0x20F110DE",
            "pci_sub_device_id": "0x145F10DE",
            "vbios": "92.00.90.00.08",
            "memory_mib": 40960,
            "bar1_mib": 65536,
            "pcie_gen_cur": "4",
            "pcie_gen_max": "4",
            "sm_count": 122,
            "ecc_current": "Enabled",
            "ecc_post_ok": True,
            "ecc_uncorr_dram_post": "0",
            "ecc_uncorr_sram_post": "0",
            "ecc_corr_dram_post": "0",
            "ecc_corr_sram_post": "0",
            "remapped_uncorr_post": "0",
            "remapped_corr_post": "0",
            "remapped_fail_post": "No",
            "dmesg_ok": True,
            "xid_count": 0,
        }
        checks.update(overrides)
        return {"checks": checks, "sweep": None, "sweep_requested": False, "errors": []}

    def test_item1_verify_live_family_aware_40g_48g_80g_and_unknown(self):
        import cimp_a100 as ca

        # 1a. 0x20F1 40 GiB: WITHOUT expect_sm fails closed ("SM count NOT verified"); WITH expect_sm=122 or allow_unverified_sm PASSES
        rep_40 = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=122)
        ok_unv, errs_unv = ca.evaluate_live_a100_report(rep_40, require_gen4=True, require_sweep=False)
        self.assertFalse(ok_unv)
        self.assertIn("SM count NOT verified", "\n".join(errs_unv))
        ok, errs = ca.evaluate_live_a100_report(rep_40, expect_sm=122, require_gen4=True, require_sweep=False)
        self.assertTrue(ok, errs)
        ok_alw, errs_alw = ca.evaluate_live_a100_report(rep_40, require_gen4=True, require_sweep=False, allow_unverified_sm=True)
        self.assertTrue(ok_alw, errs_alw)

        # 1b. 0x20F1 48 GiB variant (49152 MiB, 64 GiB BAR1) -> PASS with expect_sm=108
        rep_48 = self._base_live_report(memory_mib=49152, bar1_mib=65536, sm_count=108)
        ok, errs = ca.evaluate_live_a100_report(rep_48, expect_sm=108, require_gen4=True, require_sweep=False)
        self.assertTrue(ok, errs)

        # 1c. 0x20F1 invalid subsys / memory / BAR1 -> FAIL
        rep_bad_40 = self._base_live_report(pci_sub_device_id="0x153310DE", memory_mib=10240, bar1_mib=16384)
        ok, errs = ca.evaluate_live_a100_report(rep_bad_40, require_sweep=False)
        self.assertFalse(ok)
        joined = "\n".join(errs)
        self.assertIn("0x145F", joined)
        self.assertIn("40960 MiB or 49152 MiB", joined)
        self.assertIn("< 64 GiB", joined)

        # 1d. Unknown PCI ID (e.g. stock 0x2082 or non-A100 0x27B8) -> clear family message + cimp diag qualify
        for unk_id in ("0x208210DE", "0x27B810DE"):
            rep_unk = self._base_live_report(pci_device_id=unk_id)
            ok, errs = ca.evaluate_live_a100_report(rep_unk, require_sweep=False)
            self.assertFalse(ok)
            j = "\n".join(errs)
            self.assertIn("0x20B5", j)
            self.assertIn("0x20F1", j)
            self.assertIn("cimp diag qualify", j)

        # 1e. 0x20B5 80 GB path unchanged (rejects 40 GiB / 64 GiB BAR1 / 0x145F with original messages)
        rep_80_good = self._base_live_report(
            name="NVIDIA A100 80GB PCIe",
            pci_device_id="0x20B510DE",
            pci_sub_device_id="0x153310DE",
            memory_mib=81920,
            bar1_mib=131072,
            sm_count=128,
        )
        ok, errs = ca.evaluate_live_a100_report(rep_80_good, require_gen4=True, require_sweep=False)
        self.assertTrue(ok, errs)

        rep_80_bad = self._base_live_report(
            pci_device_id="0x20B510DE",
            pci_sub_device_id="0x145F10DE",
            memory_mib=40960,
            bar1_mib=65536,
        )
        ok, errs = ca.evaluate_live_a100_report(rep_80_bad, require_sweep=False)
        self.assertFalse(ok)
        j80 = "\n".join(errs)
        self.assertIn("is not 0x1533", j80)
        self.assertIn("< 80000 (expected 81920 MiB)", j80)
        self.assertIn("< 128 GiB", j80)

        # 1f. Read-only 10 GB workspace expected-SM lookup (cold_verify -> card.json -> plan.json) via CLI --state-dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = FleetWorkspace.open(root / "ws10")
            cdir = ws.card_dir("ECID-10G-40")
            cv_path = cdir / "cold_verify_0000_01_00.0.json"
            cv_path.write_text(json.dumps({"passed": True, "sms_active": 122}), encoding="utf-8")
            ws.save_card(
                "ECID-10G-40",
                {
                    "ecid": "ECID-10G-40",
                    "last_bdf": "0000:01:00.0",
                    "expected_sm_count": 122,
                    "last_cold_verify_path": str(cv_path),
                },
            )
            mock_ok = root / "mock_ok.json"
            mock_ok.write_text(json.dumps(rep_40), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc_ok = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_ok), "--no-sweep", "--state-dir", str(ws.root)])
            self.assertEqual(rc_ok, 0, buf.getvalue())
            self.assertIn("A100 LIVE VERIFY: PASS", buf.getvalue())

            # Mismatched SM count against saved cold-verify record MUST fail
            rep_40_low_sm = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=118)
            mock_bad_sm = root / "mock_bad_sm.json"
            mock_bad_sm.write_text(json.dumps(rep_40_low_sm), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as buf2:
                rc_bad = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_bad_sm), "--no-sweep", "--state-dir", str(ws.root)])
            self.assertEqual(rc_bad, 1, buf2.getvalue())
            self.assertIn("expected 122", buf2.getvalue())

            # Failed cold-verify receipt is ignored and falls back to plan ff.summary.sm_after
            ws2 = FleetWorkspace.open(root / "ws10_plan")
            cdir2 = ws2.card_dir("ECID-10G-48")
            cv_fail = cdir2 / "cold_verify_fail.json"
            cv_fail.write_text(json.dumps({"passed": False, "sms_active": 99}), encoding="utf-8")
            plan_p = ws2.root / "plans" / "plan_48.json"
            plan_p.write_text(json.dumps({"ff": {"summary": {"sm_after": 108}}}), encoding="utf-8")
            ws2.save_card(
                "ECID-10G-48",
                {
                    "ecid": "ECID-10G-48",
                    "last_bdf": "0000:01:00.0",
                    "last_cold_verify_path": str(cv_fail),
                    "latest_plan": str(plan_p),
                },
            )
            self.assertEqual(ca._lookup_10g_expected_sm("00000000:01:00.0", state_dir=str(ws2.root)), 108)

    def test_item2_runner_timeout_124_allows_cycle_and_42_blocks(self):
        # Real bash execution of tools/runner/cycle.sh with fake power.sh and fake ssh
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_dir = root / "runner"
            runner_dir.mkdir()
            cycle_dst = runner_dir / "cycle.sh"
            cycle_dst.write_text((REPO / "tools/runner/cycle.sh").read_text(encoding="utf-8"), encoding="utf-8")
            cycle_dst.chmod(0o755)
            called_marker = root / "power_cycle_called.txt"
            (runner_dir / "power.sh").write_text(
                f"#!/bin/bash\n"
                f"ssh_batch() {{ echo '-o BatchMode=yes'; }}\n"
                f"power_cycle() {{ echo \"CALLED:$1\" > {shlex.quote(str(called_marker))}; return 0; }}\n",
                encoding="utf-8",
            )
            conf = runner_dir / "bench.conf"
            conf.write_text("BENCH_SSH=fake-bench\nOFFWAIT=45\n", encoding="utf-8")

            # Case A: hung ssh (sleep 10) hits timeout (rc=124) in 1s and proceeds to power_cycle
            bin_hang = root / "bin_hang"
            bin_hang.mkdir()
            ssh_hang = bin_hang / "ssh"
            ssh_hang.write_text("#!/bin/sh\nsleep 10\n", encoding="utf-8")
            ssh_hang.chmod(0o755)
            env_hang = dict(os.environ)
            env_hang["PATH"] = f"{bin_hang}:{os.environ.get('PATH', '')}"
            env_hang["BENCH_CONF"] = str(conf)
            env_hang["CIMP_HOLD_PROBE_TIMEOUT"] = "1"
            t0 = time.monotonic()
            p_hang = subprocess.run(["bash", str(cycle_dst)], env=env_hang, capture_output=True, text=True, timeout=10)
            elapsed = time.monotonic() - t0
            self.assertEqual(p_hang.returncode, 0, p_hang.stderr)
            self.assertLess(elapsed, 6.0, f"timeout 1 should cut hung ssh promptly, took {elapsed:.2f}s")
            self.assertTrue(called_marker.is_file(), "power_cycle must run after rc=124 timeout")
            self.assertIn("CALLED:cycle_command", called_marker.read_text(encoding="utf-8"))

            # Case B: active 10 GB hold (ssh exits 42) refuses with rc=3 and NEVER calls power_cycle
            called_marker.unlink()
            bin_hold = root / "bin_hold"
            bin_hold.mkdir()
            ssh_hold = bin_hold / "ssh"
            ssh_hold.write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
            ssh_hold.chmod(0o755)
            env_hold = dict(env_hang)
            env_hold["PATH"] = f"{bin_hold}:{os.environ.get('PATH', '')}"
            p_hold = subprocess.run(["bash", str(cycle_dst)], env=env_hold, capture_output=True, text=True, timeout=10)
            self.assertEqual(p_hold.returncode, 3, p_hold.stderr)
            self.assertIn("DO NOT COLD-BOOT", p_hold.stderr)
            self.assertFalse(called_marker.exists(), "power_cycle must NOT run on rc=42 hold")

        # Verify bootrun.sh wraps both boot_id reads and 10 GB hold probe with timeout + handles 124
        br_txt = (REPO / "tools/runner/bootrun.sh").read_text(encoding="utf-8")
        self.assertGreaterEqual(br_txt.count('timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh'), 4)
        self.assertIn("124|255)", br_txt)
        self.assertIn("_check_10g_holds_before_cycle", br_txt)

    def test_item3_8g_headless_summary_prints_detected_line(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir()
            home_dir = root / "home"
            home_dir.mkdir()
            xdg_dir = root / "xdg"
            xdg_dir.mkdir()
            sysfs_8g = _make_fake_sysfs(root / "s8", [("0000:41:00.0", "0x10de", "0x20b5")])
            sysfs_l4 = _make_fake_sysfs(root / "sl4", [("0000:01:00.0", "0x10de", "0x27b8")])
            orig_det = ui10.detect_local_ga100_cards_detailed
            iso_env = {
                "HOME": str(home_dir),
                "XDG_CONFIG_HOME": str(xdg_dir),
                "CIMP_CONFIG": str(cfg_dir / "config.json"),
                "CIMP_CONFIG_DIR": str(cfg_dir),
            }
            with mock.patch.dict(os.environ, iso_env):
                with (
                    mock.patch.object(ui10, "detect_local_ga100_cards_detailed", side_effect=lambda *a, **k: orig_det(sysfs_8g)),
                    contextlib.redirect_stdout(io.StringIO()) as out8,
                ):
                    rc8 = cimp_ui.main(cimp_mod, "default", ["--summary"])
                self.assertEqual(rc8, 0)
                self.assertIn("Detected: 8 GB family detected:", out8.getvalue())
                self.assertIn("0x20B5", out8.getvalue())

                with (
                    mock.patch.object(ui10, "detect_local_ga100_cards_detailed", side_effect=lambda *a, **k: orig_det(sysfs_l4)),
                    contextlib.redirect_stdout(io.StringIO()) as outl4,
                ):
                    rcl4 = cimp_ui.main(cimp_mod, "default", ["--summary"])
                self.assertEqual(rcl4, 0)
                self.assertIn("Detected: No GA100", outl4.getvalue())
                self.assertIn("0x27B8", outl4.getvalue())

    def test_item4_10g_missing_bench_py_actionable_error_and_docs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir()
            home_dir = root / "home"
            home_dir.mkdir()
            xdg_dir = root / "xdg"
            xdg_dir.mkdir()
            key_f = root / "id_ed25519"
            key_f.write_text("dummy\n", encoding="utf-8")
            key_f.chmod(0o600)
            iso_env = {
                "HOME": str(home_dir),
                "XDG_CONFIG_HOME": str(xdg_dir),
                "CIMP_CONFIG": str(cfg_dir / "config.json"),
                "CIMP_CONFIG_DIR": str(cfg_dir),
            }
            with mock.patch.dict(os.environ, iso_env):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_cfg = cimp_mod.main([
                        "--profile", "b10", "config",
                        "--set", "bench_host=192.0.2.79",
                        "--set", "bench_user=root",
                        "--set", "ssh_auth=key",
                        "--set", f"ssh_key={key_f}",
                        "--set", "bench_py=/opt/vfi/venv/bin/python",
                    ])
                self.assertEqual(rc_cfg, 0)
                eff, _src, cards = cimp_mod.resolve("b10")
                probe_stdout = "\n".join([
                    "up",
                    "gpu:0000:01:00.0:0x20f1",
                    "gpu_unreadable:0",
                    "nopico",
                    "nopy",
                    "node:v20.11.0",
                    "nodir",
                    "drv:nvidia",
                    "hotplug_nocard",
                ])

                def _fake_run(argv, **kw):
                    if argv and argv[0] == "ssh":
                        return subprocess.CompletedProcess(argv, 0, stdout=probe_stdout, stderr="")
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

                with (
                    mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_run),
                    contextlib.redirect_stdout(io.StringIO()) as chk_out,
                ):
                    rc_chk = cimp_mod.run_checks("b10", eff, cards)

                self.assertNotEqual(rc_chk, 0)
                chk_txt = chk_out.getvalue()
                py_line = next(ln for ln in chk_txt.splitlines() if "bench python present" in ln)
                self.assertTrue(py_line.startswith("FAIL"), py_line)
                self.assertIn("cimp config --set bench_py=/usr/bin/python3", py_line)
                self.assertIn("cimp pico setup-host", py_line)

                # Remote refresh also fails closed (no silent fallback) and emits the fix hint
                st = ui10.TenGBUIState(
                    cimp_mod=cimp_mod,
                    profile="b10",
                    eff=eff,
                    cards_cfg=cards,
                    target_mode="remote",
                    runner=lambda cmd, **kw: subprocess.CompletedProcess(
                        cmd,
                        127,
                        stdout=b"",
                        stderr=b"sh: 1: /opt/vfi/venv/bin/python: not found\n",
                    ),
                )
                self.assertFalse(st.refresh_state())
                self.assertIn("bench_py=/usr/bin/python3", st.last_refresh_error)

        doc_txt = (REPO / "docs/TEN_GB.md").read_text(encoding="utf-8")
        self.assertIn("ssh_auth=key", doc_txt)
        self.assertIn("ssh_key", doc_txt)
        self.assertIn("bench_py=/usr/bin/python3", doc_txt)

    def test_item5_cycle_hold_probe_skips_sudo_when_cimp_root_absent(self):
        # Pure 8 GB bench (no /var/lib/cimp root) as non-root with NO passwordless sudo MUST NOT return 45!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            # Fake non-root id and failing sudo
            id_sh = fake_bin / "id"
            id_sh.write_text("#!/bin/sh\necho 1000\n", encoding="utf-8")
            id_sh.chmod(0o755)
            sudo_marker = root / "sudo_was_called"
            sudo_sh = fake_bin / "sudo"
            sudo_sh.write_text(
                f"#!/bin/sh\ntouch {shlex.quote(str(sudo_marker))}\necho 'sudo: a password is required' >&2\nexit 1\n",
                encoding="utf-8",
            )
            sudo_sh.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{os.environ.get('PATH', '')}"

            missing_cimp_root = root / "no_var_lib_cimp"
            burn_lk = root / "vfi-burn.lock"
            pico_lk = root / "vfi-pico.lock"
            cmd_free = cimp_mod._build_cycle_hold_probe_cmd(
                holds_dir=str(missing_cimp_root / "holds"),
                in_progress_dir=str(missing_cimp_root / "in_progress"),
                burn_lock=str(burn_lk),
                pico_lock=str(pico_lk),
                burn_rc=10,
                pico_rc=11,
            )
            p_free = subprocess.run(["/bin/sh", "-c", cmd_free], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(p_free.returncode, 0, p_free.stderr)
            self.assertFalse(sudo_marker.exists(), "pure 8 GB bench without /var/lib/cimp must never invoke sudo")

            # Lock held still reports burn_rc=10 without needing sudo
            import fcntl
            with open(burn_lk, "w") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                p_busy = subprocess.run(["/bin/sh", "-c", cmd_free], env=env, capture_output=True, text=True, timeout=10)
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            self.assertEqual(p_busy.returncode, 10, p_busy.stderr)
            self.assertFalse(sudo_marker.exists())

            # Once /var/lib/cimp exists (even empty / 0700), non-root MUST invoke sudo and fail closed rc=45
            missing_cimp_root.mkdir(mode=0o700)
            p_need_sudo = subprocess.run(["/bin/sh", "-c", cmd_free], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(p_need_sudo.returncode, 45, p_need_sudo.stderr)
            self.assertTrue(sudo_marker.exists())
            self.assertIn("password is required", p_need_sudo.stderr)

    def test_item6_qualify_post_work_power_settle_and_alarm_remeasure(self):
        import cimp_diag
        import ten_gb.qualify as Q

        # Verify CLI --idle-settle defaults to a non-zero settle window (30.0 s)
        ap = cimp_diag.build_parser()
        pa = ap.parse_args(["qualify", "--bdf", "0000:01:00.0"])
        self.assertGreaterEqual(float(pa.idle_settle), 15.0)

        def _make_fake_smi(bin_dir: Path, state_file: Path, mode: str) -> None:
            bin_dir.mkdir(parents=True, exist_ok=True)
            smi = bin_dir / "nvidia-smi"
            smi.write_text(
                f"""#!/usr/bin/env python3
import os, sys, time
from pathlib import Path

sf = Path({str(state_file)!r})
now = time.monotonic()
if not sf.exists():
    sf.write_text(f"{{now:.6f}}\\n", encoding="utf-8")
    t0 = now
else:
    t0 = float(sf.read_text(encoding="utf-8").strip())
dt = now - t0

if "--query-remapped-rows" in " ".join(sys.argv):
    print("00000000:01:00.0, 0, 0, No, No")
    sys.exit(0)

if {mode!r} == "decay":
    if dt < 1.5:
        pw = "65.0"
    elif dt < 3.2:
        pw = "58.0"
    elif dt < 4.5:
        pw = "52.5"
    else:
        pw = "32.0"
else:
    pw = "65.0"

# Matches query_nvidia_smi_fleet CSV schema (25 fields) for cool (38 C) A100-PCIE-40GB in P0
print(
    f"0, GPU-10G-TEST-0001, 00000000:01:00.0, 0x20F110DE, NVIDIA A100-PCIE-40GB, P0, 40960, Enabled, "
    f"0, 0, 0, 0, 0, 0, 4, 4, 8, 16, {{pw}}, 250.0, 100.0, 250.0, 38, 210, 1215"
)
""",
                encoding="utf-8",
            )
            smi.chmod(0o755)

        sm_ok = {
            "passed": True,
            "gpus": [
                {
                    "gpu_index": 0,
                    "bdf": "0000:01:00.0",
                    "name": "NVIDIA A100-PCIE-40GB",
                    "sm_count": 122,
                    "imc_sms": 122,
                    "cbank_sms": 122,
                    "compute_sms": 122,
                    "imc_subps": 488,
                    "cbank_subps": 488,
                    "compute_subps": 488,
                    "expected_subps": 488,
                    "full_coverage": True,
                    "fault_count": 0,
                    "failing_smids": [],
                    "failing_tests": [],
                    "passed": True,
                }
            ],
        }
        aer_ok = {
            "aer_readable": True,
            "has_uncorrectable_aer": False,
            "lnksta": "LnkSta: Speed 16GT/s, Width x8",
            "lnkcap": "LnkCap: Speed 16GT/s, Width x16",
            "lnkcap_gen": 4,
            "lnkcap_width": 16,
        }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Case A: cool (38 C) healthy A100-40GB decaying 65 W -> 32 W over ~5 s via real fake nvidia-smi MUST PASS!
            bin_decay = root / "bin_decay"
            _make_fake_smi(bin_decay, root / "t0_decay.txt", "decay")
            ws_decay = FleetWorkspace.open(root / "ws_decay")
            out_decay = root / "out_decay.json"
            env_decay = {"PATH": f"{bin_decay}:{os.environ.get('PATH', '')}"}
            with (
                mock.patch.dict(os.environ, env_decay),
                mock.patch.object(cimp_diag, "hardware_lock", side_effect=lambda *a, **k: contextlib.nullcontext()),
                mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                mock.patch.object(Q, "_parse_pci_device_id", return_value=0x20F1),
                mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                contextlib.redirect_stdout(io.StringIO()) as out_d_buf,
                contextlib.redirect_stderr(io.StringIO()) as err_d_buf,
            ):
                rc_decay = cimp_diag.main([
                    "qualify",
                    "--state-dir", str(ws_decay.root),
                    "--bdf", "0000:01:00.0",
                    "--skip-vram",
                    "--allow-unverified-sm-count",
                    "--out", str(out_decay),
                ])
            self.assertEqual(rc_decay, 0, f"out={out_d_buf.getvalue()!r} err={err_d_buf.getvalue()!r}")
            rep_decay = json.loads(out_decay.read_text(encoding="utf-8"))
            self.assertTrue(rep_decay["all_passed"], rep_decay)
            lk_d = rep_decay["cards"][0]["idle_leakage"]
            self.assertTrue(lk_d["passed"], lk_d)
            self.assertEqual(lk_d["idle_w"], 32.0)
            self.assertGreaterEqual(float(lk_d["settle_waited_s"]), 4.0)
            self.assertGreaterEqual(len(lk_d["settle_samples"]), 3)
            self.assertEqual(lk_d["settle_samples"][0]["power_w"], 65.0)
            self.assertEqual(lk_d["settle_samples"][-1]["power_w"], 32.0)

            # Case B: cool (38 C) leaky A100-40GB staying steady at 65 W MUST STILL ALARM_LEAKY_BLOCK (with re-measure)!
            bin_const = root / "bin_const"
            _make_fake_smi(bin_const, root / "t0_const.txt", "const")
            ws_const = FleetWorkspace.open(root / "ws_const")
            out_const = root / "out_const.json"
            env_const = {"PATH": f"{bin_const}:{os.environ.get('PATH', '')}"}
            with (
                mock.patch.dict(os.environ, env_const),
                mock.patch.object(cimp_diag, "hardware_lock", side_effect=lambda *a, **k: contextlib.nullcontext()),
                mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                mock.patch.object(Q, "_parse_pci_device_id", return_value=0x20F1),
                mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_const = cimp_diag.main([
                    "qualify",
                    "--state-dir", str(ws_const.root),
                    "--bdf", "0000:01:00.0",
                    "--skip-vram",
                    "--allow-unverified-sm-count",
                    "--out", str(out_const),
                ])
            self.assertEqual(rc_const, 1)
            rep_const = json.loads(out_const.read_text(encoding="utf-8"))
            self.assertFalse(rep_const["all_passed"])
            lk_c = rep_const["cards"][0]["idle_leakage"]
            self.assertEqual(lk_c["status"], "ALARM_LEAKY_BLOCK")
            self.assertFalse(lk_c["passed"])
            self.assertTrue(lk_c["remeasured"])
            self.assertGreaterEqual(float(lk_c["settle_waited_s"]), 4.0)
            self.assertGreaterEqual(len(lk_c["settle_samples"]), 4)
            self.assertTrue(all(s["power_w"] == 65.0 for s in lk_c["settle_samples"]))

    def test_seq13_f1_f5_verify_live_sm_fail_closed_ecid_remote_decoy_and_auto_gib(self):
        import cimp_a100 as ca

        # F5: family-aware default sweep GiB (0 auto -> 36 on 40 GiB, 43 on 48 GiB, 75 on 80 GiB)
        self.assertEqual(ca._auto_verify_gib("0x20F110DE", 40960), 36)
        self.assertEqual(ca._auto_verify_gib("0x20F110DE", 49152), 43)
        self.assertEqual(ca._auto_verify_gib("0x20B510DE", 81920), 75)
        ap = ca.build_parser()
        pa = ap.parse_args(["verify-live", "--local", "--bdf", "0000:01:00.0"])
        self.assertEqual(pa.gib, 0)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home_d = root / "home"
            home_d.mkdir()
            xdg_d = root / "xdg"
            xdg_d.mkdir()
            cfg_d = root / "cfg"
            cfg_d.mkdir()
            base_env = {
                "HOME": str(home_d),
                "XDG_CONFIG_HOME": str(xdg_d),
                "CIMP_CONFIG": str(cfg_d / "config.json"),
                "CIMP_CONFIG_DIR": str(cfg_d),
                "CIMP_10G_WORKSPACE": "",
                "CMPCTL_WORKSPACE": "",
            }

            rep_96 = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=96)
            mock_96 = root / "m96.json"
            mock_96.write_text(json.dumps(rep_96), encoding="utf-8")

            # F1a. No record -> FAIL CLOSED ("SM count NOT verified", rc=1)
            with mock.patch.dict(os.environ, base_env), contextlib.redirect_stdout(io.StringIO()) as out_no:
                rc_no = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_96), "--no-sweep"])
            self.assertEqual(rc_no, 1, out_no.getvalue())
            self.assertIn("SM count NOT verified", out_no.getvalue())

            # --allow-unverified-sm passes with explicit note
            with mock.patch.dict(os.environ, base_env), contextlib.redirect_stdout(io.StringIO()) as out_alw:
                rc_alw = ca.main(
                    None, "default",
                    ["verify-live", "--mock-json", str(mock_96), "--no-sweep", "--allow-unverified-sm"],
                )
            self.assertEqual(rc_alw, 0, out_alw.getvalue())
            self.assertIn("SM count NOT verified", out_alw.getvalue())

            # F1b. Two records on one BDF -> ambiguous -> FAIL CLOSED (rc=1)
            ws_amb = FleetWorkspace.open(root / "ws_amb")
            ws_amb.save_card("L1-W1-X1-Y1", {"ecid": "L1-W1-X1-Y1", "last_bdf": "0000:01:00.0", "sku_id": 0x20F1, "expected_sm_count": 96})
            ws_amb.save_card("L2-W2-X2-Y2", {"ecid": "L2-W2-X2-Y2", "last_bdf": "0000:01:00.0", "sku_id": 0x20F1, "expected_sm_count": 122})
            with mock.patch.dict(os.environ, base_env), contextlib.redirect_stdout(io.StringIO()) as out_amb:
                rc_amb = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_96), "--no-sweep", "--state-dir", str(ws_amb.root)])
            self.assertEqual(rc_amb, 1, out_amb.getvalue())
            self.assertIn("SM count NOT verified", out_amb.getvalue())

            # F1c. Live ECID breaks the BDF tie strictly by ECID!
            rep_ecid_ok = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=122, ecid="L2-W2-X2-Y2")
            mock_ecid = root / "mecid.json"
            mock_ecid.write_text(json.dumps(rep_ecid_ok), encoding="utf-8")
            with mock.patch.dict(os.environ, base_env), contextlib.redirect_stdout(io.StringIO()) as out_ec:
                rc_ec = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_ecid), "--no-sweep", "--state-dir", str(ws_amb.root)])
            self.assertEqual(rc_ec, 0, out_ec.getvalue())
            self.assertIn("A100 LIVE VERIFY: PASS", out_ec.getvalue())

            # F1d. CIMP_10G_WORKSPACE env var is honored!
            ws_env = FleetWorkspace.open(root / "ws_env_10g")
            ws_env.save_card("L3-W3-X3-Y3", {"ecid": "L3-W3-X3-Y3", "last_bdf": "0000:01:00.0", "sku_id": 0x20F1, "expected_sm_count": 122})
            rep_122 = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=122)
            mock_122 = root / "m122.json"
            mock_122.write_text(json.dumps(rep_122), encoding="utf-8")
            env_ws = dict(base_env, CIMP_10G_WORKSPACE=str(ws_env.root))
            with mock.patch.dict(os.environ, env_ws), contextlib.redirect_stdout(io.StringIO()) as out_env:
                rc_env = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_122), "--no-sweep"])
            self.assertEqual(rc_env, 0, out_env.getvalue())

            # F1e. Remote mode MUST ignore local controller decoy record at 0000:01:00.0!
            decoy_ws = FleetWorkspace.open(home_d / ".config" / "cimp" / "ten-gb")
            decoy_ws.save_card("L9-DECOY", {"ecid": "L9-DECOY", "last_bdf": "0000:01:00.0", "sku_id": 0x20F1, "expected_sm_count": 96})
            remote_rep_no_ws = self._base_live_report(
                memory_mib=40960, bar1_mib=65536, sm_count=96,
                ws_expected_sm=0, ws_lookup_reason="no 10 GB workspace record matched on target host",
            )
            fake_cimp = mock.MagicMock()
            fake_cimp.resolve.return_value = ({"bench_host": "192.0.2.79", "bench_user": "root"}, {}, {})
            fake_cimp.bench_env.return_value = ({}, dict(os.environ), ["-o", "BatchMode=yes"])
            with (
                mock.patch.dict(os.environ, base_env),
                mock.patch.object(
                    ca.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=json.dumps(remote_rep_no_ws), stderr=""),
                ),
                contextlib.redirect_stdout(io.StringIO()) as out_rem,
            ):
                rc_rem = ca.main(fake_cimp, "default", ["verify-live", "--bdf", "0000:01:00.0", "--no-sweep"])
            self.assertEqual(rc_rem, 1, out_rem.getvalue())
            self.assertIn("SM count NOT verified", out_rem.getvalue())

            # Remote bench supplies its own ws_expected_sm=122 -> 122 passes, 96 fails
            remote_rep_122 = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=122, ws_expected_sm=122)
            with (
                mock.patch.dict(os.environ, base_env),
                mock.patch.object(
                    ca.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=json.dumps(remote_rep_122), stderr=""),
                ),
                contextlib.redirect_stdout(io.StringIO()) as out_rem_ok,
            ):
                rc_rem_ok = ca.main(fake_cimp, "default", ["verify-live", "--bdf", "0000:01:00.0", "--no-sweep"])
            self.assertEqual(rc_rem_ok, 0, out_rem_ok.getvalue())

            # F5 CLI check: default --gib (auto) accepts 36 GiB sweep on 40 GiB 0x20F1 (and rejects 75 GiB mismatch)
            rep_40_sw = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=122)
            rep_40_sw["sweep_requested"] = True
            rep_40_sw["requested_gib"] = 36
            rep_40_sw["requested_patterns"] = 4
            rep_40_sw["sweep"] = {"gib_per_pattern": 36, "patterns": 4, "total_gib": 144, "elapsed_s": 0.2, "bandwidth_gibs": 1440.0}
            mock_sw = root / "msw.json"
            mock_sw.write_text(json.dumps(rep_40_sw), encoding="utf-8")
            with mock.patch.dict(os.environ, base_env), contextlib.redirect_stdout(io.StringIO()) as out_sw:
                rc_sw = ca.main(None, "default", ["verify-live", "--mock-json", str(mock_sw), "--expect-sm", "122"])
            self.assertEqual(rc_sw, 0, out_sw.getvalue())

    def test_seq13_f2_f3_alternating_alarm_median_and_cool_power_cap(self):
        import ten_gb.qualify as Q

        def _card_40g(pw: str, temp: str = "38"):
            return {
                "index": 0,
                "uuid": "GPU-10G-ALT-0001",
                "bdf": "0000:01:00.0",
                "pci_device": 0x20F1,
                "is_ga100": True,
                "name": "NVIDIA A100-PCIE-40GB",
                "pstate": "P0",
                "memory.total": "40960",
                "ecc.mode.current": "Enabled",
                "ecc.errors.uncorrected.volatile.dram": "0",
                "ecc.errors.uncorrected.volatile.sram": "0",
                "ecc.errors.corrected.volatile.dram": "0",
                "ecc.errors.corrected.volatile.sram": "0",
                "ecc.errors.uncorrected.aggregate.dram": "0",
                "ecc.errors.uncorrected.aggregate.sram": "0",
                "pcie.link.gen.current": "4",
                "pcie.link.gen.max": "4",
                "pcie.link.width.current": "16",
                "pcie.link.width.max": "16",
                "power.draw": pw,
                "power.limit": "250.0",
                "enforced.power.limit": "250.0",
                "power.max_limit": "250.0",
                "temperature.gpu": temp,
                "clocks.current.sm": "210",
                "clocks.current.memory": "1215",
            }

        def _card_80g(pw: str, temp: str = "38"):
            c = _card_40g(pw, temp)
            c["pci_device"] = 0x20B5
            c["name"] = "NVIDIA A100 80GB PCIe"
            c["memory.total"] = "81920"
            return c

        sm_ok = {
            "passed": True,
            "gpus": [{
                "gpu_index": 0, "bdf": "0000:01:00.0", "name": "NVIDIA A100-PCIE-40GB",
                "sm_count": 122, "imc_sms": 122, "cbank_sms": 122, "compute_sms": 122,
                "imc_subps": 488, "cbank_subps": 488, "compute_subps": 488, "expected_subps": 488,
                "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True,
            }],
        }
        aer_ok = {
            "aer_readable": True, "has_uncorrectable_aer": False,
            "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16",
            "lnkcap_gen": 4, "lnkcap_width": 16,
        }
        rm_ok = {"available": True, "error": "", "rows": {"0000:01:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}

        with tempfile.TemporaryDirectory() as td:
            ws = FleetWorkspace.open(Path(td) / "ws_f23")

            # F2: alternating 64 / 58 W (mean 61 W >= 60 W alarm) MUST ALARM under BOTH idle_settle=12 and idle_settle=0!
            for settle_val in (12.0, 0.0):
                seq = [_card_40g("64.0"), _card_40g("58.0"), _card_40g("64.0"), _card_40g("58.0")]
                idx_box = [0]

                def _next_alt():
                    i = idx_box[0]
                    idx_box[0] += 1
                    return [seq[i % len(seq)]]

                with (
                    mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=_next_alt),
                    mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                    mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok),
                    mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                    mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                    mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                    mock.patch.object(Q.time, "sleep", return_value=None),
                ):
                    res = Q.qualify_fleet(
                        ws, target_bdf="0000:01:00.0", skip_vram=True,
                        idle_settle_s=settle_val, cool_power_settle_max_s=8.0,
                        allow_unverified_sm_count=True,
                    )
                lk = res["cards"][0]["idle_leakage"]
                self.assertEqual(lk["status"], "ALARM_LEAKY_BLOCK", f"settle={settle_val} lk={lk}")
                self.assertFalse(res["all_passed"])

            # F3a: cool 80 GB card jittering 69.2/70.9/69.4/71.0 W with idle_settle_s=600 exits in 4 samples (NOT 600 s!)
            seq80 = [_card_80g("69.2"), _card_80g("70.9"), _card_80g("69.4"), _card_80g("71.0")]
            idx80 = [0]
            sleeps80: list[float] = []

            def _next_80():
                i = idx80[0]
                idx80[0] += 1
                return [seq80[i % len(seq80)]]

            with (
                mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=_next_80),
                mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok),
                mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                mock.patch.object(Q.time, "sleep", side_effect=lambda s: sleeps80.append(s)),
            ):
                res80 = Q.qualify_fleet(
                    ws, target_bdf="0000:01:00.0", skip_vram=True,
                    idle_settle_s=600.0, allow_unverified_sm_count=True,
                )
            self.assertTrue(res80["all_passed"], res80)
            self.assertEqual(res80["cards"][0]["idle_leakage"]["status"], "WARN_ELEVATED_IDLE")
            self.assertLessEqual(len(sleeps80), 4, f"jittery 80GB WARN card waited too long: {sleeps80}")

            # F3b: wild jitter (>4 W swing) on cool 80 GB card with idle_settle_s=600 is hard-capped by cool_power_settle_max_s!
            seq_wild = [_card_80g("68.5"), _card_80g("74.2")]
            idx_w = [0]
            sleeps_w: list[float] = []

            def _next_wild():
                i = idx_w[0]
                idx_w[0] += 1
                return [seq_wild[i % 2]]

            with (
                mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=_next_wild),
                mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok),
                mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                mock.patch.object(Q.time, "sleep", side_effect=lambda s: sleeps_w.append(s)),
            ):
                res_w = Q.qualify_fleet(
                    ws, target_bdf="0000:01:00.0", skip_vram=True,
                    idle_settle_s=600.0, cool_power_settle_max_s=6.0, allow_unverified_sm_count=True,
                )
            self.assertTrue(res_w["all_passed"], res_w)
            self.assertLessEqual(len(sleeps_w), 5, f"cool_power_settle_max_s cap failed: {sleeps_w}")

    def test_seq15_n1_verify_live_privacy_zero_uuid_and_ecid_leak(self):
        import cimp_a100 as ca

        uuid_re = re.compile(r"GPU-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}|GPU-[A-Za-z0-9-]{6,}")
        ecid_re = re.compile(r"\bL[0-9A-Fa-f]+-W\d+-X\d+-Y\d+\b")
        fake_uuid = "GPU-12345678-1234-5678-9abc-def012345678"
        fake_ecid = "L1A2B3C4D5-W12-X34-Y56"

        def _assert_clean(text: str, label: str) -> None:
            self.assertIsNone(uuid_re.search(text), f"{label} leaked GPU UUID: {text}")
            self.assertIsNone(ecid_re.search(text), f"{label} leaked ECID: {text}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home_d = root / "home"
            home_d.mkdir()
            xdg_d = root / "xdg"
            xdg_d.mkdir()
            cfg_d = root / "cfg"
            cfg_d.mkdir()
            iso_env = {
                "HOME": str(home_d),
                "XDG_CONFIG_HOME": str(xdg_d),
                "CIMP_CONFIG": str(cfg_d / "config.json"),
                "CIMP_CONFIG_DIR": str(cfg_d),
                "CIMP_10G_WORKSPACE": "",
                "CMPCTL_WORKSPACE": "",
            }

            # 1. Real VERIFY_LIVE_PY subprocess with fake nvidia-smi emitting a UUID:
            #    0x20B5 report must NOT contain gpu_uuid, ecid, or ws_* keys!
            for dev_hex, sub_hex, name_s, mem_s, bar1_s in (
                ("0x20B510DE", "0x153310DE", "NVIDIA A100 80GB PCIe", "81920", "131072"),
                ("0x20F110DE", "0x145F10DE", "NVIDIA A100-PCIE-40GB", "40960", "65536"),
            ):
                bdir = root / f"bin_{dev_hex}"
                bdir.mkdir()
                smi = bdir / "nvidia-smi"
                smi.write_text(
                    f"#!/bin/sh\n"
                    f"case \"$*\" in\n"
                    f"  *' -q') printf 'GPU UUID : {fake_uuid}\\nBAR1 Memory Usage\\n  Total : {bar1_s} MiB\\n'; exit 0 ;;\n"
                    f"  *ecc.errors.uncorrected.volatile.dram,*remapped_rows.failure)\n"
                    f"    case \"$*\" in *pci.bus_id*) echo '0, 00000000:01:00.0, {name_s}, {dev_hex}, {sub_hex}, 92.00.90.00.08, {mem_s}, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No' ;;\n"
                    f"    *) echo '0, 0, 0, 0, 0, 0, No' ;; esac ; exit 0 ;;\n"
                    f"esac\n"
                    f"echo '0, 00000000:01:00.0, {name_s}, {dev_hex}, {sub_hex}, 92.00.90.00.08, {mem_s}, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n",
                    encoding="utf-8",
                )
                smi.chmod(0o755)
                env_p = dict(os.environ, **iso_env)
                env_p["PATH"] = f"{bdir}:{os.environ.get('PATH', '')}"
                pr = subprocess.run(
                    [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "0", "4", "0", "0000:01:00.0"],
                    env=env_p, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(pr.returncode, 0, pr.stderr)
                _assert_clean(pr.stdout, f"VERIFY_LIVE_PY {dev_hex}")
                parsed = json.loads(pr.stdout.strip().splitlines()[-1])
                chk = parsed.get("checks") or {}
                self.assertNotIn("gpu_uuid", chk)
                self.assertNotIn("ecid", chk)
                if dev_hex == "0x20B510DE":
                    self.assertNotIn("ws_lookup_done", chk)
                    self.assertNotIn("ws_expected_sm", chk)
                    self.assertNotIn("ws_expected_sm_source", chk)
                    self.assertNotIn("ws_lookup_reason", chk)

            # 2. Text and --json outputs for 0x20B5 and 0x20F1 (pass + fail + unmatched ECID + probe failure)
            ws_p = FleetWorkspace.open(root / "ws_priv")
            ws_p.save_card(fake_ecid, {"ecid": fake_ecid, "last_bdf": "0000:01:00.0", "sku_id": 0x20F1, "expected_sm_count": 122})

            cases = [
                ("20b5_pass", self._base_live_report(
                    name="NVIDIA A100 80GB PCIe", pci_device_id="0x20B510DE", pci_sub_device_id="0x153310DE",
                    memory_mib=81920, bar1_mib=131072, sm_count=128, gpu_uuid=fake_uuid,
                ), [], 0),
                ("20b5_fail", self._base_live_report(
                    name="NVIDIA A100 80GB PCIe", pci_device_id="0x20B510DE", pci_sub_device_id="0x145F10DE",
                    memory_mib=40960, bar1_mib=65536, sm_count=128, gpu_uuid=fake_uuid,
                ), [], 1),
                ("20f1_pass_ecid", self._base_live_report(
                    memory_mib=40960, bar1_mib=65536, sm_count=122, gpu_uuid=fake_uuid, ecid=fake_ecid,
                ), ["--state-dir", str(ws_p.root)], 0),
                ("20f1_fail_unmatched_ecid", self._base_live_report(
                    memory_mib=40960, bar1_mib=65536, sm_count=122, gpu_uuid=fake_uuid, ecid="LDEADBEEF-W7-X8-Y9",
                    ws_lookup_reason=f"no workspace record for live ECID {fake_ecid} ({fake_uuid})",
                ), ["--state-dir", str(ws_p.root)], 1),
            ]
            for label, rep, extra_args, want_rc in cases:
                mp = root / f"{label}.json"
                mp.write_text(json.dumps(rep), encoding="utf-8")
                for fmt_flag in ([], ["--json"]):
                    with mock.patch.dict(os.environ, iso_env), contextlib.redirect_stdout(io.StringIO()) as buf:
                        rc = ca.main(None, "default", ["verify-live", "--mock-json", str(mp), "--no-sweep", *extra_args, *fmt_flag])
                    self.assertEqual(rc, want_rc, f"{label} {fmt_flag}: {buf.getvalue()}")
                    _assert_clean(buf.getvalue(), f"{label} {fmt_flag}")

            # 3. Probe failure (local and remote) must print a fixed message and never echo raw UUID/ECID
            leaky_err = f'{{"checks": {{"gpu_uuid": "{fake_uuid}", "ecid": "{fake_ecid}"}}}}'
            with (
                mock.patch.dict(os.environ, iso_env),
                mock.patch.object(ca.subprocess, "run", return_value=subprocess.CompletedProcess(["py"], 1, stdout=leaky_err, stderr=leaky_err)),
                contextlib.redirect_stdout(io.StringIO()) as out_lf,
            ):
                rc_lf = ca.main(None, "default", ["verify-live", "--local", "--no-sweep"])
            self.assertEqual(rc_lf, 1)
            _assert_clean(out_lf.getvalue(), "local probe failure")

            fake_cimp = mock.MagicMock()
            fake_cimp.resolve.return_value = ({"bench_host": "192.0.2.79", "bench_user": "root"}, {}, {})
            fake_cimp.bench_env.return_value = ({}, dict(os.environ), ["-o", "BatchMode=yes"])
            with (
                mock.patch.dict(os.environ, iso_env),
                mock.patch.object(ca.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 1, stdout=leaky_err, stderr=leaky_err)),
                contextlib.redirect_stdout(io.StringIO()) as out_rf,
            ):
                rc_rf = ca.main(fake_cimp, "default", ["verify-live", "--no-sweep"])
            self.assertEqual(rc_rf, 1)
            _assert_clean(out_rf.getvalue(), "remote probe failure")

    def test_seq15_n2_straddle_warn_swing_alarms(self):
        import ten_gb.qualify as Q

        def _c40(pw: str):
            return {
                "index": 0, "uuid": "GPU-10G-SWING-0001", "bdf": "0000:01:00.0",
                "pci_device": 0x20F1, "is_ga100": True, "name": "NVIDIA A100-PCIE-40GB",
                "pstate": "P0", "memory.total": "40960", "ecc.mode.current": "Enabled",
                "ecc.errors.uncorrected.volatile.dram": "0", "ecc.errors.uncorrected.volatile.sram": "0",
                "ecc.errors.corrected.volatile.dram": "0", "ecc.errors.corrected.volatile.sram": "0",
                "ecc.errors.uncorrected.aggregate.dram": "0", "ecc.errors.uncorrected.aggregate.sram": "0",
                "pcie.link.gen.current": "4", "pcie.link.gen.max": "4",
                "pcie.link.width.current": "16", "pcie.link.width.max": "16",
                "power.draw": pw, "power.limit": "250.0", "enforced.power.limit": "250.0",
                "power.max_limit": "250.0", "temperature.gpu": "38",
                "clocks.current.sm": "210", "clocks.current.memory": "1215",
            }

        sm_ok = {
            "passed": True,
            "gpus": [{
                "gpu_index": 0, "bdf": "0000:01:00.0", "name": "NVIDIA A100-PCIE-40GB",
                "sm_count": 122, "imc_sms": 122, "cbank_sms": 122, "compute_sms": 122,
                "imc_subps": 488, "cbank_subps": 488, "compute_subps": 488, "expected_subps": 488,
                "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True,
            }],
        }
        aer_ok = {
            "aer_readable": True, "has_uncorrectable_aer": False,
            "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16",
            "lnkcap_gen": 4, "lnkcap_width": 16,
        }
        rm_ok = {"available": True, "error": "", "rows": {"0000:01:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}

        with tempfile.TemporaryDirectory() as td:
            ws = FleetWorkspace.open(Path(td) / "ws_n2")
            # 70 / 50 W swing crosses the 52 W warn line (mean 60 W == alarm): MUST ALARM under both settle=12 and settle=0!
            for settle_val in (12.0, 0.0):
                seq = [_c40("70.0"), _c40("50.0"), _c40("70.0"), _c40("50.0")]
                idx_b = [0]

                def _next_sw():
                    i = idx_b[0]
                    idx_b[0] += 1
                    return [seq[i % len(seq)]]

                with (
                    mock.patch.object(Q, "query_nvidia_smi_fleet", side_effect=_next_sw),
                    mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")),
                    mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok),
                    mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok),
                    mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok),
                    mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None),
                    mock.patch.object(Q.time, "sleep", return_value=None),
                ):
                    res = Q.qualify_fleet(
                        ws, target_bdf="0000:01:00.0", skip_vram=True,
                        idle_settle_s=settle_val, cool_power_settle_max_s=8.0,
                        allow_unverified_sm_count=True,
                    )
                lk = res["cards"][0]["idle_leakage"]
                self.assertEqual(lk["status"], "ALARM_LEAKY_BLOCK", f"settle={settle_val} lk={lk}")
                self.assertFalse(res["all_passed"])

    def test_seq17_r1_no_bdf_fallback_on_unmatched_live_die_id(self):
        import cimp_a100 as ca

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home_d = root / "home"
            home_d.mkdir()
            xdg_d = root / "xdg"
            xdg_d.mkdir()
            cfg_d = root / "cfg"
            cfg_d.mkdir()
            iso_env = {
                "HOME": str(home_d),
                "XDG_CONFIG_HOME": str(xdg_d),
                "CIMP_CONFIG": str(cfg_d / "config.json"),
                "CIMP_CONFIG_DIR": str(cfg_d),
                "CIMP_10G_WORKSPACE": "",
                "CMPCTL_WORKSPACE": "",
            }

            # Workspace holds ONLY a stale record for a DIFFERENT card at 0000:01:00.0 with 108 SMs.
            ws = FleetWorkspace.open(root / "ws_stale")
            ws.save_card(
                "L11111111-W1-X1-Y1",
                {
                    "ecid": "L11111111-W1-X1-Y1",
                    "last_bdf": "0000:01:00.0",
                    "sku_id": 0x20F1,
                    "expected_sm_count": 108,
                },
            )

            # Swapped card B: same SM count (108) AND different SM count (122), where probe checked live die ID
            # and found no matching record (and stripped ecid/gpu_uuid for privacy).
            for live_sms in (108, 122):
                probe_rep = self._base_live_report(
                    memory_mib=40960,
                    bar1_mib=65536,
                    sm_count=live_sms,
                    ws_lookup_done=True,
                    ws_expected_sm=0,
                    ws_expected_sm_source="",
                    ws_lookup_reason="no workspace record matched live die ID",
                )
                probe_json = json.dumps(probe_rep) + "\n"

                # 1. --local mode MUST refuse (rc=1) with "SM count NOT verified", NEVER binding to stale 108-SM record!
                with (
                    mock.patch.dict(os.environ, iso_env),
                    mock.patch.object(
                        ca.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(["py"], 0, stdout=probe_json, stderr=""),
                    ),
                    contextlib.redirect_stdout(io.StringIO()) as out_loc,
                ):
                    rc_loc = ca.main(
                        None,
                        "default",
                        ["verify-live", "--local", "--bdf", "0000:01:00.0", "--no-sweep", "--state-dir", str(ws.root)],
                    )
                self.assertEqual(rc_loc, 1, out_loc.getvalue())
                self.assertIn("SM count NOT verified", out_loc.getvalue())
                self.assertIn("no workspace record matched live die ID", out_loc.getvalue())
                self.assertNotIn("expected 108", out_loc.getvalue())

                # 2. --mock-json + --state-dir with probe output (ws_lookup_done=True) MUST ALSO refuse (rc=1)!
                mp = root / f"probe_{live_sms}.json"
                mp.write_text(probe_json, encoding="utf-8")
                with mock.patch.dict(os.environ, iso_env), contextlib.redirect_stdout(io.StringIO()) as out_mk:
                    rc_mk = ca.main(
                        None,
                        "default",
                        ["verify-live", "--mock-json", str(mp), "--no-sweep", "--state-dir", str(ws.root)],
                    )
                self.assertEqual(rc_mk, 1, out_mk.getvalue())
                self.assertIn("SM count NOT verified", out_mk.getvalue())
                self.assertNotIn("expected 108", out_mk.getvalue())

            # 3. Even if ws_lookup_done is omitted in --local mode, --local NEVER re-runs BDF fallback on controller!
            probe_no_flag = self._base_live_report(memory_mib=40960, bar1_mib=65536, sm_count=108, ws_expected_sm=0)
            with (
                mock.patch.dict(os.environ, iso_env),
                mock.patch.object(
                    ca.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["py"], 0, stdout=json.dumps(probe_no_flag) + "\n", stderr=""),
                ),
                contextlib.redirect_stdout(io.StringIO()) as out_nf,
            ):
                rc_nf = ca.main(
                    None,
                    "default",
                    ["verify-live", "--local", "--bdf", "0000:01:00.0", "--no-sweep", "--state-dir", str(ws.root)],
                )
            self.assertEqual(rc_nf, 1, out_nf.getvalue())
            self.assertIn("SM count NOT verified", out_nf.getvalue())


class TestSeq19B1PtyHangupAndSighup(unittest.TestCase):
    """SEQ 19 B1: 8 GB TUI, 10 GB TUI, overlays ([M], [?], [X], [U], prompts), and tpc_matrix exit cleanly on PTY close or SIGHUP."""

    def _make_isolated_env(self, root: Path) -> dict[str, str]:
        cfg_dir = root / "cfg"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_dir / "config.json"
        cfg_file.write_text(
            json.dumps({
                "version": 1,
                "active_profile": "default",
                "profiles": {
                    "default": {
                        "bench_host": "",
                        "log_dir": str(root / "logs"),
                        "card": "t1",
                    }
                },
            }),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["HOME"] = str(root)
        env["XDG_CONFIG_HOME"] = str(cfg_dir)
        env["CIMP_CONFIG"] = str(cfg_file)
        env["CIMP_CONFIG_DIR"] = str(cfg_dir)
        env["CIMP_BENCH_STATE_DIR"] = str(root / "bench-state")
        env["CIMP_NO_UPDATE_CHECK"] = "1"
        env["TERM"] = "xterm-256color"
        env.pop("CIMP_IN_CURSES", None)
        env.pop("PYTEST_CURRENT_TEST", None)
        return env

    def _spawn_in_pty(self, argv: list[str], env: dict[str, str]):
        import fcntl
        import pty
        import struct
        import termios

        mfd, sfd = pty.openpty()
        try:
            fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))
            proc = subprocess.Popen(
                argv,
                stdin=sfd,
                stdout=sfd,
                stderr=sfd,
                env=env,
                start_new_session=True,
                cwd=str(REPO),
            )
        finally:
            os.close(sfd)
        return proc, mfd

    def _wait_pty_text(self, proc, mfd: int, needles: tuple[bytes, ...], timeout_s: float = 10.0) -> bytes:
        import select

        buf = bytearray()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            r, _, _ = select.select([mfd], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(mfd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                if any(n in buf for n in needles):
                    return bytes(buf)
        return bytes(buf)

    def _assert_exits_fast(self, proc, *, max_s: float = 3.0, label: str = "") -> None:
        t0 = time.monotonic()
        try:
            rc = proc.wait(timeout=max_s)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            self.fail(f"{label}: process spun / did not exit within {max_s:.1f}s")
        dt = time.monotonic() - t0
        self.assertEqual(rc, 0, f"{label}: expected rc=0, got rc={rc} after {dt:.2f}s")
        self.assertLess(dt, max_s, f"{label}: exit took {dt:.2f}s")

    def test_8g_tui_exits_cleanly_on_pty_close_across_screens(self) -> None:
        """Real PTY master close (start_new_session=True, no SIGHUP) exits 8 GB TUI in consent modal, main loop, [M] HBM, and [?] help."""
        cimp_py = str(REPO / "tools" / "cimp" / "cimp.py")
        cases = [
            ("consent-modal", [], (b"TELEMETRY", b"OPT-IN")),
            ("main-stage1", [(b"n", (b"STAGE 1", b"Welcome", b"CiMP"))], (b"TELEMETRY", b"OPT-IN")),
            (
                "hbm-overlay-M",
                [
                    (b"n", (b"STAGE 1", b"Welcome", b"CiMP")),
                    (b"2", (b"STAGE 2", b"Fuses")),
                    (b"m", (b"HBM", b"Triage", b"memtest")),
                ],
                (b"TELEMETRY", b"OPT-IN"),
            ),
            (
                "help-overlay-?",
                [
                    (b"n", (b"STAGE 1", b"Welcome", b"CiMP")),
                    (b"?", (b"HELP", b"NAVIGATION", b"Close Help")),
                ],
                (b"TELEMETRY", b"OPT-IN"),
            ),
            (
                "adv-drawer-X",
                [
                    (b"n", (b"STAGE 1", b"Welcome", b"CiMP")),
                    (b"2", (b"STAGE 2", b"Fuses")),
                    (b"x", (b"ADVANCED", b"ResetDefaults", b"Close")),
                ],
                (b"TELEMETRY", b"OPT-IN"),
            ),
            (
                "pico-overlay-U",
                [
                    (b"n", (b"STAGE 1", b"Welcome", b"CiMP")),
                    (b"u", (b"FRESH-PICO", b"FIRMWARE", b"Close")),
                ],
                (b"TELEMETRY", b"OPT-IN"),
            ),
        ]
        for label, steps, init_needles in cases:
            with tempfile.TemporaryDirectory() as td:
                env = self._make_isolated_env(Path(td))
                proc, mfd = self._spawn_in_pty([sys.executable, "-I", cimp_py, "start", "--mode", "8g"], env)
                mfd_open = True
                try:
                    out0 = self._wait_pty_text(proc, mfd, init_needles, timeout_s=10.0)
                    self.assertTrue(any(n in out0 for n in init_needles), f"{label} init: {out0[:300]!r}")
                    for keys, expect in steps:
                        os.write(mfd, keys)
                        out_s = self._wait_pty_text(proc, mfd, expect, timeout_s=8.0)
                        self.assertTrue(any(n in out_s for n in expect), f"{label} step {keys!r}: {out_s[:300]!r}")
                    os.close(mfd)
                    mfd_open = False
                    self._assert_exits_fast(proc, max_s=3.0, label=f"8g pty-close {label}")
                finally:
                    if mfd_open:
                        try:
                            os.close(mfd)
                        except OSError:
                            pass
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_8g_tui_exits_cleanly_on_sighup_and_sigterm(self) -> None:
        """Real SIGHUP/SIGTERM exits 8 GB TUI cleanly from main loop, [M] HBM overlay, and open _prompt_line modal."""
        import signal

        cimp_py = str(REPO / "tools" / "cimp" / "cimp.py")
        cases = [
            ("main-sighup", signal.SIGHUP, [(b"n", (b"STAGE 1", b"Welcome"))]),
            ("main-sigterm", signal.SIGTERM, [(b"n", (b"STAGE 1", b"Welcome"))]),
            (
                "hbm-M-sighup",
                signal.SIGHUP,
                [
                    (b"n", (b"STAGE 1", b"Welcome")),
                    (b"2", (b"STAGE 2", b"Fuses")),
                    (b"m", (b"HBM", b"Triage")),
                ],
            ),
            (
                "prompt-line-sighup",
                signal.SIGHUP,
                [
                    (b"n", (b"STAGE 1", b"Welcome")),
                    (b"l", (b"snapshot", b"Esc")),
                ],
            ),
        ]
        for label, sig, steps in cases:
            with tempfile.TemporaryDirectory() as td:
                env = self._make_isolated_env(Path(td))
                proc, mfd = self._spawn_in_pty([sys.executable, "-I", cimp_py, "start", "--mode", "8g"], env)
                try:
                    out0 = self._wait_pty_text(proc, mfd, (b"TELEMETRY", b"OPT-IN"), timeout_s=10.0)
                    self.assertTrue(b"TELEMETRY" in out0 or b"OPT-IN" in out0, f"{label}: {out0[:300]!r}")
                    for keys, expect in steps:
                        os.write(mfd, keys)
                        out_s = self._wait_pty_text(proc, mfd, expect, timeout_s=8.0)
                        self.assertTrue(any(n in out_s for n in expect), f"{label} step {keys!r}: {out_s[:300]!r}")
                    os.kill(proc.pid, sig)
                    self._assert_exits_fast(proc, max_s=3.0, label=f"8g {label}")
                finally:
                    try:
                        os.close(mfd)
                    except OSError:
                        pass
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_10g_tui_exits_cleanly_on_pty_close_and_sighup(self) -> None:
        """Real 10 GB TUI exits cleanly on PTY master close and SIGHUP from main loop, [?] help, and [V] prompt modal."""
        import signal

        cimp_py = str(REPO / "tools" / "cimp" / "cimp.py")
        cases = [
            ("10g-main-pty-close", None, []),
            ("10g-help-pty-close", None, [(b"?", (b"Help", b"Stage 1", b"close help"))]),
            ("10g-prompt-pty-close", None, [(b"v", (b"48 GiB", b"Enter=confirm"))]),
            ("10g-main-sighup", signal.SIGHUP, []),
            ("10g-help-sighup", signal.SIGHUP, [(b"?", (b"Help", b"Stage 1", b"close help"))]),
            ("10g-prompt-sighup", signal.SIGHUP, [(b"v", (b"48 GiB", b"Enter=confirm"))]),
        ]
        for label, sig, steps in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                env = self._make_isolated_env(root)
                state_dir = str(root / "ten-gb")
                proc, mfd = self._spawn_in_pty(
                    [sys.executable, "-I", cimp_py, "start", "--mode", "10g", "--state-dir", state_dir],
                    env,
                )
                mfd_open = True
                try:
                    out0 = self._wait_pty_text(proc, mfd, (b"10 GB", b"10GB", b"Intake"), timeout_s=10.0)
                    self.assertTrue(
                        b"10 GB" in out0 or b"10GB" in out0 or b"Intake" in out0,
                        f"{label} init: {out0[:300]!r}",
                    )
                    for keys, expect in steps:
                        os.write(mfd, keys)
                        out_s = self._wait_pty_text(proc, mfd, expect, timeout_s=8.0)
                        self.assertTrue(any(n in out_s for n in expect), f"{label} step {keys!r}: {out_s[:300]!r}")
                    if sig is None:
                        os.close(mfd)
                        mfd_open = False
                    else:
                        os.kill(proc.pid, sig)
                    self._assert_exits_fast(proc, max_s=3.0, label=label)
                finally:
                    if mfd_open:
                        try:
                            os.close(mfd)
                        except OSError:
                            pass
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_tpc_matrix_curses_exits_cleanly_on_pty_close_and_sighup(self) -> None:
        """Real PTY master close and SIGHUP exit tools/ten_gb/tpc_matrix.py cleanly (no spin, no fallback EOFError crash)."""
        import signal

        script = (
            "import sys; sys.path.insert(0, %r)\n"
            "from ten_gb import tpc_matrix as tm\n"
            "res = tm.edit_tpc_matrix('ECID-TEST', 0, [0]*8)\n"
            "assert res is None, f'expected None, got {res!r}'\n"
        ) % str(REPO / "tools")
        for label, sig in (("tpc-pty-close", None), ("tpc-sighup", signal.SIGHUP)):
            with tempfile.TemporaryDirectory() as td:
                env = self._make_isolated_env(Path(td))
                proc, mfd = self._spawn_in_pty([sys.executable, "-I", "-c", script], env)
                mfd_open = True
                try:
                    out0 = self._wait_pty_text(proc, mfd, (b"ECID-TEST", b"GPC0"), timeout_s=10.0)
                    self.assertTrue(b"ECID-TEST" in out0 or b"GPC0" in out0, f"{label}: {out0[:300]!r}")
                    if sig is None:
                        os.close(mfd)
                        mfd_open = False
                    else:
                        os.kill(proc.pid, sig)
                    self._assert_exits_fast(proc, max_s=3.0, label=label)
                finally:
                    if mfd_open:
                        try:
                            os.close(mfd)
                        except OSError:
                            pass
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_overlay_and_tty_gone_unit_guards(self) -> None:
        """Unit-level mutation killers: _tty_gone (isatty/termios EIO/POLLHUP), all 8g/10g overlays, and live_temp cleanup."""
        import curses
        import errno
        import termios
        import cimp_ui

        import collections
        col = collections.defaultdict(int)

        # 1. _tty_gone detects os.isatty() == False, termios EIO, and POLLHUP when was_tty=True
        with mock.patch.object(cimp_ui.sys.stdin, "fileno", return_value=0),              mock.patch.object(cimp_ui.select, "poll") as m_poll,              mock.patch.object(cimp_ui.os, "isatty", return_value=False):
            m_poll.return_value.poll.return_value = []
            self.assertTrue(cimp_ui._tty_gone(was_tty=True))

        with mock.patch.object(cimp_ui.sys.stdin, "fileno", return_value=0),              mock.patch.object(cimp_ui.select, "poll") as m_poll,              mock.patch.object(cimp_ui.os, "isatty", return_value=True),              mock.patch.object(cimp_ui.termios, "tcgetattr", side_effect=termios.error(errno.EIO, "Input/output error")):
            m_poll.return_value.poll.return_value = []
            self.assertTrue(cimp_ui._tty_gone(was_tty=True))

        with mock.patch.object(cimp_ui.sys.stdin, "fileno", return_value=0),              mock.patch.object(cimp_ui.select, "poll") as m_poll:
            m_poll.return_value.poll.return_value = [(0, cimp_ui.select.POLLHUP)]
            self.assertTrue(cimp_ui._tty_gone(was_tty=True))

        # Same check for cimp_10g_ui._stdin_hung_up on termios EIO
        with mock.patch.object(ui10.sys.stdin, "fileno", return_value=0),              mock.patch.object(ui10.select, "poll") as m_poll,              mock.patch.object(ui10.os, "isatty", return_value=True),              mock.patch.object(ui10.termios, "tcgetattr", side_effect=termios.error(errno.EIO, "Input/output error")):
            m_poll.return_value.poll.return_value = []
            self.assertTrue(ui10._stdin_hung_up(was_tty=True))

        # 2. All 8 GB overlays exit immediately on EIO / curses.error / _terminated_signal without spinning
        class _SpinOrEioScr:
            def __init__(self, exc=None, eof_minus1=False):
                self.exc = exc
                self._eof_on_minus1 = eof_minus1
                self.calls = 0
            def getmaxyx(self):
                return (36, 120)
            def erase(self):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def addstr(self, *_a, **_kw):
                pass
            def box(self):
                pass
            def move(self, *_a, **_kw):
                pass
            def refresh(self):
                pass
            def keypad(self, _v):
                pass
            def timeout(self, _v):
                pass
            def getch(self):
                self.calls += 1
                if self.calls > 5:
                    raise AssertionError("overlay spun on dead TTY!")
                if self.exc is not None:
                    raise self.exc
                return -1

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._make_isolated_env(root)
            with mock.patch.dict(os.environ, env):
                import cimp as cimp_mod
                for name, fn in (
                    ("help", cimp_ui._draw_help_overlay),
                    ("adv", cimp_ui._run_advanced_drawer),
                    ("pico", cimp_ui._run_pico_overlay),
                    ("hbm", cimp_ui._run_hbm_overlay),
                ):
                    for mode_lbl, exc, eof_m1 in (
                        ("eio", OSError(errno.EIO, "EIO"), False),
                        ("curses-err", curses.error("dead"), False),
                        ("eof-minus1", None, True),
                    ):
                        st = cimp_ui.UIState(cimp_mod, "default", card_label="t1", start_stage=2)
                        st.pico_status = None
                        st.pico_error = "offline test"
                        scr = _SpinOrEioScr(exc=exc, eof_minus1=eof_m1)
                        fn(scr, st, col)
                        self.assertTrue(st._terminated_signal, f"{name}/{mode_lbl} must mark _terminated_signal")
                        self.assertLessEqual(scr.calls, 2, f"{name}/{mode_lbl} called getch too many times")

                # 3. _curses_main disables live_temp on hangup exit and skips _handle_quit prompt
                st_lt = cimp_ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
                st_lt.live_temp_enabled = True
                scr_lt = _SpinOrEioScr(exc=OSError(errno.EIO, "EIO"))
                with mock.patch.object(cimp_ui.curses, "noecho"),                      mock.patch.object(cimp_ui.curses, "cbreak"),                      mock.patch.object(cimp_ui.curses, "curs_set"),                      mock.patch.object(cimp_ui.curses, "has_colors", return_value=False),                      mock.patch.object(cimp_ui, "_ui_tick"),                      mock.patch.object(cimp_ui, "_prompt_line", side_effect=AssertionError("must not prompt on hangup")):
                    rc_lt = cimp_ui._curses_main(scr_lt, st_lt)
                self.assertEqual(rc_lt, 0)
                self.assertTrue(st_lt._terminated_signal)
                self.assertFalse(st_lt.live_temp_enabled)

                # 4. 10 GB _prompt_line and _draw_help_overlay exit immediately on EIO / _terminated_signal
                st10 = ui10.TenGBUIState(state_dir=str(root / "ten-gb"), sysfs_root=root / "no-sysfs", modules_path=root / "no-mod")
                scr10_eio = _SpinOrEioScr(exc=OSError(errno.EIO, "EIO"))
                with mock.patch.object(ui10.curses, "newwin", return_value=scr10_eio):
                    got = ui10._prompt_line(scr10_eio, col, "T", "P", "D", st=st10)
                self.assertIsNone(got)
                self.assertTrue(st10._terminated_signal)

                st10_h = ui10.TenGBUIState(state_dir=str(root / "ten-gb"), sysfs_root=root / "no-sysfs", modules_path=root / "no-mod")
                scr10_h = _SpinOrEioScr(exc=OSError(errno.EIO, "EIO"))
                ui10._draw_help_overlay(scr10_h, st10_h, col)
                self.assertTrue(st10_h._terminated_signal)


class TestSeq19B2PermaddrClonedMacAndLowPolish(unittest.TestCase):
    """SEQ 19 B2: permanent hardware MAC fallback (ip permaddr / ethtool -P) for OS-set/cloned NICs + [T] NEXT & L4."""

    def _make_fake_sysnet_and_bins(self, root: Path, *, include_ethtool_only: bool = True):
        fake_net = root / "sys_net"
        fake_devs = root / "sys_devs"
        pci_dev = fake_devs / "pci0000:00" / "0000:07:00.0"
        usb_dev = fake_devs / "pci0000:00" / "usb1" / "1-2"
        pci_dev.mkdir(parents=True, exist_ok=True)
        usb_dev.mkdir(parents=True, exist_ok=True)

        def _mk(name: str, mac: str, assign: int, dev: Path | None = None, bond_perm: str = "") -> None:
            d = fake_net / name
            d.mkdir(parents=True, exist_ok=True)
            (d / "address").write_text(mac + "\n", encoding="utf-8")
            (d / "addr_assign_type").write_text(f"{assign}\n", encoding="utf-8")
            if dev is not None:
                os.symlink(str(dev), str(d / "device"))
            if bond_perm:
                bs = d / "bonding_slave"
                bs.mkdir(exist_ok=True)
                (bs / "perm_hwaddr").write_text(bond_perm + "\n", encoding="utf-8")

        # Cloned Intel NICs (like netplan macaddress: override -> addr_assign_type 3)
        _mk("enp7s0", "00:00:5e:00:53:55", 3, pci_dev)
        _mk("enp8s0", "00:00:5e:00:53:55", 3, pci_dev)
        # Cloned NIC whose ip link lacks permaddr, resolved via ethtool -P fallback
        if include_ethtool_only:
            _mk("enp9s0", "00:00:5e:00:53:55", 3, pci_dev)
        # Random MAC NIC (addr_assign_type 1) with no permaddr anywhere -> must be skipped
        _mk("rnd0", "00:00:5e:00:99:11", 1, pci_dev)
        # Cloned NIC with all-zero permaddr -> must be skipped
        _mk("zero0", "00:00:5e:00:53:55", 3, pci_dev)
        # Cloned NIC whose permaddr is locally administered (bit 0x02) -> must be skipped
        _mk("la0", "00:00:5e:00:53:55", 3, pci_dev)
        # Cloned NIC whose permaddr is multicast (bit 0x01) -> must be skipped
        _mk("mc0", "00:00:5e:00:53:55", 3, pci_dev)
        # USB NIC with locally administered MAC (like BMC USB gadget) -> must be skipped
        _mk("enxusb_la", "02:aa:bb:cc:dd:01", 0, usb_dev)

        fake_bin = root / "bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        fake_ip = fake_bin / "ip"
        fake_ip.write_text(
            "#!/bin/sh\n"
            "dev=''\n"
            "while [ $# -gt 0 ]; do\n"
            "  if [ \"$1\" = 'dev' ]; then shift; dev=\"$1\"; break; fi\n"
            "  shift\n"
            "done\n"
            "case \"$dev\" in\n"
            "  enp7s0) printf '2: enp7s0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff permaddr 00:00:5e:00:53:10\\n' ;;\n"
            "  enp8s0) printf '3: enp8s0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff permaddr 00:00:5e:00:53:11\\\\    altname enp8s0f0\\n' ;;\n"
            "  enp9s0) printf '4: enp9s0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff\\n' ;;\n"
            "  rnd0)   printf '5: rnd0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:99:11 brd ff:ff:ff:ff:ff:ff\\n' ;;\n"
            "  zero0)  printf '6: zero0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff permaddr 00:00:00:00:00:00\\n' ;;\n"
            "  la0)    printf '7: la0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff permaddr 02:aa:bb:cc:dd:ee\\n' ;;\n"
            "  mc0)    printf '8: mc0: <UP> mtu 1500\\\\    link/ether 00:00:5e:00:53:55 brd ff:ff:ff:ff:ff:ff permaddr 01:aa:bb:cc:dd:ee\\n' ;;\n"
            "  *) exit 1 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_ip.chmod(0o755)

        fake_eth = fake_bin / "ethtool"
        fake_eth.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" != '-P' ]; then exit 1; fi\n"
            "case \"$2\" in\n"
            "  enp9s0) printf 'Permanent address: 00:00:5e:00:53:12\\n' ;;\n"
            "  rnd0)   printf 'Permanent address: not set\\n' ;;\n"
            "  zero0)  printf 'Permanent address: 00:00:00:00:00:00\\n' ;;\n"
            "  *) exit 1 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_eth.chmod(0o755)
        return fake_net, fake_bin, pci_dev, usb_dev, _mk

    def test_b2_permaddr_and_ethtool_fallback_filters_and_preserves_existing(self) -> None:
        """(a) type 3 permaddr & ethtool -P found as phys; (b) type 1/all-zero skipped; (c) local/mcast permaddr skipped; (d) type 0/bond/USB unchanged."""
        import cimp_plan as cp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_net, fake_bin, pci_dev, usb_dev, _mk = self._make_fake_sysnet_and_bins(root)
            bench_dir = root / "opt_vfi"
            bench_dir.mkdir(parents=True, exist_ok=True)
            orig_run = cp.subprocess.run
            run_env = dict(os.environ, PATH=f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}")

            def _local_ssh(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and os.path.basename(str(cmd[0])) == "ssh":
                    remote = cmd[-1].replace("/sys/class/net/*", f"{fake_net}/*")
                    return orig_run(["/bin/sh", "-c", remote], env=run_env, capture_output=True, text=True, timeout=10)
                return orig_run(cmd, *args, **kwargs)

            with mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh):
                res = cp.read_remote_bench_identity(run_env, [], {"bench_dir": str(bench_dir)})
            self.assertTrue(res["ok_ssh"], res)
            self.assertEqual(res["err"], "")
            self.assertEqual(
                res["live_macs"],
                ["00:00:5e:00:53:10", "00:00:5e:00:53:11", "00:00:5e:00:53:12"],
            )
            self.assertEqual(res["usb_macs"], [])
            self.assertEqual(
                res["permaddr_nics"],
                [
                    "enp7s0=00:00:5e:00:53:10",
                    "enp8s0=00:00:5e:00:53:11",
                    "enp9s0=00:00:5e:00:53:12",
                ],
            )

            # (d) Add existing type-0 PCI NIC, bond slave (type 3 + bonding_slave/perm_hwaddr), and global USB NIC
            _mk("eth0", "00:00:5e:00:10:01", 0, pci_dev)
            _mk("bond_s0", "00:00:5e:00:20:01", 3, pci_dev, bond_perm="00:00:5e:00:20:02")
            _mk("enxusb_glob", "00:00:5e:00:30:01", 0, usb_dev)
            with mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh):
                res2 = cp.read_remote_bench_identity(run_env, [], {"bench_dir": str(bench_dir)})
            self.assertTrue(res2["ok_ssh"], res2)
            self.assertEqual(
                res2["live_macs"],
                [
                    "00:00:5e:00:10:01",
                    "00:00:5e:00:20:02",
                    "00:00:5e:00:53:10",
                    "00:00:5e:00:53:11",
                    "00:00:5e:00:53:12",
                ],
            )
            self.assertEqual(res2["usb_macs"], ["00:00:5e:00:30:01"])
            # Type 0 (eth0), bond slave (bond_s0), and USB type 0 are NOT tagged as permaddr
            self.assertEqual(
                res2["permaddr_nics"],
                [
                    "enp7s0=00:00:5e:00:53:10",
                    "enp8s0=00:00:5e:00:53:11",
                    "enp9s0=00:00:5e:00:53:12",
                ],
            )

            # Parser strictness: arbitrary 4th token is still rejected
            nonce = "a" * 32
            bad_out = (
                f"---CIMP_ANCHOR_BEGIN-{nonce}---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END-{nonce}---\n"
                f"---CIMP_MACS_BEGIN-{nonce}---\nphys enp7s0 00:00:5e:00:53:10 forged\n---CIMP_MACS_END-{nonce}---\n"
            )
            p_bad = cp._parse_remote_identity_stdout(bad_out, nonce)
            self.assertIn("malformed NIC line", p_bad["err"])

    def test_b2_gate_config_test_and_init_bench_id_with_cloned_mac_bench(self) -> None:
        """Cloned-MAC bench (permaddr only) passes enforce_bench_gate, prints permaddr in config --test, and succeeds in --init-bench-id."""
        import cimp as cimp_mod
        import cimp_plan as cp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_net, fake_bin, _pci_dev, _usb_dev, _mk = self._make_fake_sysnet_and_bins(
                root, include_ethtool_only=False
            )
            bench_dir = root / "opt_vfi"
            bench_dir.mkdir(parents=True, exist_ok=True)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg_file = cfg_dir / "config.json"
            log_dir = root / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            ipmi_pw = root / "ipmi.pw"
            ipmi_pw.write_text("dummy\n", encoding="utf-8")
            ipmi_pw.chmod(0o600)
            iso_env = {
                "HOME": str(root),
                "XDG_CONFIG_HOME": str(cfg_dir),
                "CIMP_CONFIG": str(cfg_file),
                "CIMP_CONFIG_DIR": str(cfg_dir),
                "CIMP_BENCH_STATE_DIR": str(root / "bench-state"),
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            }
            orig_run = cp.subprocess.run

            def _local_ssh(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                    remote = cmd[-1]
                    if "/sys/class/net/*" in remote:
                        remote = remote.replace("/sys/class/net/*", f"{fake_net}/*")
                        return orig_run(["/bin/sh", "-c", remote], env=dict(os.environ, **iso_env), capture_output=True, text=True, timeout=10)
                    # Anchor write in cmd_init_bench_id
                    if "bench_id" in remote:
                        return orig_run(["/bin/sh", "-c", remote], env=dict(os.environ, **iso_env), capture_output=True, text=True, timeout=10)
                    # config --test probe command
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        stdout="up\npico\npy\nnode:v22.0.0\ndir\nnonvidia\nnohotplug:0000:00:01.0\n",
                        stderr="",
                    )
                return orig_run(cmd, *args, **kwargs)

            with mock.patch.dict(os.environ, iso_env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "b79",
                    "profiles": {
                        "b79": {
                            "bench_host": "192.0.2.79",
                            "bench_user": "root",
                            "bench_dir": str(bench_dir),
                            "bench_mac": "00:00:5e:00:53:10",
                            "power": "ipmi",
                            "ipmi_host": "192.0.2.78",
                            "ipmi_user": "admin",
                            "ipmi_passfile": str(ipmi_pw),
                            "log_dir": str(log_dir),
                            "card": "c1",
                        }
                    },
                })
                eff, _src, cards = cimp_mod.resolve("b79")

                # 1. enforce_bench_gate PASSES via permaddr!
                with mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh):
                    gate = cp.enforce_bench_gate(
                        cimp_mod, "b79", eff, action="plan", env=dict(os.environ, **iso_env), batch=[], cards=cards,
                    )
                self.assertTrue(gate["ok"], gate)
                self.assertEqual(gate["live_macs"], ["00:00:5e:00:53:10", "00:00:5e:00:53:11"])

                # 2. config --test prints bench NICs read via permaddr AND passes both identity checks!
                # which() answers None only for ping (hermetic: no ping); the controller tools check
                # needs real answers there or run_checks reports a FAIL this test does not mean.
                with (
                    mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh),
                    mock.patch.object(cimp_mod.subprocess, "run", side_effect=_local_ssh),
                    mock.patch.object(cimp_mod.shutil, "which",
                                      side_effect=lambda name: None if name == "ping" else "/usr/bin/" + name),
                    contextlib.redirect_stdout(io.StringIO()) as out_t,
                ):
                    fails = cimp_mod.run_checks("b79", eff, cards)
                txt_t = out_t.getvalue()
                self.assertEqual(fails, 0, txt_t)
                self.assertIn("bench NICs read via permaddr", txt_t)
                self.assertIn("enp7s0=00:00:5e:00:53:10", txt_t)
                self.assertIn("enp8s0=00:00:5e:00:53:11", txt_t)
                self.assertIn("PASS  bench_mac is a live NIC of the bench", txt_t)
                self.assertIn("PASS  bench identity matches profile", txt_t)

                # 3. --init-bench-id anchors to the permanent hardware MACs from permaddr!
                fake_tty = io.StringIO()
                fake_tty.isatty = lambda: True  # type: ignore[method-assign]
                with (
                    mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh),
                    mock.patch.object(cimp_mod.subprocess, "run", side_effect=_local_ssh),
                    mock.patch.object(cimp_mod.sys, "stdin", fake_tty),
                    mock.patch.object(cimp_mod.sys, "stdout", fake_tty),
                    mock.patch("builtins.input", side_effect=["INIT BENCH bench-cloned-79"]),
                ):
                    rc_init = cimp_mod.cmd_init_bench_id("b79", dict(eff, bench_id="bench-cloned-79"), cards)
                self.assertEqual(rc_init, 0)
                anchor_txt = (bench_dir / "bench_id").read_text(encoding="utf-8").strip()
                self.assertEqual(anchor_txt, "bench-cloned-79 00:00:5e:00:53:10,00:00:5e:00:53:11")

    def test_low_polish_next_hint_on_bench_fail_and_summary_detected_fallback(self) -> None:
        """[T] NEXT hint points at first failing check when bench_ok=False; L4 summary prints Detected fallback."""
        import cimp as cimp_mod
        import cimp_ui

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg_file = cfg_dir / "config.json"
            iso_env = {
                "HOME": str(root),
                "XDG_CONFIG_HOME": str(cfg_dir),
                "CIMP_CONFIG": str(cfg_file),
                "CIMP_CONFIG_DIR": str(cfg_dir),
                "CIMP_BENCH_STATE_DIR": str(root / "bench-state"),
            }
            with mock.patch.dict(os.environ, iso_env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "p1",
                    "profiles": {
                        "p1": {
                            "bench_host": "192.0.2.79",
                            "bench_mac": "00:00:5e:00:53:10",
                            "log_dir": str(root / "logs"),
                            "card": "c1",
                        }
                    },
                })
                st = cimp_ui.UIState(cimp_mod, "p1", card_label="c1", start_stage=1)
                st.info = None
                st.bench_ok = False
                st.bench_checks = [
                    ("ssh to the bench", "PASS  ok"),
                    ("bench node present", "FAIL  node not found"),
                    ("bench identity matches profile", "FAIL  mismatch"),
                ]
                msg, color = cimp_ui._next_step_text(st)
                self.assertEqual(color, "yellow")
                self.assertIn("bench node present", msg)
                self.assertNotIn("Press [T] to test bench, then [R]", msg)

                with contextlib.redirect_stdout(io.StringIO()) as out_s:
                    rc_s = cimp_ui.print_headless_summary(st)
                self.assertEqual(rc_s, 0)
                self.assertIn("Detected: not probed", out_s.getvalue())


class TestSeq21R101B3L1R102(unittest.TestCase):
    """SEQ 21: R10-1 non-hangup OSError propagation, B3 cloned-MAC find-bench + wire_macs cache, L1 die_<8hex> mint, R10-2 dead-TTY burn recording."""

    def setUp(self) -> None:
        self._gstate_td = tempfile.TemporaryDirectory()
        self._prev_gstate = ST._TEST_GLOBAL_STATE_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = Path(self._gstate_td.name)

    def tearDown(self) -> None:
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._prev_gstate
        self._gstate_td.cleanup()

    def _iso_env(self, root: Path) -> dict[str, str]:
        cfg_dir = root / "cfg"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_dir / "config.json"
        return {
            "HOME": str(root),
            "XDG_CONFIG_HOME": str(cfg_dir),
            "CIMP_CONFIG": str(cfg_file),
            "CIMP_CONFIG_DIR": str(cfg_dir),
            "CIMP_BENCH_STATE_DIR": str(root / "bench-state"),
            "CIMP_NO_UPDATE_CHECK": "1",
        }

    def test_r10_1_non_hangup_oserror_reraises_and_restores_terminal_while_eio_exits_0(self) -> None:
        """R10-1: ENOENT/EACCES/ENOSPC re-raise after terminal restore across 8 GB, 10 GB, and tpc_matrix; EIO/ENXIO exit cleanly."""
        import errno
        import cimp as cimp_mod
        import cimp_ui
        from ten_gb import tpc_matrix as tm

        class _StubScr:
            def __init__(self, exc):
                self.exc = exc
                self.keypad_calls = []
            def getmaxyx(self):
                return (36, 120)
            def erase(self):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def addstr(self, *_a, **_kw):
                pass
            def refresh(self):
                pass
            def keypad(self, v):
                self.keypad_calls.append(v)
            def timeout(self, _v):
                pass
            def getch(self):
                raise self.exc
            def get_wch(self):
                raise self.exc

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._iso_env(root)
            with mock.patch.dict(os.environ, env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "default",
                    "profiles": {"default": {"bench_host": "", "log_dir": str(root / "logs")}},
                })
                # 1. Non-hangup OSErrors MUST propagate from _curses_main, main(), _curses_10g_main, run_10g_tui, and tpc_matrix
                for exc in (
                    FileNotFoundError(errno.ENOENT, "missing tool"),
                    PermissionError(errno.EACCES, "denied"),
                    OSError(errno.ENOSPC, "no space left"),
                ):
                    st8 = cimp_ui.UIState(cimp_mod, "default", start_stage=1)
                    with mock.patch.object(cimp_ui.curses, "noecho"), \
                         mock.patch.object(cimp_ui.curses, "cbreak"), \
                         mock.patch.object(cimp_ui.curses, "curs_set"), \
                         mock.patch.object(cimp_ui.curses, "has_colors", return_value=False), \
                         mock.patch.object(cimp_ui, "_ui_tick"):
                        with self.assertRaises(type(exc)):
                            cimp_ui._curses_main(_StubScr(exc), st8)
                    self.assertFalse(st8._terminated_signal)

                    # 8 GB main() restores terminal (endwin called) and re-raises
                    endwin_called = []
                    scr_m = _StubScr(exc)
                    with mock.patch.object(cimp_ui.sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(cimp_ui.sys.stdout, "isatty", return_value=True), \
                         mock.patch.object(cimp_ui, "_stdin_is_live_tty", return_value=False), \
                         mock.patch.object(cimp_ui, "_tty_gone", return_value=False), \
                         mock.patch.object(cimp_ui.curses, "initscr", return_value=scr_m), \
                         mock.patch.object(cimp_ui.curses, "noecho"), \
                         mock.patch.object(cimp_ui.curses, "cbreak"), \
                         mock.patch.object(cimp_ui.curses, "echo"), \
                         mock.patch.object(cimp_ui.curses, "nocbreak"), \
                         mock.patch.object(cimp_ui.curses, "start_color"), \
                         mock.patch.object(cimp_ui.curses, "endwin", side_effect=lambda: endwin_called.append(1)), \
                         mock.patch.object(cimp_ui, "_curses_main", side_effect=exc):
                        with self.assertRaises(type(exc)):
                            cimp_ui.main(cimp_mod, "default", ["--mode", "8g"])
                    self.assertEqual(len(endwin_called), 1)
                    self.assertNotEqual(signal.getsignal(signal.SIGTSTP), signal.SIG_IGN, "Ctrl-Z stays dead after CiMP")

                    # 10 GB _curses_10g_main + run_10g_tui restore terminal and re-raise
                    st10 = ui10.TenGBUIState(state_dir=str(root / "ten-gb"), sysfs_root=root / "no-sys", modules_path=root / "no-mod")
                    with mock.patch.object(ui10.curses, "curs_set"), \
                         mock.patch.object(ui10.curses, "has_colors", return_value=False):
                        with self.assertRaises(type(exc)):
                            ui10._curses_10g_main(_StubScr(exc), st10)
                    self.assertFalse(st10._terminated_signal)

                    endwin_10 = []
                    scr10 = _StubScr(exc)
                    with mock.patch.object(ui10.sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(ui10.sys.stdout, "isatty", return_value=True), \
                         mock.patch.object(ui10, "_stdin_is_live_tty", return_value=False), \
                         mock.patch.object(ui10, "_stdin_hung_up", return_value=False), \
                         mock.patch.object(ui10.curses, "initscr", return_value=scr10), \
                         mock.patch.object(ui10.curses, "noecho"), \
                         mock.patch.object(ui10.curses, "cbreak"), \
                         mock.patch.object(ui10.curses, "echo"), \
                         mock.patch.object(ui10.curses, "nocbreak"), \
                         mock.patch.object(ui10.curses, "start_color"), \
                         mock.patch.object(ui10.curses, "endwin", side_effect=lambda: endwin_10.append(1)), \
                         mock.patch.object(ui10, "_curses_10g_main", side_effect=exc):
                        with self.assertRaises(type(exc)):
                            ui10.run_10g_tui(state_dir=str(root / "ten-gb"), sysfs_root=root / "no-sys", modules_path=root / "no-mod")
                    self.assertEqual(len(endwin_10), 1)
                    self.assertNotEqual(signal.getsignal(signal.SIGTSTP), signal.SIG_IGN, "Ctrl-Z stays dead after CiMP")

                    # tpc_matrix._edit_curses re-raises non-hangup OSError
                    with self.assertRaises(type(exc)):
                        tm._edit_curses("ECID-1", [[False] * 8 for _ in range(8)], [[False] * 8 for _ in range(8)], screen=_StubScr(exc))

                # 2. Hangup OSErrors (EIO / ENXIO) still exit cleanly (rc=0 / None) with _terminated_signal=True
                for h_exc in (OSError(errno.EIO, "Input/output error"), OSError(errno.ENXIO, "No such device or address")):
                    st8_h = cimp_ui.UIState(cimp_mod, "default", start_stage=1)
                    with mock.patch.object(cimp_ui.curses, "noecho"), \
                         mock.patch.object(cimp_ui.curses, "cbreak"), \
                         mock.patch.object(cimp_ui.curses, "curs_set"), \
                         mock.patch.object(cimp_ui.curses, "has_colors", return_value=False), \
                         mock.patch.object(cimp_ui, "_ui_tick"):
                        self.assertEqual(cimp_ui._curses_main(_StubScr(h_exc), st8_h), 0)
                    self.assertTrue(st8_h._terminated_signal)

                    st10_h = ui10.TenGBUIState(state_dir=str(root / "ten-gb"), sysfs_root=root / "no-sys", modules_path=root / "no-mod")
                    with mock.patch.object(ui10.curses, "curs_set"), \
                         mock.patch.object(ui10.curses, "has_colors", return_value=False):
                        self.assertEqual(ui10._curses_10g_main(_StubScr(h_exc), st10_h), 0)
                    self.assertTrue(st10_h._terminated_signal)

                    self.assertIsNone(
                        tm._edit_curses("ECID-1", [[False] * 8 for _ in range(8)], [[False] * 8 for _ in range(8)], screen=_StubScr(h_exc))
                    )

    def test_b3_find_bench_cloned_mac_via_wol_and_cached_wire_mac_with_perm_identity_gate(self) -> None:
        """B3: find_bench_by_mac discovers cloned-MAC bench via wol_mac and cached wire_macs, rejects impostor IP, verifies perm MAC."""
        import cimp as cimp_mod
        import cimp_plan as cp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._iso_env(root)
            key_p = root / "id_ed25519"
            key_p.write_text("dummy\n", encoding="utf-8")
            key_p.chmod(0o600)
            bench_dir = root / "opt_vfi"
            bench_dir.mkdir(parents=True, exist_ok=True)
            log_dir = root / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)

            # Build fake neighbor table: cloned wire MAC appears at BOTH .75 (impostor) and .80 (real bench); perm MAC not in ARP
            neigh_1 = (
                "192.0.2.75 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
                "192.0.2.80 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
            )
            neigh_2 = "192.0.2.81 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
            neigh_impostor_only = "192.0.2.75 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
            cur_neigh = [neigh_1]

            def _fake_subproc(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and os.path.basename(str(cmd[0])) == "ip" and "neigh" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=cur_neigh[0], stderr="")
                if isinstance(cmd, list) and cmd and os.path.basename(str(cmd[0])) == "ssh":
                    # Find candidate IP (immediately after '--') and remote probe nonce
                    idx_dd = cmd.index("--")
                    cand_ip = cmd[idx_dd + 1]
                    remote = cmd[idx_dd + 2]
                    m_n = re.search(r"CIMP_N=([0-9a-f]{32})", remote)
                    nonce = m_n.group(1) if m_n else ""
                    if cand_ip == "192.0.2.75":
                        # Impostor shares cloned wire MAC on LAN, even answers SSH, but has DIFFERENT permanent NIC MAC!
                        out = (
                            f"cimp_mac_ok\n"
                            f"---CIMP_ANCHOR_BEGIN-{nonce}---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END-{nonce}---\n"
                            f"---CIMP_MACS_BEGIN-{nonce}---\nphys enp1s0 00:00:5e:00:99:99 permaddr wire=00:00:5e:00:53:01\n---CIMP_MACS_END-{nonce}---\n"
                        )
                        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                    if cand_ip in ("192.0.2.80", "192.0.2.81"):
                        # Real bench reports permanent Intel MACs + wire MAC
                        out = (
                            f"cimp_mac_ok\n"
                            f"---CIMP_ANCHOR_BEGIN-{nonce}---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END-{nonce}---\n"
                            f"---CIMP_MACS_BEGIN-{nonce}---\n"
                            f"phys enp6s0 00:00:5e:00:53:11 permaddr wire=00:00:5e:00:53:01\n"
                            f"phys enp7s0 00:00:5e:00:53:10 permaddr wire=00:00:5e:00:53:01\n"
                            f"---CIMP_MACS_END-{nonce}---\n"
                        )
                        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                    return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="Host key verification failed")
                raise AssertionError(f"Unexpected subprocess call: {cmd}")

            with mock.patch.dict(os.environ, env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "b79",
                    "profiles": {
                        "b79": {
                            "bench_host": "192.0.2.79",
                            "bench_user": "root",
                            "bench_dir": str(bench_dir),
                            "bench_mac": "00:00:5e:00:53:10",
                            "wol_mac": "00:00:5e:00:53:01",
                            "ssh_auth": "key",
                            "ssh_key": str(key_p),
                            "log_dir": str(log_dir),
                        }
                    },
                })
                eff, _s, cards = cimp_mod.resolve("b79")
                with mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"), \
                     mock.patch.object(cimp_mod, "real_tool", return_value="/usr/bin/ssh"), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_subproc):
                    # 1. Finds .80 via wol_mac while REJECTING impostor .75 via permanent-MAC check!
                    r1 = cimp_mod.find_bench_by_mac("b79", eff, cards, update_config=True)
                self.assertTrue(r1["ok"], r1)
                self.assertEqual(r1["ip"], "192.0.2.80")
                self.assertEqual(r1["mac"], "00:00:5e:00:53:01")
                self.assertTrue(r1["updated"])
                self.assertIn("permanent NIC identity", r1["detail"])
                # Wire MAC is cached on profile ONLY (never pollutes live_macs/macs identity map!)
                self.assertEqual(cp.cached_wire_macs_for_profile(cimp_mod, "b79"), ["00:00:5e:00:53:01"])
                ac = cp.load_anchor_cache(cimp_mod, "b79")
                self.assertNotIn("00:00:5e:00:53:01", ac.get("macs") or {})

                # 2. Remove wol_mac from profile; bench moves to .81 -> still found via CACHED wire_macs!
                data = cimp_mod.load_file()
                data["profiles"]["b79"].pop("wol_mac", None)
                cimp_mod.save_file(data)
                eff2, _s2, cards2 = cimp_mod.resolve("b79")
                cur_neigh[0] = neigh_2
                with mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"), \
                     mock.patch.object(cimp_mod, "real_tool", return_value="/usr/bin/ssh"), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_subproc):
                    r2 = cimp_mod.find_bench_by_mac("b79", eff2, cards2, update_config=True)
                self.assertTrue(r2["ok"], r2)
                self.assertEqual(r2["ip"], "192.0.2.81")
                self.assertTrue(r2["updated"])

                # 3. Impostor-only neighbor table MUST refuse and leave bench_host unchanged at 192.0.2.81
                eff3, _s3, cards3 = cimp_mod.resolve("b79")
                cur_neigh[0] = neigh_impostor_only
                with mock.patch.object(cimp_mod.shutil, "which", return_value="/usr/sbin/ip"), \
                     mock.patch.object(cimp_mod, "real_tool", return_value="/usr/bin/ssh"), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_subproc):
                    r3 = cimp_mod.find_bench_by_mac("b79", eff3, cards3, update_config=True)
                self.assertFalse(r3["ok"], r3)
                self.assertIn("does not match live permanent NIC", r3["detail"])
                eff_after, _, _ = cimp_mod.resolve("b79")
                self.assertEqual(eff_after["bench_host"], "192.0.2.81")

                # 4. Parser strictness: rejects forged wire token
                bad_w = (
                    f"---CIMP_ANCHOR_BEGIN-{'b'*32}---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END-{'b'*32}---\n"
                    f"---CIMP_MACS_BEGIN-{'b'*32}---\nphys enp7s0 00:00:5e:00:53:10 permaddr wire=notamac\n---CIMP_MACS_END-{'b'*32}---\n"
                )
                self.assertIn("malformed NIC line", cp._parse_remote_identity_stdout(bad_w, "b" * 32)["err"])

    def test_l1_zero_flag_neutral_placeholder_and_die_8hex_minting(self) -> None:
        """L1: with no configured card, UIState uses neutral 'card' placeholder and auto-mints die_<8hex> on [R]/[E]/[L]."""
        import cimp as cimp_mod
        import cimp_ui

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._iso_env(root)
            with mock.patch.dict(os.environ, env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "default",
                    "profiles": {"default": {"bench_host": "", "log_dir": str(root / "logs")}},
                })
                st = cimp_ui.UIState(cimp_mod, "default", start_stage=1)
                self.assertEqual(st.card_label, "card")
                self.assertNotEqual(st.card_label, "a1")
                self.assertTrue(st._card_label_is_fallback)

                # Build a valid cold snapshot with a unique silicon Die ID (rows 8..15)
                src_snap = REPO / "tests" / "burn_fixtures" / "synth-snap.json"
                snap_obj = json.loads(src_snap.read_text(encoding="utf-8"))
                snap_obj["rows"][8] = "0x1234abcd"
                snap_p = root / "card-cold-20261221T000000.json"
                snap_p.write_text(json.dumps(snap_obj), encoding="utf-8")
                die_sha = cimp_ui._snapshot_die_id_sha256(str(snap_p))
                self.assertEqual(len(die_sha), 16)

                # 1. _resolve_card_label_from_die (used by [R]/[E]/[M]) mints die_<8hex> and renames captured snapshot
                lbl, why = st._resolve_card_label_from_die(die_sha)
                self.assertEqual((lbl, why), ("die_" + die_sha[:8], "minted"))
                renamed = st._switch_active_card_label(lbl, rename_snap_path=str(snap_p))
                self.assertEqual(st.card_label, "die_" + die_sha[:8])
                self.assertFalse(st._card_label_is_fallback)
                self.assertTrue(os.path.basename(renamed).startswith("die_" + die_sha[:8] + "-cold-"))
                self.assertNotIn("a1", st.card_label)

                # 2. Fresh fallback UIState loading a snapshot via [L] (load_snapshot) ALSO mints die_<8hex>
                st2 = cimp_ui.UIState(cimp_mod, "default", start_stage=1)
                self.assertEqual(st2.card_label, "card")
                self.assertTrue(st2.load_snapshot(renamed))
                self.assertEqual(st2.card_label, "die_" + die_sha[:8])
                self.assertFalse(st2._card_label_is_fallback)
                self.assertNotIn("a1", st2.card_label)

    def test_r10_2_stage6_records_burn_outcome_even_when_tty_prints_raise_eio(self) -> None:
        """R10-2: if stdout raises EIO after burn child finishes, Stage 6 and cimp_burn.cmd_run still persist burn outcome cleanly."""
        import errno
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_ui

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = self._iso_env(root)
            with mock.patch.dict(os.environ, env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "default",
                    "profiles": {
                        "default": {
                            "bench_host": "192.0.2.79",
                            "bench_mac": "00:00:5e:00:53:10",
                            "log_dir": str(root / "logs"),
                            "card": "c1",
                        }
                    },
                })
                st = cimp_ui.UIState(cimp_mod, "default", card_label="c1", start_stage=6)
                plan_p = root / "c1-plan.json"
                snap_p = root / "c1-cold.json"
                plan_p.write_text('{"records":[]}', encoding="utf-8")
                snap_p.write_text('{"rows":[]}', encoding="utf-8")
                st.plan_path = str(plan_p)
                st.snap_path = str(snap_p)
                st.plan_sha = "a" * 64
                st.snap_sha = "b" * 64
                st.preburn_brief = {
                    "records": [{"row": 311, "record": "0x00000001", "chain": 0, "block": 0, "old": "0x0", "new": "0x1", "fields": ["f"]}],
                    "column_writes": [],
                }

                recorded = []
                cmd_ran = [False]
                orig_print = print

                def _rec_outcome(*a, **kw):
                    recorded.append((a, kw))

                def _post_cmd_eio_print(*a, **kw):
                    if cmd_ran[0]:
                        raise OSError(errno.EIO, "dead tty")
                    return orig_print(*a, **kw)

                def _fake_cmd_run(*_a, **_kw):
                    cmd_ran[0] = True
                    raise OSError(errno.EIO, "dead tty")

                # 1. Stage 6 run_interactive_burn_screen: post-burn EIO on stdout MUST NOT abort record_burn_outcome or _save_last_burn
                with contextlib.ExitStack() as stack:
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    for cm in (
                        mock.patch.object(cimp_ui.sys.stdin, "isatty", return_value=True),
                        mock.patch.object(cimp_ui.sys.stdout, "isatty", return_value=True),
                        mock.patch.object(st, "preburn_ready_for_stage6", return_value=(True, "")),
                        mock.patch.object(st, "_check_verify_not_owed", return_value=(True, "")),
                        mock.patch.object(st, "_check_partial_pending_not_owed", return_value=(True, "")),
                        mock.patch.object(st, "_check_not_suspect", return_value=(True, "")),
                        mock.patch.object(st, "_check_media_functional_not_owed", return_value=(True, "")),
                        mock.patch.object(st, "_check_plan_not_abandoned", return_value=(True, "")),
                        mock.patch.object(st, "_enforce_bench_gate", return_value=(True, "", {"live_macs": ["00:00:5e:00:53:10"], "eff_live": st.eff})),
                        mock.patch.object(st, "persisted_boot_blocked", return_value=(False, "")),
                        mock.patch.object(cimp_ui, "read_bench_boot_id", return_value="bid-eio-1"),
                        mock.patch.object(cimp_ui, "_bench_locked", return_value=contextlib.nullcontext()),
                        mock.patch.object(cimp_ui.cb, "_preserve_tty_termios", return_value=contextlib.nullcontext()),
                        mock.patch.object(cimp_ui.cb, "cmd_run", side_effect=_fake_cmd_run),
                        mock.patch.object(cimp_ui, "_load_burnstate_safe", return_value={"armed_boot_id": "bid-eio-1"}),
                        mock.patch.object(cimp_ui.cp, "record_burn_outcome", side_effect=_rec_outcome),
                        mock.patch("builtins.input", side_effect=OSError(errno.EIO, "dead tty")),
                        mock.patch("builtins.print", side_effect=_post_cmd_eio_print),
                    ):
                        stack.enter_context(cm)
                    rc = cimp_ui.run_interactive_burn_screen(st)
                self.assertEqual(rc, cimp_ui.vb.RC_FAULT)
                self.assertEqual(len(recorded), 1, "record_burn_outcome MUST run even when post-burn prints raise EIO")
                self.assertEqual(st.burn_rc, cimp_ui.vb.RC_FAULT)
                self.assertIn("BURN FAULT", st.burn_note)

                # 2. cimp_burn.cmd_run: if post-record print raises EIO on rc=2 (RC_ABORTED), record_burn_outcome still runs and rc=2 is returned cleanly
                recorded_cli = []
                lock_p = root / "bench.lock"
                lock_p.write_text("", encoding="utf-8")
                args_cli = cb.build_parser().parse_args([
                    "run", "--card", "c1", "--plan", str(plan_p), "--snapshot", str(snap_p),
                    "--plan-sha256", "a" * 64, "--snapshot-sha256", "b" * 64, "--step",
                ])
                args_cli.profile = "default"
                ssh_ran = [False]

                def _fake_ssh_run(*_a, **_kw):
                    ssh_ran[0] = True
                    return subprocess.CompletedProcess(["ssh"], cb.vb.RC_ABORTED)

                def _eio_after_ssh(*a, **kw):
                    if ssh_ran[0]:
                        raise OSError(errno.EIO, "dead tty")
                    return orig_print(*a, **kw)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    for cm in (
                        mock.patch.object(cb.sys.stdin, "isatty", return_value=True),
                        mock.patch.object(cb.sys.stdout, "isatty", return_value=True),
                        mock.patch.object(cb, "_check_clean_burn_tree", return_value=True),
                        mock.patch.object(cb, "verify_core_pin", return_value=True),
                        mock.patch.object(cb, "_local_check_and_hashes", return_value=({"records": [{"row": 311, "record": "0x1", "chain": 0, "block": 0, "old": "0x0", "new": "0x1", "fields": ["f"]}], "groups": ["pcie"]}, {}, "a" * 64, "b" * 64)),
                        mock.patch.object(cimp_mod, "ensure_session_ssh_password", return_value=None),
                        mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=lambda *_a, **_kw: os.open(str(lock_p), os.O_RDWR)),
                        mock.patch.object(cb.cp, "bench_locked", return_value=contextlib.nullcontext()),
                        mock.patch.object(cimp_mod, "bench_env", return_value=("", dict(os.environ), [])),
                        mock.patch.object(cb.cp, "enforce_bench_gate", return_value={"ok": True, "live_macs": ["00:00:5e:00:53:10"], "eff_live": st.eff}),
                        mock.patch.object(cb, "check_boot_not_consumed", return_value=(True, "bid-cli-eio")),
                        mock.patch.object(cb, "_invalidate_diag_verified_snap_cli", return_value=True),
                        mock.patch.object(cb, "_stage_burn_tools", return_value=None),
                        mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:01:00.0"),
                        mock.patch.object(cb, "_ensure_remote_plan_files", return_value=("/opt/vfi/p.json", "/opt/vfi/s.json")),
                        mock.patch.object(cb, "load_burnstate", return_value={}),
                        mock.patch.object(cb, "mark_boot_armed", return_value=None),
                        mock.patch.object(cb, "_preserve_tty_termios", return_value=contextlib.nullcontext()),
                        mock.patch.object(cb.subprocess, "run", side_effect=_fake_ssh_run),
                        mock.patch.object(cb.cp, "record_burn_outcome", side_effect=lambda *a, **kw: recorded_cli.append((a, kw))),
                        mock.patch("builtins.print", side_effect=_eio_after_ssh),
                    ):
                        stack.enter_context(cm)
                    rc_cli = cb.cmd_run(cimp_mod, args_cli)
                self.assertEqual(rc_cli, cb.vb.RC_ABORTED)
                self.assertEqual(len(recorded_cli), 1, "cimp_burn.cmd_run must record burn outcome and tolerate post-record EIO print")


class TestSeq23F1F2(unittest.TestCase):
    """SEQ 23: F1 unknown-TERM curses init failure returns rc=1 with hint on live PTY (rc=0 only on hangup), F2 preserves explicit --plan on fallback die mint."""

    def setUp(self) -> None:
        self._gstate_td = tempfile.TemporaryDirectory()
        self._prev_gstate = ST._TEST_GLOBAL_STATE_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = Path(self._gstate_td.name)

    def tearDown(self) -> None:
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._prev_gstate
        self._gstate_td.cleanup()

    def _run_in_live_pty(self, argv: list[str], extra_env: dict[str, str], *, close_master_early: bool = False) -> tuple[int, str]:
        import pty
        import select as _sel

        master_fd, slave_fd = pty.openpty()
        env = dict(os.environ)
        env.update(extra_env)
        chunks: list[bytes] = []
        proc = None
        try:
            proc = subprocess.Popen(
                argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave_fd)
            slave_fd = -1
            if close_master_early:
                t_draw = time.monotonic() + 5.0
                got_b = 0
                while time.monotonic() < t_draw and got_b < 20:
                    r_h, _, _ = _sel.select([master_fd], [], [], 0.1)
                    if r_h:
                        try:
                            d_h = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not d_h:
                            break
                        got_b += len(d_h)
                    if proc.poll() is not None:
                        break
                os.close(master_fd)
                master_fd = -1
                rc = proc.wait(timeout=10)
                return rc, ""
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                r, _, _ = _sel.select([master_fd], [], [], 0.2)
                if r:
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                if proc.poll() is not None:
                    # Drain any remaining bytes
                    for _ in range(10):
                        r2, _, _ = _sel.select([master_fd], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            d2 = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not d2:
                            break
                        chunks.append(d2)
                    break
            rc = proc.wait(timeout=5)
            return rc, b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            if slave_fd >= 0:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            if master_fd >= 0:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_f1_unknown_term_in_live_pty_exits_1_with_hint_and_hangup_exits_0(self) -> None:
        """F1: TERM=unknown-term in live PTY returns rc=1 with TERM/summary hint in 8 GB & 10 GB; tpc_matrix falls back; real hangup exits rc=0."""
        import curses
        from ten_gb import tpc_matrix

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg_p = cfg_dir / "config.json"
            cfg_p.write_text(json.dumps({
                "version": 1,
                "default_profile": "default",
                "profiles": {"default": {"bench_host": "", "log_dir": str(root / "logs")}},
            }), encoding="utf-8")
            base_env = {
                "HOME": str(root),
                "XDG_CONFIG_HOME": str(cfg_dir),
                "CIMP_CONFIG": str(cfg_p),
                "CIMP_CONFIG_DIR": str(cfg_dir),
                "CIMP_BENCH_STATE_DIR": str(root / "bs"),
                "CIMP_NO_UPDATE_CHECK": "1",
                "TERM": "cimp-unknown-term-xyz",
            }
            cimp_py = str(REPO / "tools" / "cimp" / "cimp.py")

            # 1. 8 GB mode (`cimp start --8g`) under unknown TERM in a live PTY -> rc=1 + hint
            rc_8g, out_8g = self._run_in_live_pty([sys.executable, "-I", cimp_py, "start", "--mode", "8g"], base_env)
            self.assertEqual(rc_8g, 1, f"8 GB unknown TERM must exit rc=1, got {rc_8g}: {out_8g!r}")
            self.assertIn("TERM=xterm-256color", out_8g)
            self.assertIn("--summary", out_8g)

            # 2. 10 GB mode (`cimp start --10g`) under unknown TERM in a live PTY -> rc=1 + hint
            rc_10g, out_10g = self._run_in_live_pty(
                [sys.executable, "-I", cimp_py, "start", "--mode", "10g", "--state-dir", str(root / "ws10g")],
                base_env,
            )
            self.assertEqual(rc_10g, 1, f"10 GB unknown TERM must exit rc=1, got {rc_10g}: {out_10g!r}")
            self.assertIn("TERM=xterm-256color", out_10g)
            self.assertIn("--summary", out_10g)

            # 3. Real PTY hangup on valid TERM=xterm-256color -> exits cleanly rc=0
            ok_env = dict(base_env, TERM="xterm-256color")
            rc_hup, _ = self._run_in_live_pty(
                [sys.executable, "-I", cimp_py, "start", "--mode", "8g"],
                ok_env,
                close_master_early=True,
            )
            self.assertEqual(rc_hup, 0, f"real PTY hangup must still exit rc=0, got {rc_hup}")

            # 4. tpc_matrix._edit_curses re-raises curses.error on live TTY initscr failure (so edit_tpc_matrix falls back to _edit_text)
            def_g, man_g = tpc_matrix.build_matrix_state(0, [0] * 8, [], [])
            with mock.patch.object(tpc_matrix.sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(tpc_matrix, "_tty_gone", return_value=False), \
                 mock.patch.object(curses, "initscr", side_effect=curses.error("setupterm: could not find terminal")):
                with self.assertRaises(curses.error):
                    tpc_matrix._edit_curses("ECID-F1", def_g, man_g)
            # And edit_tpc_matrix catches it and falls back cleanly to _edit_text
            with mock.patch.object(tpc_matrix.sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(tpc_matrix.sys.stdout, "isatty", return_value=True), \
                 mock.patch.dict(os.environ, {"TERM": "cimp-unknown-term-xyz"}), \
                 mock.patch.object(tpc_matrix, "_edit_curses", side_effect=curses.error("setupterm")), \
                 mock.patch.object(tpc_matrix, "_edit_text", return_value=man_g) as m_txt:
                res_tm = tpc_matrix.edit_tpc_matrix("ECID-F1", 0, [0] * 8, [], [])
            self.assertIsNotNone(res_tm)
            self.assertEqual(m_txt.call_count, 1)

    def test_f2_zero_flag_snapshot_and_explicit_plan_preserves_plan_on_die_mint(self) -> None:
        """F2: zero-flag UIState(--snapshot S --plan P) keeps explicit P after minting die_<8hex> on load_snapshot."""
        import cimp as cimp_mod
        import cimp_ui

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg_p = cfg_dir / "config.json"
            env = {
                "HOME": str(root),
                "XDG_CONFIG_HOME": str(cfg_dir),
                "CIMP_CONFIG": str(cfg_p),
                "CIMP_CONFIG_DIR": str(cfg_dir),
                "CIMP_BENCH_STATE_DIR": str(root / "bs"),
                "CIMP_NO_UPDATE_CHECK": "1",
            }
            src_snap = REPO / "tests" / "burn_fixtures" / "synth-snap.json"
            snap_obj = json.loads(src_snap.read_text(encoding="utf-8"))
            snap_obj["rows"][8] = "0x55aa1234"
            snap_p = root / "cold.json"
            snap_p.write_text(json.dumps(snap_obj), encoding="utf-8")
            plan_p = root / "custom-plan.json"
            plan_p.write_text(json.dumps({"groups": ["pcie"], "records": []}), encoding="utf-8")
            want_die = cimp_ui._snapshot_die_id_sha256(str(snap_p))

            with mock.patch.dict(os.environ, env):
                cimp_mod.save_file({
                    "version": 1,
                    "default_profile": "default",
                    "profiles": {"default": {"bench_host": "", "log_dir": str(root / "logs")}},
                })
                st = cimp_ui.UIState(
                    cimp_mod, "default",
                    snap_path=str(snap_p),
                    plan_path=str(plan_p),
                    start_stage=1,
                )
                self.assertEqual(st.card_label, "die_" + want_die[:8])
                self.assertFalse(st._card_label_is_fallback)
                self.assertEqual(st.plan_path, str(plan_p.resolve()))


class _FakeTtyStdin(io.StringIO):
    def isatty(self) -> bool:
        return True


def _make_valid_pcir_rom(path: Path, devid: int = 0x20F1, ver: bytes = b"92.00.90.00.08") -> None:
    buf = bytearray(0x40000)
    buf[0:2] = b"\x55\xAA"
    buf[0x18:0x1A] = (0x40).to_bytes(2, "little")
    buf[0x40:0x44] = b"PCIR"
    buf[0x44:0x46] = (0x10DE).to_bytes(2, "little")
    buf[0x46:0x48] = devid.to_bytes(2, "little")
    buf[0x50:0x52] = (0x0100).to_bytes(2, "little")
    buf[0x54:0x55] = b"\x80"
    buf[0x100 : 0x100 + len(ver) + 2] = ver + b"\x00\x00"
    path.write_bytes(bytes(buf))


class TestTenGbTuiWorkflowAndE2E(unittest.TestCase):
    """TUI-driven simulator E2E runs (clean + ECC-locked dies) and 10 GB TUI dead-end regressions."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        from ten_gb import bar0 as B10
        p_sys = mock.patch.object(B10, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "_global_state")
        p_lk = mock.patch.object(B10, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        for pm in (p_sys, p_gs, p_lk):
            pm.start()
            self.addCleanup(pm.stop)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _sync_sim_host_files(self, sim: SimMachine, sysfs_dir: Path, mods_file: Path) -> None:
        import shutil as _sh
        if sysfs_dir.exists():
            _sh.rmtree(sysfs_dir)
        sysfs_dir.mkdir(parents=True, exist_ok=True)
        for bdf, c in sorted(sim.cards.items()):
            d = sysfs_dir / bdf
            d.mkdir(parents=True, exist_ok=True)
            (d / "vendor").write_text("0x10de\n", encoding="ascii")
            (d / "device").write_text(f"0x{int(c['pci_device']):04x}\n", encoding="ascii")
            (d / "subsystem_vendor").write_text("0x10de\n", encoding="ascii")
            (d / "subsystem_device").write_text(f"0x{int(c['subsys_device']):04x}\n", encoding="ascii")
        if sim.host.get("driverless"):
            mods_file.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
        else:
            mods_file.write_text("nvidia 100 0 - Live 0x0\next4 100 0 - Live 0x0\n", encoding="ascii")

    def _make_inproc_tui_runner(self, *, tty_queue: list[str], seen_cmds: list[list[str]]):
        import cimp_10g as c10_mod
        from ten_gb import burn as BU10

        def _runner(argv, **kw):
            cmd = list(argv)
            seen_cmds.append(cmd)
            script = Path(cmd[2]).name if len(cmd) >= 3 else ""
            sub_args = cmd[3:] if len(cmd) >= 3 else []
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            reply = tty_queue.pop(0) if tty_queue else ""
            fake_in = _FakeTtyStdin(reply + ("\n" if reply and not reply.endswith("\n") else ""))
            rc = 1
            with mock.patch.object(sys, "stdin", fake_in), \
                 mock.patch.object(BU10.time, "sleep", lambda _s: None), \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(err_buf):
                try:
                    if script == "cimp_10g.py":
                        rc = int(c10_mod.main(sub_args) or 0)
                    elif script == "cimp_diag.py":
                        rc = int(cimp_diag.main(sub_args) or 0)
                    else:
                        raise AssertionError(f"Unexpected tool script in E2E runner: {cmd}")
                except SystemExit as exc:
                    rc = int(exc.code) if isinstance(exc.code, int) else (0 if exc.code is None else 1)
                except Exception as exc:
                    err_buf.write(f"{type(exc).__name__}: {exc}\n")
                    rc = 1
            return subprocess.CompletedProcess(cmd, rc, stdout=out_buf.getvalue(), stderr=err_buf.getvalue())

        return _runner

    def _run_tui_docs_e2e(self, *, ecc_locked: bool) -> None:
        tag = "ecc_locked" if ecc_locked else "clean"
        cfg_dir = self.root / f"cfg_{tag}"
        ten_gb_dir = cfg_dir / "ten-gb"
        ten_gb_dir.mkdir(parents=True)
        rom_path = ten_gb_dir / "92.00.90.00.08.rom"
        _make_valid_pcir_rom(rom_path, 0x20F1)

        ws = FleetWorkspace.open(ten_gb_dir)
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        sysfs_dir = self.root / f"sysfs_{tag}"
        mods_file = self.root / f"modules_{tag}"
        tty_queue: list[str] = []
        seen_cmds: list[list[str]] = []
        runner = self._make_inproc_tui_runner(tty_queue=tty_queue, seen_cmds=seen_cmds)

        with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir)}, clear=False), \
             sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            if ecc_locked:
                # Plant (1,1) b29 ECC lock on rows 6/7 + N/A remapped rows (real ECC-locked die behavior)
                c_obj = sim.get_card(bdf)
                for r_idx in (6, 7):
                    c_obj["rows_512"][r_idx] = int(c_obj["rows_512"][r_idx]) | (1 << 28) | (1 << 29)
                c_obj["faults"]["vram_fault"] = "remapped_na"
                sim.save()
                sim.reboot(cold=True)

            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st = ui10.TenGBUIState(
                eff={"diag_min_pcie_gen": 1, "diag_min_pcie_width": 1},
                state_dir=str(ws.root),
                target_mode="local",
                sysfs_root=sysfs_dir,
                modules_path=mods_file,
                runner=runner,
            )
            self.assertTrue(st.refresh_state())
            # R20-7: ROM auto-discovered from ~/.config/cimp/ten-gb/
            self.assertEqual(st.rom_path, str(rom_path.resolve()))
            self.assertTrue(st._rom_auto_discovered)

            # Stage 1 [I]: Initial driverless intake
            st.stage = 1
            self.assertEqual(st.action_intake(), 0)
            row = st.selected_row()
            assert row is not None
            ecid = row["ecid"]
            self.assertEqual(row["dsov"], 1)
            self.assertEqual(row["ws"]["verified_ecc_locked_11"], ecc_locked)

            # Stage 2: [O] open-plm -> [D] RIR dry-run -> [B] RIR burn
            st.stage = 2
            tty_queue.append("OPENPLM")
            self.assertEqual(st.action_rir_open_plm(None), 0)
            self.assertEqual(st.action_rir_burn(None, execute=False), 0)
            tty_queue.append(f"BURN RIR {bdf}")
            self.assertEqual(st.action_rir_burn(None, execute=True), 0)

            # R20-2: While RIR gate is pending, NEXT guidance says Stage 1 [I] (never Stage 4 [V]), and [V] refuses cleanly
            nxt_rir, _ = ui10._next_guidance(st)
            self.assertIn("Stage 1 [I]", nxt_rir)
            self.assertNotIn("Stage 4 [V]", nxt_rir)
            self.assertEqual(st.action_verify_cold(), 1)
            self.assertIn("RIR", st.status_msg)
            self.assertIn("Stage 1 [I]", st.status_msg)

            # Cold cycle + Stage 1 [I] Intake (as documented) clears RIR gate and latches DSOV=0
            sim.reboot(cold=True)
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st.refresh_state()
            st.stage = 1
            self.assertEqual(st.action_intake(), 0)
            row = st.selected_row()
            assert row is not None
            self.assertEqual(row["dsov"], 0)
            self.assertIsNone(row["ws"]["pending_cold_verify"])

            # Stage 3 [1]: Pass 1 plan -> Stage 4 [D] dry-run -> [B] burn
            st.stage = 3
            self.assertEqual(st.action_plan(1), 0)
            self.assertIsNotNone(st.active_plan)
            st.stage = 4
            self.assertEqual(st.action_burn(None, execute=False), 0)
            tty_queue.append(f"BURN 10G {ecid}")
            self.assertEqual(st.action_burn(None, execute=True), 0)

            # Cold cycle -> Stage 4 [V] VerifyCold (R20-8: stage becomes PASS1_VERIFIED_NEEDS_FLASH)
            sim.reboot(cold=True)
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st.refresh_state()
            self.assertEqual(st.action_verify_cold(), 0)
            self.assertEqual(ws.load_card(ecid)["stage"], "PASS1_VERIFIED_NEEDS_FLASH")

            # Stage 5: [P] Preflight -> [D] DryFlash -> [F] Flash
            st.stage = 5
            self.assertEqual(st.action_a100_preflight(), 0)
            self.assertEqual(st.action_a100_flash(None, execute=False), 0)
            tty_queue.append(f"FLASH A100-40G {bdf}")
            self.assertEqual(st.action_a100_flash(None, execute=True), 0)
            self.assertIn("Stage 1 [I] Intake", st.status_msg)

            # R20-6: Same-boot InfoROM [K] MUST refuse before cold cycle
            tty_queue.append(f"INFOROM {bdf}")
            self.assertNotEqual(st.action_a100_inforom(None, execute=True), 0)

            # Cold cycle onto A100 VBIOS -> R20-1 NEXT guidance warns to run Stage 1 [I] Intake before Pass 2
            sim.reboot(cold=True)
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st.refresh_state()
            st.stage = 3
            nxt_stale, _ = ui10._next_guidance(st)
            self.assertIn("STALE INTAKE", nxt_stale)
            self.assertIn("Stage 1 [I]", nxt_stale)

            # Stage 1 [I] fresh intake on booted A100 VBIOS (0x20F1, subsys 0x145F, GFW 0x3FF)
            st.stage = 1
            self.assertEqual(st.action_intake(), 0)

            # Stage 5 [I]/[K]: InfoROM EEN OFF (IMG sync) after cold cycle
            st.stage = 5
            st.inforom_enable_ecc = False
            self.assertEqual(st.action_a100_inforom(None, execute=False), 0)
            tty_queue.append(f"INFOROM {bdf}")
            self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
            self.assertIn("InfoROM updated (flashed)", st.status_msg)

            # Pass 2: Stage 3 [2] -> Stage 4 [D] -> [B] -> cold cycle -> [V]
            st.stage = 3
            self.assertEqual(st.action_plan(2), 0)
            if ecc_locked:
                # ECC-locked die skips ecc + row_remap and plans fp64 only (2 bits)
                self.assertEqual(st.active_plan["col_pending"], 2)
            else:
                self.assertEqual(st.active_plan["col_pending"], 6)
            st.stage = 4
            self.assertEqual(st.action_burn(None, execute=False), 0)
            tty_queue.append(f"BURN 10G {ecid}")
            self.assertEqual(st.action_burn(None, execute=True), 0)

            sim.reboot(cold=True)
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st.refresh_state()
            self.assertEqual(st.action_verify_cold(), 0)

            # Stage 5 Pass-2 InfoROM: clean die enables EEN ON and cold-cycles; ECC-locked die skips EEN ON
            st.stage = 5
            if not ecc_locked:
                st.inforom_enable_ecc = True
                self.assertEqual(st.action_a100_inforom(None, execute=False), 0)
                tty_queue.append(f"INFOROM {bdf}")
                self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
                self.assertIn("InfoROM updated (flashed)", st.status_msg)
                sim.reboot(cold=True)
                self._sync_sim_host_files(sim, sysfs_dir, mods_file)

            # Load nvidia driver -> Stage 6 [U] Qualify
            sim.host["driverless"] = False
            sim.host["loaded_gpu_modules"] = ["nvidia"]
            sim.save()
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st.refresh_state()
            st.stage = 6
            seen_cmds.clear()
            rc_q = st.action_diag("qualify")
            self.assertEqual(rc_q, 0, f"Qualify failed for {tag}: {st.status_msg}\n" + "\n".join(st.output_lines))
            diag_cmd = next(c for c in seen_cmds if "cimp_diag.py" in " ".join(c))
            if ecc_locked:
                self.assertIn("--allow-ecc-disabled", diag_cmd)
                self.assertIn("[AUTO-ECC]", "\n".join(st.output_lines))
            else:
                self.assertNotIn("--allow-ecc-disabled", diag_cmd)

            # R20-8: Card reaches QUALIFIED_READY with qualified_pass=True
            rec_final = ws.load_card(ecid)
            self.assertTrue(rec_final["qualified_pass"])
            self.assertEqual(rec_final["stage"], "QUALIFIED_READY")

    def test_tui_e2e_docs_flow_clean_die(self) -> None:
        self._run_tui_docs_e2e(ecc_locked=False)

    def test_tui_e2e_docs_flow_ecc_locked_die(self) -> None:
        self._run_tui_docs_e2e(ecc_locked=True)

    def test_stage3_disable_only_toggle_builds_and_arms_plan(self) -> None:
        ws = FleetWorkspace.open(self.root / "ws_disonly")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        sysfs_dir = self.root / "sysfs_dis"
        mods_file = self.root / "mods_dis"
        tty_queue: list[str] = []
        seen_cmds: list[list[str]] = []
        runner = self._make_inproc_tui_runner(tty_queue=tty_queue, seen_cmds=seen_cmds)

        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            # Unlock DSOV=0 so we can plan
            c_obj = sim.get_card(bdf)
            c_obj["latched_regs"][f"0x{0x021244:06X}"] = 0
            sim.save()
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)

            snap = IN.intake_card_driverless(bdf, ws)
            ecid = snap["ecid"]
            # Exclude an active GPC so --disable-only produces a real disable-only plan
            ws.set_manual_exclusions(ecid, exclude_gpcs=[0])

            st = ui10.TenGBUIState(
                state_dir=str(ws.root),
                target_mode="local",
                sysfs_root=sysfs_dir,
                modules_path=mods_file,
                runner=runner,
            )
            st.refresh_state()
            st.stage = 3
            st.toggle_plan_option("opt_disable_only", "Disable-Only")
            st.opt_nvlink = True
            st.opt_mig = True
            st.opt_media = True
            st.opt_48g = True
            self.assertEqual(st.action_plan(1), 0, "\n".join(st.output_lines))
            plan_cmd = seen_cmds[-1]
            self.assertIn("--disable-only", plan_cmd)
            self.assertNotIn("--pass", plan_cmd)
            self.assertNotIn("--48g", plan_cmd)
            self.assertNotIn("--nvlink", plan_cmd)
            self.assertNotIn("--mig", plan_cmd)
            self.assertNotIn("--nvdec", plan_cmd)
            self.assertIn("DISABLE-ONLY", st.output_title)
            self.assertIsNotNone(st.active_plan)
            self.assertTrue(st.active_plan["disable_only"])
            self.assertEqual(st.active_plan["plan_kind"], "disable_only")
            self.assertIn("Disable-Only", st.status_msg)

            # Verify Stage 4 draw shows "Disable-Only", not "Pass 1"
            st.stage = 4
            scr = _FakeScreen(32, 120)
            import collections as _coll
            col = _coll.defaultdict(int)
            ui10._draw_10g_ui(scr, st, col)
            rendered = scr.full_text()
            self.assertIn("Plan:    Disable-Only", rendered)
            self.assertNotIn("Plan:    Pass 1", rendered)

    def test_stage6_auto_allow_ecc_disabled_fails_closed(self) -> None:
        sysfs_dir = _make_fake_sysfs(self.root / "sysfs_ecc", [("0000:01:00.0", "0x10de", "0x20f1")])
        mods_file = self.root / "mods_ecc"
        mods_file.write_text("nvidia 100 0 - Live 0x0\n", encoding="ascii")

        def _ecid_words(lot0: int) -> tuple[str, dict[str, str]]:
            w = {"vendor": 1, "fab": 2, "lot0": lot0, "lot1": 0, "wafer": 3, "x": 4, "y": 5}
            from ten_gb.bar0 import decode_ecid
            h, _ = decode_ecid(w)
            return h, {k: f"0x{v:08X}" for k, v in w.items()}

        def _run_case(name: str, *, ecid: str, snap_payload: dict | None, card_flag: bool, hold: bool = False) -> list[str]:
            ws = FleetWorkspace.open(self.root / f"ws_{name}")
            rec = ws.load_card(ecid)
            rec["ecid"] = ecid
            rec["last_bdf"] = "0000:01:00.0"
            rec["sku_id"] = 0x20F1
            rec["dsov"] = 0
            rec["ecc_locked_11"] = card_flag
            if snap_payload is not None:
                sp = ws.card_dir(ecid) / "intake.json"
                sp.parent.mkdir(parents=True, exist_ok=True)
                sp.write_text(json.dumps(snap_payload), encoding="utf-8")
                rec["latest_intake"] = str(sp)
            ws.save_card(ecid, rec)
            if hold:
                ST.set_global_partial_hold(ecid, {"kind": "ff"})
            seen: list[list[str]] = []
            st = ui10.TenGBUIState(
                state_dir=str(ws.root),
                target_mode="local",
                sysfs_root=sysfs_dir,
                modules_path=mods_file,
                runner=lambda cmd, **kw: (seen.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, "OK\n", ""))[1],
            )
            st.refresh_state()
            self.assertEqual(st.action_diag("qualify"), 0)
            if hold:
                ST.clear_global_partial_hold(ecid)
            return seen[-1]

        def _rows(r6: int, r7: int, die8: int = 0x12345678) -> list[str]:
            arr = ["0x00000000"] * 512
            arr[6] = f"0x{r6:08X}"
            arr[7] = f"0x{r7:08X}"
            arr[8] = f"0x{die8:08X}"
            return arr

        # 1. Valid verified (1,1) ECC lock -> passes --allow-ecc-disabled
        e_ok, w_ok = _ecid_words(0x101)
        cmd_ok = _run_case("ok", ecid=e_ok, snap_payload={"mode": "driverless", "ecid": e_ok, "ecid_words": w_ok, "rows_512": _rows(1 << 29, 0)}, card_flag=True)
        self.assertIn("--allow-ecc-disabled", cmd_ok)

        # 2. Forged card.json ecc_locked_11=True with NO intake rows -> REFUSES auto flag
        e_ns, _ = _ecid_words(0x102)
        cmd_no_snap = _run_case("nosnap", ecid=e_ns, snap_payload=None, card_flag=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_no_snap)

        # 3. Clean die (b29=0) even if card_flag=True -> REFUSES auto flag
        e_cl, w_cl = _ecid_words(0x103)
        cmd_clean = _run_case("clean", ecid=e_cl, snap_payload={"mode": "driverless", "ecid": e_cl, "ecid_words": w_cl, "rows_512": _rows(0, 0)}, card_flag=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_clean)

        # 4. Corrupt 0xFFFFFFFF row 6 -> REFUSES auto flag
        e_ff, w_ff = _ecid_words(0x104)
        cmd_ff = _run_case("ff", ecid=e_ff, snap_payload={"mode": "driverless", "ecid": e_ff, "ecid_words": w_ff, "rows_512": _rows(0xFFFFFFFF, 0)}, card_flag=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_ff)

        # 5. Mismatched ECID words inside intake -> REFUSES auto flag
        e_mm, _ = _ecid_words(0x105)
        _, w_other = _ecid_words(0x999)
        cmd_ecid = _run_case("mism", ecid=e_mm, snap_payload={"mode": "driverless", "ecid": e_mm, "ecid_words": w_other, "rows_512": _rows(1 << 29, 0)}, card_flag=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_ecid)

        # 6. Non-driverless (live_peek) intake -> REFUSES auto flag
        e_lp, w_lp = _ecid_words(0x106)
        cmd_lp = _run_case("livepeek", ecid=e_lp, snap_payload={"mode": "gpcprobe_live", "ecid": e_lp, "ecid_words": w_lp, "rows_512": _rows(1 << 29, 0)}, card_flag=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_lp)

        # 7. Active hold -> REFUSES auto flag
        e_hd, w_hd = _ecid_words(0x107)
        cmd_hold = _run_case("hold", ecid=e_hd, snap_payload={"mode": "driverless", "ecid": e_hd, "ecid_words": w_hd, "rows_512": _rows(1 << 29, 0)}, card_flag=True, hold=True)
        self.assertNotIn("--allow-ecc-disabled", cmd_hold)

    def test_remote_bench_manual_power_cold_cycle_names_bench_host(self) -> None:
        st = ui10.TenGBUIState(
            eff={"bench_host": "192.0.2.77", "bench_user": "benchop", "power": "manual"},
            target_mode="bench",
        )
        st.last_refresh_ok = True
        st.global_blockers = []
        st.rows = []
        st.session_intaked_bdfs.add("0000:01:00.0")
        rc = st.action_cold_cycle(None)
        self.assertEqual(rc, 0)
        body = "\n".join(st.output_lines)
        self.assertIn("192.0.2.77", st.output_title)
        self.assertIn("DO NOT power off THIS controller machine", body)
        self.assertIn("ssh benchop@192.0.2.77 sudo poweroff", body)
        self.assertNotIn("Running locally", body)
        self.assertTrue(st._cold_cycle_needs_reintake)
        self.assertEqual(st.session_intaked_bdfs, set())

    def test_stage4_verify_cold_prefers_gate_details_plan_path(self) -> None:
        ws = FleetWorkspace.open(self.root / "ws_vpath")
        ecid = "ECID-VPATH"
        rec = ws.load_card(ecid)
        rec["ecid"] = ecid
        rec["last_bdf"] = "0000:01:00.0"
        rec["sku_id"] = 0x20F1
        rec["dsov"] = 0
        other_plan = self.root / "other_newer_plan.json"
        other_plan.write_text(json.dumps({"pass_kind": "pass2_columns", "ff": {"records": []}, "column": {"pending_count": 0}}), encoding="utf-8")
        rec["latest_plan"] = str(other_plan)
        ws.save_card(ecid, rec)

        gate_plan = str(self.root / "exact_burned_plan.json")
        ST.set_pending_cold_verify(
            ecid,
            {
                "kind": "ff_and_column",
                "boot_id": "prior-boot",
                "details": {"plan_path": gate_plan, "bdf": "0000:01:00.0"},
            },
        )
        sysfs_dir = _make_fake_sysfs(self.root / "sysfs_vp", [("0000:01:00.0", "0x10de", "0x20f1")])
        mods_file = self.root / "mods_vp"
        mods_file.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")
        seen: list[list[str]] = []
        st = ui10.TenGBUIState(
            state_dir=str(ws.root),
            target_mode="local",
            sysfs_root=sysfs_dir,
            modules_path=mods_file,
            runner=lambda cmd, **kw: (seen.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, "PASS\n", ""))[1],
        )
        st.refresh_state()
        st.active_plan = {"ecid": ecid, "path": str(other_plan)}
        self.assertEqual(st.action_verify_cold(), 0)
        v_cmd = seen[-1]
        self.assertEqual(v_cmd[v_cmd.index("--plan") + 1], gate_plan)

    def test_tui_inforom_honest_status_and_help_and_recovery_doc_accuracy(self) -> None:
        # R20-9: TUI distinguishes flashed=False (already up to date) vs flashed=True
        ws = FleetWorkspace.open(self.root / "ws_if_msg")
        ecid = "ECID-IFMSG"
        rec = ws.load_card(ecid)
        rec["ecid"] = ecid
        rec["last_bdf"] = "0000:01:00.0"
        rec["sku_id"] = 0x20F1
        rec["dsov"] = 0
        ws.save_card(ecid, rec)
        sysfs_dir = _make_fake_sysfs(self.root / "sysfs_ifm", [("0000:01:00.0", "0x10de", "0x20f1")])
        mods_file = self.root / "mods_ifm"
        mods_file.write_text("ext4 100 0 - Live 0x0\n", encoding="ascii")

        def _noop_runner(cmd, **kw):
            r = ws.load_card(ecid)
            r["last_inforom"] = {"utc": "2026-12-23T00:00:01Z", "flashed": False, "changed": False, "verified": True}
            ws.save_card(ecid, r)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        st = ui10.TenGBUIState(
            state_dir=str(ws.root),
            target_mode="local",
            sysfs_root=sysfs_dir,
            modules_path=mods_file,
            runner=_noop_runner,
        )
        st.refresh_state()
        self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
        self.assertIn("already up to date", st.status_msg.lower())
        self.assertNotIn("InfoROM updated", st.status_msg)

        # R20-12: DryFlash help text accurate (no false NV_PROM backup check claim) and RECOVERY.md multi-GPU text accurate
        dry_help = dict(ui10.HELP_10G[5])["[D] DryFlash"]
        self.assertNotIn("NV_PROM backup check", dry_help)
        self.assertIn("no ROM write", dry_help)

        rec_md = (REPO / "docs" / "walkthrough" / "RECOVERY.md").read_text(encoding="utf-8")
        self.assertIn("resolves the adapter index automatically from `--bdf`", rec_md)
        self.assertNotIn("or `--index <N>` for `a100 inforom`", rec_md)

    def test_stage5_finished_card_default_k_keeps_ecc_on_and_explicit_disable_clears_it(self) -> None:
        ws = FleetWorkspace.open(self.root / "ws_r21_ecc")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        sysfs_dir = self.root / "sysfs_r21"
        mods_file = self.root / "mods_r21"
        tty_queue: list[str] = []
        seen_cmds: list[list[str]] = []
        runner = self._make_inproc_tui_runner(tty_queue=tty_queue, seen_cmds=seen_cmds)
        rom_path = self.root / "92.00.90.00.08.rom"
        _make_valid_pcir_rom(rom_path, 0x20F1)

        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            # Fast-forward to a finished A100 40GB card with ECC fused ON and InfoROM EEN ON
            from ten_gb import burn as BU10, ff_plan as FP10, rir as RIR10
            IN.intake_card_driverless(bdf, ws)
            RIR10.execute_rir_open(bdf, ws, yes_burn=True, auto_open_plm=True)
            sim.reboot(cold=True)
            s1 = IN.intake_card_driverless(bdf, ws)
            p1 = BU10.create_combined_plan(s1, ws, ff_opts=FP10.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
            with mock.patch.object(BU10.time, "sleep", lambda _s: None):
                BU10.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True)
            sim.reboot(cold=True)
            BU10.verify_cold_boot(bdf, Path(p1["plan_path"]), ws)
            AV.flash_a100_vbios(bdf, "a100-40g", rom_path, ws, yes_flash=True, interactive_tty=False)
            sim.reboot(cold=True)
            s2 = IN.intake_card_driverless(bdf, ws)
            # First Pass-1 IMG sync (EEN not ON) works with default [K] and standard INFOROM confirmation
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st_p1 = ui10.TenGBUIState(
                state_dir=str(ws.root), target_mode="local", sysfs_root=sysfs_dir, modules_path=mods_file, runner=runner,
            )
            st_p1.refresh_state()
            tty_queue.append(f"INFOROM {bdf}")
            self.assertEqual(st_p1.action_a100_inforom(None, execute=True), 0)

            p2 = BU10.create_combined_plan(
                s2, ws, ff_opts=FP10.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            with mock.patch.object(BU10.time, "sleep", lambda _s: None):
                BU10.execute_combined_burn(bdf, Path(p2["plan_path"]), ws, yes_burn=True)
            sim.reboot(cold=True)
            BU10.verify_cold_boot(bdf, Path(p2["plan_path"]), ws)
            IF.provision_inforom(bdf, ws.root / "backups" / "ifr_on", enable_ecc=True, dry_run=False, match_adapter_ids=True, ws=ws)
            sim.reboot(cold=True)
            self.assertTrue(sim._card_ecc_enabled_live(sim.get_card(bdf)))

            # Restart TUI fresh (default inforom_enable_ecc=False, inforom_disable_ecc=False)
            self._sync_sim_host_files(sim, sysfs_dir, mods_file)
            st = ui10.TenGBUIState(
                state_dir=str(ws.root), target_mode="local", sysfs_root=sysfs_dir, modules_path=mods_file, runner=runner,
            )
            st.refresh_state()
            st.stage = 5

            # Stage 5 screen warns that card EEN is ON now
            import collections as _coll
            scr = _FakeScreen(32, 120)
            ui10._draw_10g_ui(scr, st, _coll.defaultdict(int))
            self.assertIn("ECC is ON now", scr.full_text())

            # Stage 5 [I] dry-run explicitly warns "ECC is ON now, this will turn it OFF"
            self.assertEqual(st.action_a100_inforom(None, execute=False), 0)
            self.assertIn("ECC is ON now, this will turn it OFF", "\n".join(st.output_lines))
            self.assertIn("ECC is ON now, this will turn it OFF", st.status_msg)

            # Default Stage 5 [K] (--no-ecc) MUST REFUSE and keep ECC ON!
            tty_queue.append(f"INFOROM {bdf}")
            self.assertNotEqual(st.action_a100_inforom(None, execute=True), 0)
            sim.reboot(cold=True)
            self.assertTrue(sim._card_ecc_enabled_live(sim.get_card(bdf)))

            # Explicit cycle [E]: OFF -> ON -> DISABLE (--disable-ecc)
            self.assertEqual(st.cycle_inforom_ecc_mode(), "enable")
            self.assertEqual(st.cycle_inforom_ecc_mode(), "disable")
            scr2 = _FakeScreen(32, 120)
            ui10._draw_10g_ui(scr2, st, _coll.defaultdict(int))
            self.assertIn("ECC is ON now, this will turn it OFF", scr2.full_text())

            # Typing ordinary INFOROM <BDF> is refused for --disable-ecc; ECC stays ON
            tty_queue.append(f"INFOROM {bdf}")
            self.assertNotEqual(st.action_a100_inforom(None, execute=True), 0)
            self.assertTrue(sim._card_ecc_enabled_live(sim.get_card(bdf)))

            # Typing explicit `DISABLE ECC <BDF>` clears EEN OFF
            tty_queue.append(f"DISABLE ECC {bdf}")
            self.assertEqual(st.action_a100_inforom(None, execute=True), 0)
            self.assertIn("InfoROM updated (flashed)", st.status_msg)
            sim.reboot(cold=True)
            self.assertFalse(sim._card_ecc_enabled_live(sim.get_card(bdf)))

if __name__ == "__main__":
    unittest.main()
