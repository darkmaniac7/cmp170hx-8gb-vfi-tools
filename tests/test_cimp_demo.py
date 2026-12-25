"""Tests for offline isolated `cimp demo` (SIMULATED EXAMPLE TUI + Observer)."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)

import fcntl
import http.client
import json
import os
import pty
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CIMP_DIR = REPO / "tools" / "cimp"
if str(CIMP_DIR) not in sys.path:
    sys.path.insert(0, str(CIMP_DIR))

import cimp as cimp_mod  # noqa: E402
import cimp_demo  # noqa: E402


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[=>]")


def _strip_ansi(raw: str) -> str:
    return _ANSI_RE.sub("", raw)


class TestDemoIsolation(unittest.TestCase):
    """Prove isolation at socket, file-open, subprocess, PATH, and real-profile layers."""

    def test_guard_blocks_network_hardware_subprocesses_and_real_profiles(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cimp-real-cfg-") as real_td:
            real_cfg_dir = Path(real_td) / "real-cimp"
            real_cfg_dir.mkdir(mode=0o700)
            real_cfg = real_cfg_dir / "config.json"
            real_cfg.write_text('{"version": 1, "profiles": {"prod": {"bench_host": "192.0.2.99"}}}\n', encoding="utf-8")
            orig_mtime = real_cfg.stat().st_mtime_ns
            orig_cimp_cfg = os.environ.get("CIMP_CONFIG")
            os.environ["CIMP_CONFIG"] = str(real_cfg)
            tmp_seen: Path | None = None
            try:
                with cimp_demo.DemoIsolationGuard() as guard:
                    tmp_seen = guard.tmp_root
                    self.assertIsNotNone(tmp_seen)
                    self.assertTrue(tmp_seen.is_dir())
                    self.assertEqual(os.environ.get("CIMP_TELEMETRY"), "0")
                    self.assertEqual(os.environ.get("DO_NOT_TRACK"), "1")
                    self.assertNotEqual(os.environ.get("CIMP_CONFIG"), str(real_cfg))

                    # 1. Non-loopback TCP (SSH / external telemetry / urllib) blocked
                    for target in (("192.0.2.42", 22), ("1.1.1.1", 443), ("cmp.wiki", 443)):
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        try:
                            with self.assertRaises(PermissionError):
                                s.connect(target)
                        finally:
                            s.close()
                    import urllib.request
                    with self.assertRaises((PermissionError, OSError)):
                        urllib.request.urlopen("https://cmp.wiki/api/cimp-telemetry", timeout=2)
                    import cimp_telemetry as ct
                    self.assertFalse(ct.telemetry_enabled(cimp_mod))

                    # 2. UDP / broadcast (WoL ports 7/9, IPMI 623) blocked
                    for target in (("255.255.255.255", 9), ("192.0.2.255", 7), ("192.0.2.99", 623)):
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        try:
                            with self.assertRaises(PermissionError):
                                s.sendto(b"\xff" * 6, target)
                        finally:
                            s.close()

                    # 3. Hardware device paths, /var/lib/cimp, /run/lock/vfi-burn*, and real config blocked
                    for bad_path in (
                        "/dev/mem",
                        "/dev/ttyACM0",
                        "/dev/ttyUSB0",
                        "/dev/serial/by-id/usb-test-pico",
                        "/dev/ipmi0",
                        "/dev/nvidia0",
                        "/sys/bus/pci/devices/0000:01:00.0/config",
                        "/var/lib/cimp/vbios_flash/test.json",
                        "/run/lock/vfi-burn.lock",
                        str(real_cfg),
                    ):
                        with self.assertRaises(PermissionError, msg=f"expected block on {bad_path}"):
                            open(bad_path, "rb")
                        with self.assertRaises(PermissionError, msg=f"expected os.open block on {bad_path}"):
                            os.open(bad_path, os.O_RDONLY)

                    # 4. Forbidden subprocesses blocked even by full path
                    for cmd in (
                        ["ssh", "root@192.0.2.42", "true"],
                        ["/usr/bin/ssh", "root@192.0.2.42", "true"],
                        ["/usr/sbin/ipmitool", "chassis", "status"],
                        ["wakeonlan", "00:00:5e:00:53:42"],
                        ["curl", "https://cmp.wiki/api/cimp-telemetry"],
                        ["nvflash", "--list"],
                    ):
                        with self.assertRaises(PermissionError, msg=f"expected Popen block on {cmd}"):
                            subprocess.Popen(cmd)

                    # 5. Blocked-bin PATH shims exist and are executable 0700
                    blocked_bin = tmp_seen / "blocked-bin"
                    for tool in ("ssh", "ipmitool", "wakeonlan", "curl", "nvflash", "nvidia-smi"):
                        shim = blocked_bin / tool
                        self.assertTrue(shim.is_file(), f"missing shim {tool}")
                        self.assertEqual(shim.stat().st_mode & 0o777, 0o700)
            finally:
                if orig_cimp_cfg is None:
                    os.environ.pop("CIMP_CONFIG", None)
                else:
                    os.environ["CIMP_CONFIG"] = orig_cimp_cfg

            # 6. Ephemeral temp dir removed on exit; real config untouched
            self.assertIsNotNone(tmp_seen)
            self.assertFalse(tmp_seen.exists(), "demo temp workspace leaked after exit")
            self.assertEqual(real_cfg.stat().st_mtime_ns, orig_mtime)


class TestDemoReplayAndObserver(unittest.TestCase):
    """Verify full replay progression, hygiene (no serials/UUIDs/ECIDs), Observer HTTP, and PTY TUI."""

    def test_all_scenes_hygiene_and_observer_http(self) -> None:
        with cimp_demo.DemoIsolationGuard() as guard:
            assert guard.tmp_root is not None
            ctrl = cimp_demo.DemoReplayController(guard.tmp_root, cimp_mod, start_scene="intake")
            srv, _th, _url = cimp_demo.start_demo_observer(ctrl, port=0)
            try:
                port = srv.server_port
                # Verify HTML contains SIMULATED EXAMPLE banner element
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/")
                resp = conn.getresponse()
                html_body = resp.read().decode("utf-8", errors="replace")
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertIn('id="demo-banner"', html_body)
                self.assertIn("SIMULATED EXAMPLE", html_body)

                # Verify POST /api/review is refused 403 in demo mode
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/review",
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://127.0.0.1:{port}",
                        "X-Observer-Action": "review",
                    },
                )
                resp_post = conn.getresponse()
                post_body = resp_post.read().decode("utf-8", errors="replace")
                conn.close()
                self.assertEqual(resp_post.status, 403)
                self.assertIn("SIMULATED EXAMPLE", post_body)

                seen_states = {}
                all_payload_texts = []
                for idx, sc in enumerate(cimp_demo.DEMO_SCENES):
                    ctrl.apply_scene(idx)
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/api/state")
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8")
                    conn.close()
                    self.assertEqual(resp.status, 200)
                    state = json.loads(raw)
                    self.assertTrue(state.get("demo_mode"))
                    self.assertIn("SIMULATED EXAMPLE", state.get("demo_banner", ""))
                    self.assertEqual(state["demo_scene"]["id"], sc["id"])
                    seen_states[sc["id"]] = state
                    all_payload_texts.append(raw)

                    for fp in guard.tmp_root.rglob("*"):
                        if fp.is_file() and fp.parent.name != "blocked-bin":
                            all_payload_texts.append(fp.read_text(encoding="utf-8", errors="replace"))

                # Verify real end-to-end stage progression
                self.assertEqual(seen_states["intake"]["bench"]["pci_did"], "0x20c2")
                self.assertEqual(seen_states["hunt"]["pipeline"]["current_stage"], 4)
                self.assertGreaterEqual(len(seen_states["hunt"]["hunt"]["shots"]), 4)
                self.assertEqual(seen_states["hold"]["hunt"]["kpis"]["holds"], 1)
                self.assertEqual(seen_states["burn"]["burn"]["burn_run"]["rc"], 0)
                self.assertEqual(seen_states["burn"]["burn"]["burn_run"]["events_count"], 17)
                self.assertEqual(seen_states["burn"]["burn"]["plan"]["burned_ops"], 15)
                ver = seen_states["verify"]
                self.assertEqual(ver["pipeline"]["current_stage"], 7)
                self.assertTrue(ver["pipeline"]["cold_verified"])
                self.assertEqual(ver["verification"]["hbm"]["verdict"], "CLEAN")
                self.assertEqual(ver["bench"]["pci_did"], "0x20c2")
                self.assertEqual(ver["burn"]["snapshot"]["gpc_active"], 8)
                self.assertEqual(ver["burn"]["snapshot"]["fbp_active"], 10)
                self.assertEqual(ver["hunt"]["win"]["v_mv"], 375)
                self.assertEqual(ver["verification"]["hbm"]["ifttt"]["code"], "VERIFIED_CLEAN_80GB")
                self.assertEqual(ver["verification"]["hbm"]["iterations_seen"], 500)
                self.assertIn("CLEAN", [p["code"] for p in ver["bench"]["safety_pills"]])

                # Hygiene: zero serials, UUIDs, RFC 1918 LAN IPs, or em/en dashes
                blob = "\n".join(all_payload_texts)
                self.assertNotRegex(blob, r"\b132\d{10}\b", "found NVIDIA serial in demo recording")
                self.assertNotRegex(blob, r"GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", "found GPU UUID in demo recording")
                self.assertNotRegex(blob, r"\b192\.168\.\d+\.\d+\b", "found RFC 1918 192.168 IP in demo recording")
                self.assertNotRegex(blob, r"\b10\.\d+\.\d+\.\d+\b", "found RFC 1918 10.x IP in demo recording")
                self.assertNotIn("\u2014", blob)
                self.assertNotIn("\u2013", blob)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_pty_tui_shows_demo_replay_on_every_screen_at_120x40_and_80x24(self) -> None:
        for cols, rows in ((120, 40), (80, 24)):
            master_fd, slave_fd = pty.openpty()
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            env = dict(os.environ, TERM="xterm-256color")
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "tools" / "cimp" / "cimp.py"), "demo", "--no-observer"],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
            )
            os.close(slave_fd)

            def _read_some(wait_s: float = 0.6) -> str:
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
                initial = _read_some(2.5)
                self.assertIn("SIMULATED EXAMPLE", initial, f"missing SIMULATED EXAMPLE on initial {cols}x{rows} screen")

                # Step through all remaining scenes + inspect stages 1..7 + blocked keys + help overlay
                transcript = [initial]
                for key in (b"n", b"n", b"n", b"n", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"t", b"b", b"?", b"q", b"q"):
                    os.write(master_fd, key)
                    transcript.append(_read_some(0.45))
                joined = "\n".join(transcript)
                self.assertIn("SIMULATED EXAMPLE", joined)
                self.assertIn("2/5", joined)
                self.assertIn("3/5", joined)
                self.assertIn("4/5", joined)
                self.assertIn("5/5", joined)
                self.assertIn("disabled", joined.lower())
                self.assertIn("DEMO HELP", joined)
                proc.wait(timeout=8)
                self.assertEqual(proc.returncode, 0, f"demo TUI exited {proc.returncode} at {cols}x{rows}")
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)



    def test_every_scene_and_stage_canvas_is_clean_and_coherent(self) -> None:
        """D1-D7 & O1-O3: every scene x stage x size has SIMULATED EXAMPLE, no error/corrupt/blocked text, whole Stage 7 lines, and accurate Observer metrics."""
        import collections
        import cimp_observer as obs  # noqa: E402
        import cimp_ui as ui  # noqa: E402

        class _FakeScr:
            def __init__(self, rows: int, cols: int) -> None:
                self.rows, self.cols = rows, cols
                self.grid = [[" "] * cols for _ in range(rows)]

            def getmaxyx(self) -> tuple[int, int]:
                return self.rows, self.cols

            def addnstr(self, y: int, x: int, text: str, n: int, _attr: int = 0) -> None:
                if 0 <= y < self.rows and 0 <= x < self.cols:
                    s = str(text)[:max(0, min(n, self.cols - x))]
                    for i, ch in enumerate(s):
                        self.grid[y][x + i] = ch

            def addstr(self, y: int, x: int, text: str, _attr: int = 0) -> None:
                self.addnstr(y, x, text, self.cols - x, _attr)

            def row_text(self, y: int) -> str:
                return "".join(self.grid[y])

            def full_text(self) -> str:
                return "\n".join(self.row_text(y).rstrip() for y in range(self.rows))

        forbidden = (
            "SUSPECT",
            "corrupt",
            "BLOCKED",
            "[FAIL]",
            "unreadable",
            "no run active",
            "DEMO REPLAY",
            "RECORDED RUN",
            "1,602.6",
            "2,455",
        )
        col = collections.defaultdict(int)
        with cimp_demo.DemoIsolationGuard() as guard:
            assert guard.tmp_root is not None
            ctrl = cimp_demo.DemoReplayController(guard.tmp_root, cimp_mod, start_scene="intake")
            st = ui.UIState(
                cimp_mod, cimp_demo.DEMO_PROFILE,
                card_label=cimp_demo.DEMO_CARD,
                snap_path=str(ctrl.pre_snap_path),
                plan_path=str(ctrl.plan_path),
                start_stage=2,
                demo_mode=True,
                demo_controller=ctrl,
            )
            ctrl.ui_state = st
            drawers = {
                1: ui._draw_stage1,
                2: ui._draw_stage2,
                3: ui._draw_stage3,
                4: ui._draw_stage4,
                5: ui._draw_stage5,
                6: ui._draw_stage6_launcher,
                7: ui._draw_stage7,
            }

            for idx, sc in enumerate(cimp_demo.DEMO_SCENES):
                ctrl.apply_scene(idx)
                snap = obs.scan(ctrl.logs_root, "", profile_dir=ctrl.profile_dir, profile_name=cimp_demo.DEMO_PROFILE)
                # Verify Observer KPIs (O1, O2, O3) & real burnstate cleanliness (D1)
                bs_obs = (snap.get("bench") or {}).get("burnstate") or {}
                self.assertFalse(bs_obs.get("corrupt"), f"Scene {sc['id']} burnstate marked corrupt")
                self.assertFalse(bs_obs.get("suspect"), f"Scene {sc['id']} burnstate marked suspect")

                if sc["id"] == "hunt":
                    self.assertEqual(st.watch_snap.get("phase", ("", ""))[0], "SHOOTING")
                    self.assertFalse(st.watch_snap.get("temp_stale"))
                elif sc["id"] == "hold":
                    self.assertIsNone(st.arm_check_ok)
                    self.assertFalse(st.window_consumed)
                    self.assertTrue(st.preburn_ready_for_stage6()[0])
                    self.assertEqual(((snap.get("hunt") or {}).get("win") or {}).get("v_mv"), 375)
                elif sc["id"] == "burn":
                    self.assertTrue(st.preburn_ready_for_stage6()[0])
                    br = (snap.get("burn") or {}).get("burn_run") or {}
                    self.assertEqual(br.get("rc"), 0)
                    self.assertEqual(br.get("events_count"), 17)
                    tl_burn = [t for t in (snap.get("timeline") or []) if t.get("category") == "burn"]
                    self.assertEqual(len(tl_burn), 17)
                elif sc["id"] == "verify":
                    self.assertIsInstance(st.verify_output, list)
                    self.assertGreaterEqual(len(st.verify_output), 5)
                    s_lat = (snap.get("burn") or {}).get("snapshot") or {}
                    self.assertEqual(s_lat.get("gpc_active"), 8)
                    self.assertEqual(s_lat.get("fbp_active"), 10)
                    self.assertEqual(s_lat.get("pci_did"), "0x20c2")
                    self.assertEqual(((snap.get("hunt") or {}).get("win") or {}).get("v_mv"), 375)
                    self.assertEqual(((snap.get("verification") or {}).get("hbm") or {}).get("iterations_seen"), 500)

                for rows, cols in ((40, 120), (24, 80)):
                    for stage_num, draw_fn in drawers.items():
                        st.stage = stage_num
                        scr = _FakeScr(rows, cols)
                        top, bot = ui._draw_header_and_footer(scr, st, col, "[N]Next [P]Prev [1-7]Stage [Q]Quit")
                        draw_fn(scr, st, col, top, bot)
                        self.assertIn("SIMULATED EXAMPLE", scr.row_text(0), f"Scene {sc['id']} Stage {stage_num} ({cols}x{rows}) missing row 0 banner")
                        self.assertIn("SIMULATED EXAMPLE", scr.row_text(2), f"Scene {sc['id']} Stage {stage_num} ({cols}x{rows}) missing row 2 banner")
                        canvas = scr.full_text()
                        for bad in forbidden:
                            self.assertNotIn(bad, canvas, f"Found forbidden token {bad!r} in Scene {sc['id']} Stage {stage_num} ({cols}x{rows})")

                if sc["id"] == "verify":
                    st.stage = 7
                    scr = _FakeScr(40, 120)
                    top, bot = ui._draw_header_and_footer(scr, st, col, "[N]Next [P]Prev [1-7]Stage [Q]Quit")
                    ui._draw_stage7(scr, st, col, top, bot)
                    txt7 = scr.full_text()
                    self.assertIn("SIMULATED EXAMPLE - COLD VERIFY PASS", txt7)
                    self.assertIn("126 / 126", txt7)
                    self.assertIn("10/12 FBPs", txt7)
                    self.assertIn("VERIFIED_CLEAN_80GB", txt7)

            # Progressive shot reveal in Scene 2 (D4)
            ctrl.progressive_hunt = True
            ctrl.apply_scene(cimp_demo.SCENE_BY_ID["hunt"])
            self.assertEqual(ctrl._hunt_visible_shots, 2)
            self.assertTrue(ctrl.step_hunt_shot())
            self.assertEqual(ctrl._hunt_visible_shots, 3)
            self.assertTrue(ctrl.step_hunt_shot())
            self.assertEqual(ctrl._hunt_visible_shots, 4)
            self.assertFalse(ctrl.step_hunt_shot())



    def test_d4_scene2_hunt_stays_active_shooting_across_5s_pty_and_timezones(self) -> None:
        """D4: ./cimp demo --scene hunt stays SHOOTING + SIMULATED SWEEP with no [STALE] across >=5s of real curses refreshes in non-UTC TZ."""
        master_fd, slave_fd = pty.openpty()
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        env = dict(os.environ, TERM="xterm-256color", TZ="America/Chicago")
        proc = subprocess.Popen(
            [sys.executable, str(REPO / "tools" / "cimp" / "cimp.py"), "demo", "--scene", "hunt", "--no-observer"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
        os.close(slave_fd)

        def _drain(duration_s: float) -> str:
            chunks = []
            deadline = time.monotonic() + duration_s
            while time.monotonic() < deadline:
                r, _, _ = select.select([master_fd], [], [], 0.1)
                if r:
                    try:
                        data = os.read(master_fd, 65536)
                        if not data:
                            break
                        chunks.append(data.decode("utf-8", errors="replace"))
                    except OSError:
                        break
            return _strip_ansi("".join(chunks))

        try:
            # Wait >5.5s across multiple live curses refresh_watch ticks, pressing [S] mid-run
            t0 = time.monotonic()
            part1 = _drain(2.2)
            os.write(master_fd, b"s")
            part2 = _drain(1.8)
            os.write(master_fd, b"s")
            part3 = _drain(1.8)
            elapsed = time.monotonic() - t0
            self.assertGreaterEqual(elapsed, 5.0)
            # Also advance to Scene 3 (HOLD), inspect Stage 4, and verify HOLD survives a 1.2s refresh tick cleanly
            os.write(master_fd, b"n")
            part4 = _drain(1.0)
            os.write(master_fd, b"4")
            part5 = _drain(1.2)
            os.write(master_fd, b"q")
            _drain(0.5)
            proc.wait(timeout=8)
            self.assertEqual(proc.returncode, 0)

            # Check the drawn Scene 2 frames (part2 + part3 are after refresh_watch ticks!)
            hunt_drawn = part1 + "\n" + part2 + "\n" + part3
            self.assertIn("SIMULATED EXAMPLE", part1)
            self.assertIn("SHOOTING", hunt_drawn)
            self.assertIn("SIMULATED SWEEP", hunt_drawn)
            self.assertNotIn("[STALE]", hunt_drawn)
            self.assertNotIn("POWER CYCLE", hunt_drawn)
            self.assertNotIn("RUNNER:  IDLE", hunt_drawn)
            # Check Scene 3 (HOLD) Stage 5 gates and Stage 4 HOLD survived curses refresh cleanly
            self.assertIn("3/5 HOLD", part4)
            self.assertIn("OPEN (window: open)", part4)
            self.assertIn("HOLD PAUSED (simulated)", part5)
            self.assertNotIn("[STALE]", part4 + part5)
        finally:
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
