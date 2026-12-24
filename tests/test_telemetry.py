"""Offline unit tests for opt-in anonymous glitch telemetry (`cimp telemetry`) and up-front Y/N prompts."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import collections
import http.server
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP_DIR = os.path.join(ROOT, "tools", "cimp")
if CIMP_DIR not in sys.path:
    sys.path.insert(0, CIMP_DIR)

import cimp as cimp_mod  # noqa: E402
import cimp_telemetry as ct  # noqa: E402
import cimp_ui as ui  # noqa: E402


def _make_sample_hunt_dir(base: Path) -> Path:
    ld = base / "hunt-a11-sample"
    ld.mkdir(parents=True, exist_ok=True)
    # Plan stuffed with sensitive values that must NEVER leak into telemetry
    (ld / "hunt-plan-adaptive.json").write_text(
        json.dumps({
            "phase": "adaptive",
            "card": "my-secret-card",
            "die_id_sha256": "a" * 64,
            "adaptive": {
                "adaptive": True,
                "mode": "trough",
                "min_v": 338,
                "max_v": 406,
                "allow_overlap": True,
                "budget": 350,
                "fast_shot": True,
                "early_classify": True,
            },
            "env": {"FAST_SHOT": 1, "EARLY_CLASSIFY": 1, "POISON_STREAK": 4},
        }),
        encoding="utf-8",
    )
    # Boot log containing real physics lines plus sensitive host/IP/MAC/serial traps
    boot_txt = "\n".join([
        "bench_host=198.51.100.42 mac=02:00:00:11:22:33 serial=1320000000001 user=ops@example.com path=/home/alice/secret",
        "bench up 40s boot_id b9b004c0-75f5-444c-9d76-3a496bf909fc",
        "pico v: clk=400 MHz  nvvdd=0.7212 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
        "START temp_raw=362 01:01:25",
        "boot pmbus (@r 25 <reg> <n>; words shown high byte first): 13=00 46=0000 7e=00 79=0000 88=1830 8b=007c 8d=016a",
        "SHOT step=0 step=0 v=406 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 first=1 after_park=0 stall=0 tv=0 kind=under FUSECTRL=0xe0040000 GFW=0x00000301 DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000001 | under",
        "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=41.00 t_vrm_ms=3.10 t_restore_ms=102.00 t_classify_ms=0.15 t_total_ms=146.25 shots_per_sec=6.84",
        "SHOT n=1 step=1 v=406 td=62 np=1 pw=198 vr=750 fast=0 delay=117 gap=150 s1=-55 first=0 after_park=0 stall=0 tv=0 kind=under FUSECTRL=0xe0040000 GFW=0x000003ff DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000001 | under",
        "TIMING n=1 step=1 kind=under fast_shot=1 early_closed=0 t_glitch_ms=41.10 t_vrm_ms=3.05 t_restore_ms=103.00 t_classify_ms=42.10 t_total_ms=189.25 shots_per_sec=5.28",
        "ADAPT n=2 regime=slow_edge phase=calibrate arm=117/198 v=406 v_hint=- outcome=under arms=0 tier=0 shots=1 crc44=0 trough=356 d_card=-50.0 base=755 boot_temp=362 reason=calibrated_d=-50.0",
        "SHOT n=2 step=2 v=388 td=-60 np=1 pw=137 vr=625 fast=1 delay=117 gap=150 s1=-177 first=0 after_park=0 stall=0 tv=171 kind=partial FUSECTRL=0xe0040000 GFW=0x000003ff DSOV=0x00000000 CRC=0x00000000 PLM=0xfffffefe SENTINEL=0x00000000 | dsov0",
        "TIMING n=2 step=2 kind=partial fast_shot=1 early_closed=0 t_glitch_ms=40.90 t_vrm_ms=3.02 t_restore_ms=102.50 t_classify_ms=44.20 t_total_ms=190.62 shots_per_sec=5.25",
        "ADAPT n=3 regime=push3_overlap phase=overlap_sweep arm=117/137 v=388 v_hint=384 outcome=partial arms=0 tier=0 shots=2 crc44=0 trough=338 d_card=-50.0 base=754 boot_temp=362 reason=overlap_partial@388_pw137_dwell",
        "SHOT n=3 step=3 v=369 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 first=0 after_park=0 stall=0 tv=0 kind=goldilocks FUSECTRL=0xe0040000 GFW=0x000003ff DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000000 | GOLDILOCKS",
        "TIMING n=3 step=3 kind=goldilocks fast_shot=1 early_closed=0 t_glitch_ms=41.00 t_vrm_ms=3.08 t_restore_ms=102.70 t_classify_ms=43.00 t_total_ms=189.78 shots_per_sec=5.27",
        "ADAPT n=4 regime=fast_single phase=fast_fallback arm=117/198 v=369 v_hint=377 outcome=goldilocks arms=0 tier=0 shots=3 crc44=0 trough=319 d_card=-50.0 base=751 boot_temp=362 reason=goldilocks_held",
        ">>> GOLDILOCKS HELD on my-secret-card at adaptive shot 4 (regime=fast_single v=369 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 tv=0)",
        "TIMING SUMMARY shots=4 fast_shot=1 early_classify=1 early_closed=1 median_ms=189.52 p95_ms=190.50 shots_per_sec=5.59 med_glitch_ms=41.00 med_vrm_ms=3.06 med_restore_ms=102.60 med_classify_ms=42.55 holds=2 poisons=0 lost=0",
    ]) + "\n"
    (ld / "boot-01.out").write_text(boot_txt, encoding="utf-8")
    (ld / "adaptive-win.json").write_text(
        json.dumps({
            "tag": "my-secret-card",
            "boot_id": "b9b004c0-75f5-444c-9d76-3a496bf909fc",
            "die_id_sha256": "b" * 64,
            "d_card_mv": -50.0,
            "trough_mv": 319,
            "base_mv": 751,
            "boot_temp_raw": 362,
            "shot": {
                "regime": "fast_single",
                "v_dip_mv": 369,
                "td_us": -60,
                "pulses": 1,
                "pw_us": 198,
                "v_restore_mv": 650,
                "fast": 1,
                "delay_us": 117,
                "gap_us": 150,
                "tv_us": 0,
                "allow_overlap": False,
            },
        }),
        encoding="utf-8",
    )
    return ld


class TestTelemetryConsentAndPrompts(unittest.TestCase):
    def test_default_off_and_cli_upfront_yn_prompt_persists_once(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "config.json"
            env = {"CIMP_CONFIG": str(cfg_p), "CIMP_TELEMETRY": "", "DO_NOT_TRACK": "", "CIMP_IN_CURSES": ""}
            with mock.patch.dict(os.environ, env, clear=False):
                self.assertFalse(ct.telemetry_enabled(cimp_mod))
                self.assertTrue(ct.needs_consent_prompt(cimp_mod))

                # Non-TTY never prompts
                buf0 = io.StringIO()
                self.assertIsNone(ct.maybe_prompt_telemetry_cli(cimp_mod, out_stream=buf0, force_tty=False))

                # Up-front TTY prompt: answer 'y' -> enabled, persisted mode 0600, never prompts again
                buf1 = io.StringIO()
                res = ct.maybe_prompt_telemetry_cli(
                    cimp_mod, input_fn=lambda _p: "y", out_stream=buf1, force_tty=True,
                )
                self.assertEqual(res, "enabled")
                self.assertTrue(ct.telemetry_enabled(cimp_mod))
                self.assertFalse(ct.needs_consent_prompt(cimp_mod))
                self.assertEqual(stat.S_IMODE(cfg_p.stat().st_mode), 0o600)
                self.assertIsNone(
                    ct.maybe_prompt_telemetry_cli(cimp_mod, input_fn=lambda _p: "n", out_stream=buf1, force_tty=True)
                )

                # Reset to unset, answer empty Enter -> default N (disabled)
                ct.set_telemetry_consent(cimp_mod, "unset")
                self.assertTrue(ct.needs_consent_prompt(cimp_mod))
                res2 = ct.maybe_prompt_telemetry_cli(
                    cimp_mod, input_fn=lambda _p: "", out_stream=io.StringIO(), force_tty=True,
                )
                self.assertEqual(res2, "disabled")
                self.assertFalse(ct.telemetry_enabled(cimp_mod))

                # DO_NOT_TRACK=1 always overrides and suppresses prompts
                ct.set_telemetry_consent(cimp_mod, "enabled")
                with mock.patch.dict(os.environ, {"DO_NOT_TRACK": "1"}, clear=False):
                    self.assertFalse(ct.telemetry_enabled(cimp_mod))
                    self.assertFalse(ct.needs_consent_prompt(cimp_mod))

    def test_tui_upfront_prompt_and_advanced_drawer_toggle(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p = td_p / "config.json"
            cfg_p.write_text(json.dumps({
                "version": 1,
                "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.local", "log_dir": str(td_p / "logs")}},
            }), encoding="utf-8")
            os.chmod(cfg_p, 0o600)

            env = {"CIMP_CONFIG": str(cfg_p), "HOME": str(td_p), "CIMP_TELEMETRY": "", "DO_NOT_TRACK": ""}
            with mock.patch.dict(os.environ, env, clear=False):
                st = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
                self.assertFalse(st.telemetry_enabled())
                self.assertTrue(st.needs_telemetry_prompt())

                # Advanced drawer includes glitch_telemetry and toggles persistence cleanly
                items = {it["key"]: it for it in ui._advanced_drawer_items(st)}
                self.assertIn("glitch_telemetry", items)
                self.assertFalse(items["glitch_telemetry"]["modified"])
                items["glitch_telemetry"]["action"]()
                self.assertTrue(st.telemetry_enabled())
                items2 = {it["key"]: it for it in ui._advanced_drawer_items(st)}
                self.assertTrue(items2["glitch_telemetry"]["modified"])

                # Reset to unset and verify _curses_loop triggers up-front prompt when prompt_telemetry_on_launch=True
                ct.set_telemetry_consent(cimp_mod, "unset")
                st2 = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
                st2.prompt_telemetry_on_launch = True
                st2.start_background_update_check = lambda: None

                class _KeyScr:
                    def __init__(self, keys, size=(30, 120)):
                        self._keys = list(keys)
                        self._size = size
                        self.drawn = []
                    def keypad(self, _v): pass
                    def timeout(self, _v): pass
                    def getmaxyx(self): return self._size
                    def erase(self): pass
                    def refresh(self): pass
                    def addnstr(self, _y, _x, txt, *_a, **_k): self.drawn.append(str(txt))
                    def getch(self): return self._keys.pop(0) if self._keys else ord("q")

                scr_y = _KeyScr([ord("y"), ord("q")])
                with mock.patch.object(ui, "_init_colors", return_value=collections.defaultdict(int)), \
                     mock.patch.object(ui, "_ui_tick", return_value=None), \
                     mock.patch.object(ui.curses, "noecho", lambda: None), \
                     mock.patch.object(ui.curses, "cbreak", lambda: None), \
                     mock.patch.object(ui.curses, "curs_set", lambda _v: None), \
                     mock.patch.object(ui.curses, "flushinp", lambda: None):
                    ui._curses_loop(scr_y, st2)

                joined = "\n".join(scr_y.drawn)
                self.assertIn("OPTIONAL GLITCH TELEMETRY (OPT-IN)", joined)
                self.assertTrue(st2.telemetry_enabled())
                self.assertFalse(st2.needs_telemetry_prompt())

                # Undersized 14x60 terminal shows resize guard without blocking on telemetry modal
                ct.set_telemetry_consent(cimp_mod, "unset")
                st3 = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
                st3.prompt_telemetry_on_launch = True
                st3.start_background_update_check = lambda: None
                scr_sm = _KeyScr([ord("q")], size=(14, 60))
                with mock.patch.object(ui, "_init_colors", return_value=collections.defaultdict(int)), \
                     mock.patch.object(ui, "_ui_tick", return_value=None), \
                     mock.patch.object(ui.curses, "noecho", lambda: None), \
                     mock.patch.object(ui.curses, "cbreak", lambda: None), \
                     mock.patch.object(ui.curses, "curs_set", lambda _v: None), \
                     mock.patch.object(ui.curses, "flushinp", lambda: None):
                    self.assertEqual(ui._curses_loop(scr_sm, st3), 0)
                self.assertIn("Terminal too small", "\n".join(scr_sm.drawn))
                self.assertTrue(st3.needs_telemetry_prompt())


class TestTelemetryScrubberAndTransport(unittest.TestCase):
    def test_scrubber_strips_all_pii_and_firewall_blocks_leaks(self):
        with tempfile.TemporaryDirectory() as td:
            ld = _make_sample_hunt_dir(Path(td))
            payload = ct.build_hunt_telemetry_payload(ld, install_id="0123456789abcdef")
            ok, issues = ct.verify_payload_clean(payload)
            self.assertTrue(ok, issues)

            raw = json.dumps(payload, sort_keys=True)
            for forbidden in (
                "198.51.100.42", "02:00:00:11:22:33", "1320000000001",
                "ops@example.com", "/home/alice", "my-secret-card",
                "b9b004c0-75f5-444c-9d76-3a496bf909fc", "a" * 64, "b" * 64,
            ):
                self.assertNotIn(forbidden, raw)

            self.assertEqual(payload["schema"], ct.SCHEMA)
            self.assertEqual(payload["bench"]["pico_fw"], "lab-psr1-push3-debug")
            self.assertEqual(payload["plan"]["mode"], "trough")
            self.assertEqual(payload["calibration"]["d_card_mv"], -50.0)
            self.assertEqual(payload["outcome"]["result"], "goldilocks_held")
            self.assertEqual(payload["outcome"]["total_shots"], 4)
            self.assertEqual(payload["outcome"]["winning_shot"]["v_dip_mv"], 369)
            self.assertEqual(payload["boots"][0]["pmbus"]["8d"], "016a")

            # Firewall must fail closed on injected leaks
            for bad_patch in (
                {"leak": "203.0.113.10"},
                {"leak": "aa:bb:cc:dd:ee:ff"},
                {"leak": "/home/alice/bench"},
                {"leak": "1320000000001"},
                {"leak": "user@domain.com"},
                {"die_id_sha256": "deadbeef"},
            ):
                p_bad = dict(payload)
                p_bad.update(bad_patch)
                ok_b, issues_b = ct.verify_payload_clean(p_bad)
                self.assertFalse(ok_b, "firewall missed %r" % (bad_patch,))
                self.assertTrue(issues_b)

            # Non-HTTPS remote endpoint is refused
            with self.assertRaises(ValueError):
                ct.validate_endpoint("http://example.com/ingest")
            self.assertEqual(ct.validate_endpoint("https://cmp.wiki/api/cimp-telemetry"), "https://cmp.wiki/api/cimp-telemetry")
            self.assertEqual(ct.validate_endpoint("http://127.0.0.1:9999/ingest"), "http://127.0.0.1:9999/ingest")

    def test_end_to_end_http_post_dedup_and_cli_subcommands(self):
        received: list[dict] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                received.append({
                    "path": self.path,
                    "schema_hdr": self.headers.get("X-CiMP-Telemetry-Schema"),
                    "json": json.loads(body.decode("utf-8")),
                })
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p = td_p / "config.json"
            ld = _make_sample_hunt_dir(td_p)
            env = {"CIMP_CONFIG": str(cfg_p), "CIMP_TELEMETRY": "", "DO_NOT_TRACK": ""}
            with mock.patch.dict(os.environ, env, clear=False):
                # Disabled by default -> submit_hunt_telemetry skips cleanly
                r0 = ct.submit_hunt_telemetry(ld, cimp_mod)
                self.assertTrue(r0.get("skipped"))
                self.assertEqual(len(received), 0)

                # CLI on / status / preview / export / send
                ep = "http://127.0.0.1:%d/api/cimp-telemetry" % port
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    self.assertEqual(ct.main(cimp_mod, ["on", "--endpoint", ep]), 0)
                    self.assertEqual(ct.main(cimp_mod, ["status"]), 0)
                    self.assertEqual(ct.main(cimp_mod, ["preview", str(ld)]), 0)
                    exp_p = td_p / "exported.json"
                    self.assertEqual(ct.main(cimp_mod, ["export", str(ld), "--out", str(exp_p)]), 0)
                    self.assertEqual(stat.S_IMODE(exp_p.stat().st_mode), 0o600)

                # Auto-submit once opted in -> posts cleanly and writes 0600 receipts
                r1 = ct.submit_hunt_telemetry(ld, cimp_mod)
                self.assertTrue(r1.get("ok"), r1)
                self.assertEqual(r1.get("status_code"), 202)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["schema_hdr"], ct.SCHEMA)
                self.assertEqual(received[0]["json"]["outcome"]["result"], "goldilocks_held")
                self.assertEqual(stat.S_IMODE((ld / "telemetry-payload.json").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((ld / "telemetry-status.json").stat().st_mode), 0o600)

                # Second non-forced call skips as already_sent
                r2 = ct.submit_hunt_telemetry(ld, cimp_mod)
                self.assertTrue(r2.get("skipped"))
                self.assertEqual(r2.get("reason"), "already_sent")
                self.assertEqual(len(received), 1)

                # CLI off disables again
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(ct.main(cimp_mod, ["off"]), 0)
                self.assertFalse(ct.telemetry_enabled(cimp_mod))


    def test_preview_send_exact_dedup_dnt_disclosure_and_boot_cap(self):
        # Disclosure check: consent lines explicitly mention commit and random per-install ID
        summary = "\n".join(ct.consent_summary_lines()).lower()
        self.assertIn("commit", summary)
        self.assertIn("per-install id", summary)
        self.assertIn("group repeat runs", summary)

        received: list[dict] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                received.append(json.loads(body.decode("utf-8")))
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)
        ep = "http://127.0.0.1:%d/api/cimp-telemetry" % port

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p = td_p / "config.json"
            ld = _make_sample_hunt_dir(td_p)
            base_env = {"CIMP_CONFIG": str(cfg_p), "CIMP_TELEMETRY": "", "DO_NOT_TRACK": ""}

            # Opt in and verify preview --json matches submitted payload byte-for-byte
            with mock.patch.dict(os.environ, base_env, clear=False):
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(ct.main(cimp_mod, ["on", "--endpoint", ep]), 0)
                prev_buf = io.StringIO()
                with mock.patch("sys.stdout", prev_buf):
                    self.assertEqual(ct.main(cimp_mod, ["preview", str(ld), "--json"]), 0)
                preview_obj = json.loads(prev_buf.getvalue())

                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(ct.main(cimp_mod, ["send", str(ld), "--yes"]), 0)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0], preview_obj)

                # Second `send --yes` without --force honors already_sent (0 extra POSTs)
                dup_buf = io.StringIO()
                with mock.patch("sys.stdout", dup_buf):
                    self.assertEqual(ct.main(cimp_mod, ["send", str(ld), "--yes"]), 0)
                self.assertEqual(len(received), 1)
                self.assertIn("already sent", dup_buf.getvalue().lower())

                # Explicit `--force` resends the exact same run_id and payload
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(ct.main(cimp_mod, ["send", str(ld), "--yes", "--force"]), 0)
                self.assertEqual(len(received), 2)
                self.assertEqual(received[1]["run_id"], received[0]["run_id"])
                self.assertEqual(received[1], received[0])

                # Removing telemetry-status.json and sending again still reuses the exact same run_id
                (ld / "telemetry-status.json").unlink()
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(ct.main(cimp_mod, ["send", str(ld), "--yes"]), 0)
                self.assertEqual(len(received), 3)
                self.assertEqual(received[2]["run_id"], received[0]["run_id"])

            # DO_NOT_TRACK=1 and CIMP_TELEMETRY=0 block manual `send --yes` AND direct send_telemetry_payload()
            for opt_out in ({"DO_NOT_TRACK": "1"}, {"CIMP_TELEMETRY": "0"}):
                env_block = dict(base_env)
                env_block.update(opt_out)
                with mock.patch.dict(os.environ, env_block, clear=False):
                    err_buf = io.StringIO()
                    with mock.patch("sys.stderr", err_buf):
                        rc = ct.main(cimp_mod, ["send", str(ld), "--yes", "--force"])
                    self.assertEqual(rc, 2)
                    self.assertIn("REFUSED", err_buf.getvalue())
                    r_dir = ct.send_telemetry_payload(preview_obj, endpoint=ep)
                    self.assertFalse(r_dir["ok"])
                    self.assertIn("DO_NOT_TRACK", r_dir["error"])
            self.assertEqual(len(received), 3)

            # Boot list capped at MAX_BOOTS_RECORDED (50)
            many_ld = td_p / "many_boots"
            many_ld.mkdir()
            for i in range(1, 61):
                (many_ld / ("boot-%02d.out" % i)).write_text(
                    "fw=lab-psr1-push3\nSTART temp_raw=360\n"
                    "SHOT step=0 v=380 td=-60 np=1 pw=198 vr=650 fast=1 tv=0 first=1 stall=0 kind=under\n",
                    encoding="utf-8",
                )
            p_many = ct.build_hunt_telemetry_payload(many_ld, install_id="0123456789abcdef")
            self.assertEqual(p_many["outcome"]["boots"], 60)
            self.assertEqual(len(p_many["boots"]), ct.MAX_BOOTS_RECORDED)
            self.assertEqual(p_many["boots"][-1]["boot"], 60)


    def test_manual_stage4_plans_populate_mode_range_delay_gap_temp_and_regime(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Stage 4 manual slow plan + goldilocks hold (no adaptive-win.json)
            ld_slow = td_p / "aio-slow-20261211"
            ld_slow.mkdir()
            (ld_slow / "hunt-plan-slow.json").write_text(json.dumps({
                "tool": "goldilocks_hunt",
                "phase": "slow",
                "max_shots_per_boot": 120,
                "env": {"FLOOR": 338, "SENT0_CONTINUE": 1},
                "columns": [{"label": "362", "steps": [
                    [375, 62, 1, 198, 750, 0, 2, 0, -20, 0, 117, 150],
                    [362, 53, 1, 198, 750, 0, 2, 0, -20, 0, 117, 150],
                ]}],
            }), encoding="utf-8")
            (ld_slow / "boot-01.out").write_text(
                "fw=lab-psr1-push3\nSTART temp_raw=401\n"
                "SHOT step=0 v=375 td=62 np=1 pw=198 vr=750 fast=0 delay=117 gap=150 s1=-55 first=1 stall=0 kind=under DSOV=0x1 CRC=0x55 PLM=0xffffffff SENTINEL=0x1\n"
                "SHOT step=1 v=362 td=53 np=1 pw=198 vr=750 fast=0 delay=117 gap=150 s1=-64 first=0 stall=0 kind=goldilocks DSOV=0x0 CRC=0x55 PLM=0xffffffff SENTINEL=0x0\n"
                ">>> GOLDILOCKS HELD (a1)\n",
                encoding="utf-8",
            )
            pl_slow = ct.build_hunt_telemetry_payload(ld_slow, install_id="0123456789abcdef")
            ok_s, issues_s = ct.verify_payload_clean(pl_slow)
            self.assertTrue(ok_s, issues_s)
            self.assertEqual(pl_slow["plan"]["mode"], "slow")
            self.assertEqual(pl_slow["plan"]["min_v"], 362)
            self.assertEqual(pl_slow["plan"]["max_v"], 375)
            self.assertEqual(pl_slow["plan"]["budget"], 120)
            ws = pl_slow["outcome"]["winning_shot"]
            self.assertEqual(ws["regime"], "slow_edge")
            self.assertEqual(ws["delay_us"], 117)
            self.assertEqual(ws["gap_us"], 150)
            self.assertEqual(ws["boot_temp_raw"], 401)
            self.assertFalse(ws["allow_overlap"])
            # Shots array stays strictly within Worker SHOT_KEYS (no unauthorized delay/gap keys)
            for sh in pl_slow["shots"]:
                self.assertNotIn("delay", sh)
                self.assertNotIn("gap", sh)

            # 2. Custom reviewed-plan.json deep-train hold (delay=330, allow_overlap=True)
            ld_tr = td_p / "aio-custom-deep-20261211"
            ld_tr.mkdir()
            (ld_tr / "reviewed-plan.json").write_text(json.dumps({
                "tool": "goldilocks_hunt",
                "phase": "train",
                "allow_overlap": True,
                "max_shots_per_boot": 90,
                "env": {"FLOOR": 300, "SENT0_CONTINUE": 1},
                "columns": [{"label": "310", "steps": [
                    [310, -60, 3, 198, 750, 1, 2, 0, -20, 0, 330, 150],
                ]}],
            }), encoding="utf-8")
            (ld_tr / "boot-01.out").write_text(
                "fw=lab-psr1-push3\nSTART temp_raw=397\n"
                "SHOT step=0 v=310 td=-60 np=3 pw=198 vr=750 fast=1 delay=330 gap=150 s1=-390 first=0 stall=0 kind=goldilocks DSOV=0x0 CRC=0x55 PLM=0xffffffff SENTINEL=0x0\n"
                ">>> GOLDILOCKS HELD (a1)\n",
                encoding="utf-8",
            )
            pl_tr = ct.build_hunt_telemetry_payload(ld_tr, install_id="0123456789abcdef")
            self.assertEqual(pl_tr["plan"]["mode"], "static")
            self.assertEqual(pl_tr["plan"]["min_v"], 310)
            self.assertEqual(pl_tr["plan"]["max_v"], 310)
            self.assertTrue(pl_tr["plan"]["allow_overlap"])
            wt = pl_tr["outcome"]["winning_shot"]
            self.assertEqual(wt["regime"], "train")
            self.assertEqual(wt["delay_us"], 330)
            self.assertEqual(wt["gap_us"], 150)
            self.assertEqual(wt["boot_temp_raw"], 397)
            self.assertTrue(wt["allow_overlap"])

            # 3. Stage 4 overlap plan
            ld_ov = td_p / "aio-overlap-20261211"
            ld_ov.mkdir()
            (ld_ov / "hunt-plan-overlap.json").write_text(json.dumps({
                "tool": "goldilocks_hunt",
                "phase": "overlap",
                "allow_overlap": True,
                "columns": [{"label": "388", "steps": [
                    [388, 27, 1, 58, 625, 1, 3, 0, -20, 0, 117, 150, 171],
                ]}],
            }), encoding="utf-8")
            (ld_ov / "boot-01.out").write_text(
                "fw=lab-psr1-push3\nSTART temp_raw=406\n"
                "SHOT step=0 v=388 td=27 np=1 pw=58 vr=625 fast=1 delay=117 gap=150 tv=171 first=0 stall=0 kind=goldilocks DSOV=0x0 CRC=0x55 PLM=0xffffffff SENTINEL=0x0\n"
                ">>> GOLDILOCKS HELD (a1)\n",
                encoding="utf-8",
            )
            pl_ov = ct.build_hunt_telemetry_payload(ld_ov, install_id="0123456789abcdef")
            self.assertEqual(pl_ov["plan"]["mode"], "overlap")
            self.assertTrue(pl_ov["plan"]["allow_overlap"])
            wo = pl_ov["outcome"]["winning_shot"]
            self.assertEqual(wo["regime"], "push3_overlap")
            self.assertEqual(wo["delay_us"], 117)
            self.assertEqual(wo["boot_temp_raw"], 406)


class TestB124TelemetryClassification(unittest.TestCase):
    """b124 telemetry mode/terminal classification stays strictly inside the live Worker allowlist."""

    def test_b124_recovers_mode_from_adaptive_state_and_marks_manual_dwell_static(self):
        worker_modes = {"trough", "turbo", "fast3d", "slow", "overlap", "static", "unknown"}
        worker_results = {
            "goldilocks_held", "poison_tip", "tipped", "stall_stop", "stopped",
            "exhausted", "temp_gate_timeout", "preflight_failed", "partial_hold", "empty", "unknown",
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Adaptive run with adaptive-state.json but no hunt-plan-adaptive.json -> recovers mode="trough"
            d_ad = root / "run-ad"
            d_ad.mkdir()
            (d_ad / "adaptive-state.json").write_text(json.dumps({
                "mode": "trough", "min_v": 338, "max_v": 406, "allow_overlap": True,
            }), encoding="utf-8")
            (d_ad / "boot-01.out").write_text(
                "pico: ok fw=lab-psr1-push3\n"
                "SHOT step=0 v=388 td=60 np=1 pw=198 vr=750 fast=0 kind=under crc=0x55\n"
                "STOP: per-boot safety budget already exhausted (10/10 on boot_id abc)\n",
                encoding="utf-8",
            )
            p_ad = ct.build_hunt_telemetry_payload(d_ad, install_id="a" * 16)
            self.assertEqual(p_ad["plan"]["mode"], "trough")
            self.assertEqual(p_ad["plan"]["min_v"], 338)
            self.assertEqual(p_ad["outcome"]["result"], "exhausted")
            self.assertIn(p_ad["plan"]["mode"], worker_modes)
            self.assertIn(p_ad["outcome"]["result"], worker_results)
            ok_c, issues_c = ct.verify_payload_clean(p_ad)
            self.assertTrue(ok_c, issues_c)

            # 2. Manual dwell run with custom filename + operator stop -> mode="static", result="stopped"
            d_st = root / "run-dwell"
            d_st.mkdir()
            # Unrelated JSON sorting alphabetically earlier must be ignored, not hide the real plan
            (d_st / "aaa-notes.json").write_text(json.dumps({"hello": "world"}), encoding="utf-8")
            (d_st / "my-dwell-350.json").write_text(json.dumps({
                "phase": "dwell", "columns": [{"steps": [[350, -60, 1, 126, 750, 0, 110]]}],
            }), encoding="utf-8")
            (d_st / "boot-01.out").write_text(
                "pico: ok fw=lab-psr1-push3\n"
                "SHOT step=0 v=350 td=-60 np=1 pw=126 vr=750 fast=0 kind=under crc=0x55\n"
                "RESULT: STOPPED by user (runner rc 130)\n",
                encoding="utf-8",
            )
            p_st = ct.build_hunt_telemetry_payload(d_st, install_id="b" * 16)
            self.assertEqual(p_st["plan"]["mode"], "static")
            self.assertEqual(p_st["plan"]["min_v"], 350)
            self.assertEqual(p_st["outcome"]["result"], "stopped")
            self.assertIn(p_st["plan"]["mode"], worker_modes)
            self.assertIn(p_st["outcome"]["result"], worker_results)
            ok_s, issues_s = ct.verify_payload_clean(p_st)
            self.assertTrue(ok_s, issues_s)

            # 3. Direct bootrun with no plan JSON and non-adaptive shots + RESULT: NO DIP -> mode="static", result="preflight_failed"
            d_np = root / "run-noplan"
            d_np.mkdir()
            (d_np / "boot-01.out").write_text(
                "pico: ok fw=lab-psr1-push3\n"
                "SHOT step=0 v=356 td=-58 np=1 pw=84 vr=750 fast=0 kind=under crc=0x55\n"
                "RESULT: NO DIP detected (runner rc 6)\n",
                encoding="utf-8",
            )
            p_np = ct.build_hunt_telemetry_payload(d_np, install_id="c" * 16)
            self.assertEqual(p_np["plan"]["mode"], "static")
            self.assertEqual(p_np["outcome"]["result"], "preflight_failed")
            ok_n, issues_n = ct.verify_payload_clean(p_np)
            self.assertTrue(ok_n, issues_n)

            # 4. RESULT: CONTROLLER OFF occurs after a shot fired; must NOT be misclassified as preflight_failed
            d_co = root / "run-ctrl-off"
            d_co.mkdir()
            (d_co / "boot-01.out").write_text(
                "pico: ok fw=lab-psr1-push3\n"
                "SHOT step=0 v=356 td=-58 np=1 pw=84 vr=750 fast=0 kind=under crc=0x55\n"
                "RESULT: CONTROLLER OFF (runner rc 7)\n",
                encoding="utf-8",
            )
            p_co = ct.build_hunt_telemetry_payload(d_co, install_id="d" * 16)
            self.assertEqual(p_co["plan"]["mode"], "static")
            self.assertEqual(p_co["outcome"]["result"], "unknown")
            self.assertIn(p_co["outcome"]["result"], worker_results)
            ok_co, issues_co = ct.verify_payload_clean(p_co)
            self.assertTrue(ok_co, issues_co)


class TestB127PartialAndStallHoldTelemetry(unittest.TestCase):
    """Telemetry parsing for PARTIAL HELD, STALL DSOV0 HELD (both runners + legacy), MISTIMED, and 422 rollback."""

    WORKER_RESULTS = {
        "goldilocks_held", "poison_tip", "tipped", "stall_stop", "stopped",
        "exhausted", "temp_gate_timeout", "preflight_failed", "partial_hold",
        "empty", "unknown",
    }

    def _run_payload(self, log_text: str, *, mode_json: dict | None = None) -> dict:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            if mode_json is not None:
                (d / "plan.json").write_text(json.dumps(mode_json), encoding="utf-8")
            (d / "boot-01.out").write_text(log_text, encoding="utf-8")
            p = ct.build_hunt_telemetry_payload(d, install_id="a" * 16)
            ok, issues = ct.verify_payload_clean(p)
            self.assertTrue(ok, issues)
            self.assertIn(p["outcome"]["result"], self.WORKER_RESULTS)
            for b in p["boots"]:
                self.assertIn(b["terminal"], self.WORKER_RESULTS)
            return p

    def test_bisect_and_adaptive_partial_and_stall_dsov0_classification(self):
        # 1. bisect_shots.py >>> PARTIAL HELD (exit 13) -> partial_hold
        p1 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial crc=0x57 dsov=0\n"
            ">>> PARTIAL HELD (card); no sense or next shot\n"
        )
        self.assertEqual(p1["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p1["outcome"]["result"], "partial_hold")

        # 2. bisect_shots.py >>> STALL DSOV0 HELD non-goldilocks (exit 15) -> partial_hold
        p2 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x57 dsov=0\n"
            ">>> STALL DSOV0 HELD (card): DSOV 0 while GFW is stalled; no sense, no next shot, no g/r/j; review it\n"
        )
        self.assertEqual(p2["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p2["outcome"]["result"], "partial_hold")

        # 3. bisect_shots.py >>> STALL DSOV0 HELD goldilocks signature (exit 15) -> goldilocks_held
        p3 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT step=0 v=356 td=50 np=1 pw=170 vr=750 fast=1 kind=goldilocks stall=1 crc=0x55 dsov=0\n"
            ">>> STALL DSOV0 HELD (card): a goldilocks signature (DSOV 0, CRC 0x55, full mask) while GFW is stalled; review it\n"
        )
        self.assertEqual(p3["boots"][0]["terminal"], "goldilocks_held")
        self.assertEqual(p3["outcome"]["result"], "goldilocks_held")

        # 4. adaptive_shots.py (new format) >>> STALL DSOV0 HELD [partial] -> partial_hold
        p4 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x57 dsov=0\n"
            "ADAPT n=1 regime=slow_edge phase=slow_cliff outcome=partial\n"
            ">>> STALL DSOV0 HELD [partial] at step 0 shot 1 (dsov0 stall (DSOV=0x00000000 CRC=0x00000057 PLM=0xffffffff))\n"
        )
        self.assertEqual(p4["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p4["outcome"]["result"], "partial_hold")

        # 5. adaptive_shots.py (new format) >>> STALL DSOV0 HELD [crc55_full_mask] -> goldilocks_held
        p5 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x55 dsov=0\n"
            "ADAPT n=1 regime=slow_edge phase=slow_cliff outcome=goldilocks\n"
            ">>> STALL DSOV0 HELD [crc55_full_mask] at step 0 shot 1 (dsov0 stall (DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff))\n"
        )
        self.assertEqual(p5["boots"][0]["terminal"], "goldilocks_held")
        self.assertEqual(p5["outcome"]["result"], "goldilocks_held")

        # 6. adaptive_shots.py >>> PARTIAL HELD (PARTIAL_CONTINUE=0, exit 13) -> partial_hold
        p6 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial crc=0x57 dsov=0\n"
            ">>> PARTIAL HELD at step 0 shot 1: dsov0 crc=0x57 priv=0xffffffff\n"
        )
        self.assertEqual(p6["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p6["outcome"]["result"], "partial_hold")

        # 7. Legacy adaptive_shots.py log (no [partial]/[goldilocks signature] tag): fallback via CRC+PLM on line
        p7a = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x55 dsov=0\n"
            ">>> STALL DSOV0 HELD at step 0 shot 1 (dsov0 stall (DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff))\n"
        )
        self.assertEqual(p7a["boots"][0]["terminal"], "goldilocks_held")
        self.assertEqual(p7a["outcome"]["result"], "goldilocks_held")

        p7b = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x57 dsov=0\n"
            ">>> STALL DSOV0 HELD at step 0 shot 1 (dsov0 stall (DSOV=0x00000000 CRC=0x00000057 PLM=0xffffffff))\n"
        )
        self.assertEqual(p7b["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p7b["outcome"]["result"], "partial_hold")

        # Legacy adaptive_shots.py log with CRC=0x55 but partial PLM mask (0xfffffffe) MUST be partial_hold
        p7c = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 crc=0x55 dsov=0\n"
            ">>> STALL DSOV0 HELD at step 0 shot 1 (dsov0 stall (DSOV=0x00000000 CRC=0x00000055 PLM=0xfffffffe))\n"
        )
        self.assertEqual(p7c["boots"][0]["terminal"], "partial_hold")
        self.assertEqual(p7c["outcome"]["result"], "partial_hold")

        # 8. Legacy adaptive_shots.py log without CRC/PLM on HELD line: fallback to last parsed shot outcome/kind
        p8 = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1\n"
            "ADAPT n=1 regime=slow_edge phase=slow_cliff outcome=goldilocks\n"
            ">>> STALL DSOV0 HELD at step 0 shot 1 (dsov0 stall)\n"
        )
        self.assertEqual(p8["boots"][0]["terminal"], "goldilocks_held")
        self.assertEqual(p8["outcome"]["result"], "goldilocks_held")

    def test_mistimed_stall_dsov0_held_stays_unknown(self):
        # adaptive_shots.py:1372 MISTIMED unqualified hold must remain "unknown" even if CRC=0x55 + PLM=0xffffffff
        p = self._run_payload(
            "pico: ok fw=lab-psr1-push3\n"
            "SHOT n=1 step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=dsov0_mistimed stall=1 crc=0x55 dsov=0\n"
            ">>> STALL DSOV0 HELD (MISTIMED; unqualified hold, operator review required) at step 0 shot 1 "
            "(dsov0 stall (DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff; MISTIMED: edge_drift))\n"
            "MISTIMED at shot 1: dsov0 stall\n"
        )
        self.assertEqual(p["boots"][0]["terminal"], "unknown")
        self.assertEqual(p["outcome"]["result"], "unknown")

    def test_client_http_422_rollback_resilience_single_attempt_no_raise(self):
        # If the Worker is ever rolled back and rejects partial_hold with HTTP 422, client must not retry or raise.
        import urllib.error
        import urllib.request
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "boot-01.out").write_text(
                "pico: ok fw=lab-psr1-push3\n"
                "SHOT step=0 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial crc=0x57 dsov=0\n"
                ">>> PARTIAL HELD (card); no sense or next shot\n",
                encoding="utf-8",
            )
            calls = []
            def _raise_422(req, timeout=5.0):
                calls.append(req.full_url)
                raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable Entity", {}, None)

            fake_cimp = mock.MagicMock()
            fake_cimp.load_config.return_value = {
                "telemetry_consent": "enabled",
                "telemetry_install_id": "e" * 16,
                "telemetry_endpoint": "https://cmp.wiki/api/cimp-telemetry",
            }
            with mock.patch.dict(os.environ, {}, clear=False),                  mock.patch.object(urllib.request, "urlopen", side_effect=_raise_422):
                os.environ.pop("DO_NOT_TRACK", None)
                os.environ.pop("CIMP_TELEMETRY", None)
                res = ct.submit_hunt_telemetry(d, fake_cimp, force=True, quiet_skip=True)
            self.assertFalse(res["ok"])
            self.assertEqual(res["status_code"], 422)
            self.assertEqual(len(calls), 1, "must make exactly 1 HTTP POST attempt on 422 (no retry loop)")
            status = json.loads((d / "telemetry-status.json").read_text(encoding="utf-8"))
            self.assertFalse(status["sent"])
            self.assertEqual(status["status_code"], 422)

if __name__ == "__main__":
    unittest.main()
