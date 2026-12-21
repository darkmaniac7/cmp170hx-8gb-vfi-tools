"""Offline unit tests for next-wave fast-shot engine, A/B speed bench, console wins, and Stage 4/6 TUI fixes."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import argparse
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
CIMP_DIR = os.path.join(TOOLS, "cimp")
RUNNER_DIR = os.path.join(TOOLS, "runner")
HUNTER_DIR = os.path.join(TOOLS, "hunter")
BURN_DIR = os.path.join(TOOLS, "burn")

for _d in (CIMP_DIR, RUNNER_DIR, HUNTER_DIR, BURN_DIR, TOOLS):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import ab_speed_bench as ab  # noqa: E402
import cimp as cimp_mod  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_observer as obs  # noqa: E402
import cimp_pico as cpico  # noqa: E402
import cimp_plan as cp  # noqa: E402
import cimp_support as csup  # noqa: E402
import cimp_ui as ui  # noqa: E402
import fast_shot as fs  # noqa: E402
import goldilocks_hunt as gh  # noqa: E402
import vfi_burn as vb  # noqa: E402


class _FakeSerialPort:
    def __init__(self, responses: list[bytes]):
        self.responses = list(responses)
        self.timeout = 0.02
        self.written: list[bytes] = []
        self.reset_calls = 0

    def reset_input_buffer(self):
        self.reset_calls += 1

    def write(self, data: bytes):
        self.written.append(data)

    def flush(self):
        pass

    def read_until(self, expected: bytes = b"\n") -> bytes:
        if not self.responses:
            return b""
        return self.responses.pop(0)


class _FakeSerialCard:
    def __init__(self, responses: list[bytes]):
        self.s = _FakeSerialPort(responses)
        self.legacy_reads = 0

    def read(self, addr: int, reg: int, n: int) -> bytes:
        self.legacy_reads += 1
        return (0x2C00 if reg == 0x79 else 713).to_bytes(n, "little")


class _StubBar0:
    def __init__(self, reg_map: dict[int, int] | list[dict[int, int]], *, raise_on: set[int] | None = None):
        self._maps = reg_map if isinstance(reg_map, list) else [reg_map]
        self._idx = 0
        self._raise_on = set(raise_on or ())
        self.reads: list[int] = []

    def rd32(self, off: int) -> int:
        self.reads.append(off)
        if off in self._raise_on:
            raise OSError("synthetic BAR0 read failure at 0x%x" % off)
        cur = self._maps[min(self._idx, len(self._maps) - 1)]
        if off == 0x000000 and len(self._maps) > 1:
            self._idx += 1
        return cur[off]

    def wr32(self, off: int, val: int) -> None:
        raise AssertionError("passive classify must NEVER write BAR0 (off=0x%x val=0x%x)" % (off, val))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class TestFastShotPrimitives(unittest.TestCase):
    def test_newline_serial_cmd_and_pmbus_read_reassembles_fragments_and_restores_timeout(self):
        card = _FakeSerialCard([b"I2C OK 00", b" 2c\r\n", b"I2C OK c9 02\n"])
        orig_to = card.s.timeout
        with mock.patch("fast_shot.time.sleep") as m_sleep:
            sw, vo = fs.fast_vrm_status(card, fast_shot=True)
        self.assertEqual(sw, 0x2C00)
        self.assertEqual(vo, 713)
        self.assertEqual(card.legacy_reads, 0)
        self.assertEqual(card.s.timeout, orig_to)
        self.assertEqual(card.s.written, [b"@r 25 79 02\n", b"@r 25 8b 02\n"])
        m_sleep.assert_not_called()

        # Error reply raises IOError cleanly
        bad_card = _FakeSerialCard([b"I2C ERR -1\n"])
        with self.assertRaises(IOError):
            fs.fast_pmbus_read(bad_card, 0x25, 0x79, 2)

        # Default mode preserves legacy 50 ms settle + Card.read()
        leg_card = _FakeSerialCard([])
        with mock.patch("fast_shot.time.sleep") as m_sleep2:
            sw2, vo2 = fs.fast_vrm_status(leg_card, fast_shot=False)
        self.assertEqual((sw2, vo2), (0x2C00, 713))
        self.assertEqual(leg_card.legacy_reads, 2)
        m_sleep2.assert_called_once_with(0.05)

    def test_tight_bar0_restore_polls_until_link_and_pmc_boot0_valid(self):
        clock = [0.0]
        sleeps: list[float] = []
        restore_calls: list[dict] = []

        def fake_mono():
            return clock[0]

        def fake_sleep(dt):
            sleeps.append(dt)
            clock[0] += dt

        # Link down on attempt 1, link up with 0xFFFFFFFF PMC_BOOT_0 on attempt 2, valid PMC_BOOT_0 on attempt 3
        link_seq = [False, True, True]
        pmc_seq = [0xFFFFFFFF, 0x170000A1]

        def fake_restore(bdf, wait_s=0.25, settle_s=0.15):
            restore_calls.append({"bdf": bdf, "wait_s": wait_s, "settle_s": settle_s})
            return link_seq.pop(0) if link_seq else True

        class _SeqBar0:
            def __init__(self, _bdf):
                pass

            def rd32(self, off):
                self.last = off
                return pmc_seq.pop(0) if pmc_seq else 0x170000A1

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

        ok = fs.fast_restore_bar0(
            "0000:05:00.0",
            wait_s=1.0,
            poll_s=0.02,
            restore_fn=fake_restore,
            bar0_cls=_SeqBar0,
            fast_shot=True,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_mono,
        )
        self.assertTrue(ok)
        self.assertEqual(len(restore_calls), 3)
        self.assertTrue(all(c["settle_s"] == 0.0 for c in restore_calls))
        self.assertEqual(len(sleeps), 2)
        self.assertAlmostEqual(sum(sleeps), 0.04, places=3)

        # Timeout when PMC_BOOT_0 never leaves 0xFFFFFFFF
        clock[0] = 0.0
        ok_fail = fs.fast_restore_bar0(
            "0000:05:00.0",
            wait_s=0.06,
            poll_s=0.02,
            restore_fn=lambda bdf, wait_s=0.25, settle_s=0.0: True,
            bar0_cls=lambda _bdf: _StubBar0({0x000000: 0xFFFFFFFF}),
            fast_shot=True,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_mono,
        )
        self.assertFalse(ok_fail)

    def test_early_passive_classify_short_circuits_only_clean_closed_and_never_misses_hold_or_poison(self):
        base = {
            0x820000: 0xE0040000,
            0x118234: 0x00000301,
            0x820084: 1,
            0x820070: 0x55,
            0x8200FC: 0xFFFFFFFF,
            0x820410: 0x00000001,
        }
        # 1. Clean CLOSED (GFW still booting, FUSECTRL idle, DSOV=1, CRC=0x55, PLM=0xffffffff, SENTINEL==baseline)
        bar_ok = _StubBar0(dict(base))
        obs_ok, handled_ok = fs.early_passive_classify(bar_ok, sent_off=0x820410, sent_base=1)
        self.assertTrue(handled_ok)
        self.assertEqual(obs_ok["state"], "healthy_locked")
        self.assertTrue(obs_ok["early_closed"])

        # 2. Potential HOLD (DSOV == 0) -> MUST fall back to full GFW_WAIT (handled=False)
        bar_hold = _StubBar0({**base, 0x820084: 0})
        obs_h, handled_h = fs.early_passive_classify(bar_hold, sent_off=0x820410, sent_base=1)
        self.assertFalse(handled_h)
        self.assertIsNone(obs_h)

        # 3. Busy FUSECTRL -> MUST fall back (handled=False)
        bar_busy = _StubBar0({**base, 0x820000: 0xE0040001})
        self.assertEqual(fs.early_passive_classify(bar_busy, sent_off=0x820410, sent_base=1), (None, False))

        # 4. Poisoned FUSECTRL -> MUST short-circuit immediately after ONE read (0x820000 only!)
        bar_pois = _StubBar0({**base, 0x820000: 0xBADF1701})
        obs_p, handled_p = fs.early_passive_classify(bar_pois, sent_off=0x820410, sent_base=1)
        self.assertTrue(handled_p)
        self.assertEqual(obs_p["state"], "poisoned")
        self.assertEqual(bar_pois.reads, [0x820000])

        # 5. Hidden poison at SENTINEL -> immediately returns hidden_poison
        bar_hp = _StubBar0({**base, 0x820410: 0xBADF1020})
        obs_hp, handled_hp = fs.early_passive_classify(bar_hp, sent_off=0x820410, sent_base=1)
        self.assertTrue(handled_hp)
        self.assertEqual(obs_hp["state"], "hidden_poison")

        # 6. Compass CRC (0x75), SENTINEL=0, or unstable OSError -> MUST fall back
        for mut in ({0x820070: 0x75}, {0x8200FC: 0xFFFFFEFE}, {0x820410: 0}, {0x820410: 2}, {0x118234: 0x3FF}):
            self.assertEqual(
                fs.early_passive_classify(_StubBar0({**base, **mut}), sent_off=0x820410, sent_base=1),
                (None, False),
                f"mutation {mut!r} should fall back",
            )
        bar_err = _StubBar0(dict(base), raise_on={0x820084})
        self.assertEqual(fs.early_passive_classify(bar_err, sent_off=0x820410, sent_base=1), (None, False))


class TestFastShotRunnerAndABBench(unittest.TestCase):
    def _run_adaptive_fake(self, fake_shots: str, extra_env: dict[str, str], budget: int = 4) -> tuple[int, str, Path, Path]:
        td = tempfile.mkdtemp(prefix="cimp-nw-adapt-")
        td_p = Path(td)
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(RUNNER_DIR, "adaptive_shots.py")
        boot_id_f = td_p / "boot_id"
        boot_id_f.write_text("nw-boot-0001\n", encoding="utf-8")
        jsonl_p = td_p / "adaptive.jsonl"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "FAKE_LOG": str(td_p / "fake.ev"),
            "FAKE_SHOTS": fake_shots,
            "FLOOR": "338",
            "SHOTCAP": str(budget),
            "GFW_WAIT": "0.25",
            "RESTORE_WAIT": "0.5",
            "VFI_BDF": "0000:05:00.0",
            "VFI_PORT": "/dev/null",
            "VFI_PICO_LOCK": str(td_p / "pico.lock"),
            "ADAPT_STATE": str(td_p / "state.json"),
            "ADAPT_WIN": str(td_p / "win.json"),
            "ADAPT_JSONL": str(jsonl_p),
            "CIMP_BOOT_ID_PATH": str(boot_id_f),
            "CIMP_BOOT_BUDGET_PATH": str(td_p / "budget.json"),
        }
        env.update(extra_env)
        cfg = json.dumps({"mode": "turbo", "min_v": 381, "max_v": 406, "budget": budget})
        p = subprocess.run(
            [sys.executable, drive, runner, "nw1", cfg],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return p.returncode, p.stdout + p.stderr, jsonl_p, td_p

    def test_adaptive_fast_shot_early_closed_and_timing_telemetry_jsonl(self):
        # Code 'b' has GFW=0x301 with healthy DSOV=1, CRC=0x55, PLM=0xffffffff, SENTINEL=1.
        # Under FAST_SHOT=1 EARLY_CLASSIFY=1, 'b' shots classify early_closed=1 and 'g' still holds GOLDILOCKS!
        rc, out, jsonl_p, td_p = self._run_adaptive_fake(
            "b,b,g", {"FAST_SHOT": "1", "EARLY_CLASSIFY": "1"}, budget=5
        )
        self.assertEqual(rc, 0, out)
        self.assertIn(">>> GOLDILOCKS HELD", out)
        self.assertIn("fast_shot=1 early_classify=1", out)
        self.assertIn("TIMING SUMMARY ", out)
        self.assertTrue(jsonl_p.is_file(), "adaptive.jsonl must be written")
        recs = ab.parse_timing_records(str(jsonl_p))
        self.assertEqual(len(recs), 3)
        self.assertEqual(sum(1 for r in recs if r["early_closed"]), 2)
        self.assertEqual(recs[2]["kind"], "goldilocks")
        self.assertFalse(recs[2]["early_closed"])
        for r in recs:
            for k in ("t_glitch_ms", "t_restore_ms", "t_classify_ms", "t_total_ms", "shots_per_sec"):
                self.assertIn(k, r)
                self.assertGreaterEqual(r[k], 0.0)

        # Code 'H' is a booting GFW stall with DSOV=0 -> MUST NEVER short-circuit; must hold STALL DSOV0 HELD (rc=15)!
        rc_h, out_h, _, _ = self._run_adaptive_fake(
            "H", {"FAST_SHOT": "1", "EARLY_CLASSIFY": "1"}, budget=3
        )
        self.assertEqual(rc_h, 15, out_h)
        self.assertIn(">>> STALL DSOV0 HELD", out_h)

        # Default mode still records per-shot timing telemetry without early_closed
        rc_d, out_d, jsonl_d, _ = self._run_adaptive_fake("u,u", {"FAST_SHOT": "0"}, budget=2)
        self.assertEqual(rc_d, 0, out_d)
        self.assertIn("fast_shot=0 early_classify=0", out_d)
        recs_d = ab.parse_timing_records(str(jsonl_d))
        self.assertEqual(len(recs_d), 2)
        self.assertEqual(sum(1 for r in recs_d if r["early_closed"]), 0)

    def test_ab_speed_bench_dry_run_and_parse_logs_table(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Dry-run JSON via goldilocks_hunt bench-speed
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = gh.main(["bench-speed", "--card", "a9", "--shots", "10", "--v", "425", "--json"])
            self.assertEqual(rc, 0)
            info = json.loads(buf.getvalue())
            self.assertTrue(info["dry_run"])
            self.assertTrue(info["no_on_hold"])
            self.assertEqual([x["label"] for x in info["arms"]], ["default", "fast-shot"])
            self.assertEqual([x["budget"] for x in info["arms"]], [10, 20])
            self.assertEqual([x["run_shots"] for x in info["arms"]], [10, 10])

            # 2. Offline --parse-logs across boot log + adaptive.jsonl
            def_log = td_p / "default.log"
            def_log.write_text(
                "bench up 40s boot_id 11111111-2222-3333-4444-555555555555\n"
                "TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=155.00 t_classify_ms=4.00 t_total_ms=849.00 shots_per_sec=1.18\n"
                "TIMING n=1 step=1 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=660.00 "
                "t_restore_ms=150.00 t_classify_ms=5.00 t_total_ms=855.00 shots_per_sec=1.17\n"
                "sequence exhausted, no hold (2 shots; 2/2 this boot; SHOT CAP 2 reached)\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            fast_jl = td_p / "fast.jsonl"
            fast_jl.write_text(
                json.dumps({"n": 0, "step": 0, "kind": "under", "fast_shot": True, "early_closed": True,
                            "t_glitch_ms": 39.0, "t_vrm_ms": 3.0, "t_restore_ms": 110.0, "t_classify_ms": 1.2,
                            "t_total_ms": 153.2, "shots_per_sec": 6.53}) + "\n"
                + json.dumps({"n": 1, "step": 1, "kind": "under", "fast_shot": True, "early_closed": True,
                              "t_glitch_ms": 38.2, "t_vrm_ms": 2.8, "t_restore_ms": 108.0, "t_classify_ms": 1.1,
                              "t_total_ms": 150.1, "shots_per_sec": 6.66}) + "\n"
                + json.dumps({"record_type": "summary", "complete": True, "rc": 0, "shots": 2, "holds": 0,
                              "fast_shot": True, "boot_id": "11111111-2222-3333-4444-555555555555"}) + "\n",
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = ab.main(["--parse-logs", str(def_log), str(fast_jl)])
            self.assertEqual(rc2, 0)
            tbl = buf2.getvalue()
            self.assertIn("median ms/shot", tbl)
            self.assertIn("shots/sec", tbl)
            self.assertIn("early_closed", tbl)
            self.assertIn("5.6", tbl)

            # 3. Mocked --execute runs both arms with NO_ON_HOLD=1 and correct FAST_SHOT env
            fake_br = td_p / "fake-bootrun.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "echo 'bench up 40s boot_id 11111111-2222-3333-4444-555555555555'\n"
                "echo \"NO_ON_HOLD=$NO_ON_HOLD FAST_SHOT=$FAST_SHOT EARLY_CLASSIFY=$EARLY_CLASSIFY\" >> \"$BOOTRUN_LOG\"\n"
                "if [ \"$FAST_SHOT\" = 1 ]; then\n"
                "  echo 'TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=42.00 t_vrm_ms=3.00 t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=153.00 shots_per_sec=6.54' >> \"$BOOTRUN_LOG\"\n"
                "else\n"
                "  echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=695.00 t_vrm_ms=655.00 t_restore_ms=155.00 t_classify_ms=4.00 t_total_ms=854.00 shots_per_sec=1.17' >> \"$BOOTRUN_LOG\"\n"
                "fi\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            out_dir = td_p / "ab-logs"
            buf3 = io.StringIO()
            with mock.patch("sys.stdout", buf3):
                rc3 = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(out_dir), "--execute", "--json",
                ])
            self.assertEqual(rc3, 0, buf3.getvalue())
            res3 = json.loads(buf3.getvalue())
            self.assertEqual(len(res3["arms"]), 2)
            self.assertGreater(res3["arms"][1]["shots_per_sec"], res3["arms"][0]["shots_per_sec"])
            self.assertIn("NO_ON_HOLD=1 FAST_SHOT=0 EARLY_CLASSIFY=0", (out_dir / "arm-01-default.log").read_text())
            self.assertIn("NO_ON_HOLD=1 FAST_SHOT=1 EARLY_CLASSIFY=1", (out_dir / "arm-02-fast-shot.log").read_text())


class TestConsoleWinsObserverPicoSupportBundle(unittest.TestCase):
    def test_observe_defaults_logs_from_profile_and_allows_explicit_override(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            prof_logs = td_p / "prof-logs"
            override_logs = td_p / "override-logs"
            prof_logs.mkdir()
            override_logs.mkdir()
            (prof_logs / "boot-01.out").write_text("bench up 5s boot_id 11111111-1111-1111-1111-111111111111\n")
            (override_logs / "boot-01.out").write_text("bench up 8s boot_id 22222222-2222-2222-2222-222222222222\n")
            (override_logs / "boot-02.out").write_text("bench up 9s boot_id 33333333-3333-3333-3333-333333333333\n")
            cfg_p = td_p / "config.json"
            cfg_p.write_text(json.dumps({
                "version": 1,
                "default_profile": "labp",
                "profiles": {"labp": {"log_dir": str(prof_logs), "runner_host": "local"}},
            }), encoding="utf-8")

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p)}, clear=False):
                self.assertEqual(obs.resolve_logs_dir(None, "labp"), prof_logs.resolve())
                self.assertEqual(obs.resolve_logs_dir(override_logs, "labp"), override_logs.resolve())

                # 1. Resolved via --profile with NO --logs
                buf1 = io.StringIO()
                with mock.patch("sys.stdout", buf1):
                    rc1 = cimp_mod.main(["--profile", "labp", "observe", "--json"])
                self.assertEqual(rc1, 0)
                j1 = json.loads(buf1.getvalue())
                self.assertEqual(j1["counts"]["attempts"], 1)

                # 2. Explicit --logs overrides profile log_dir
                buf2 = io.StringIO()
                with mock.patch("sys.stdout", buf2):
                    rc2 = cimp_mod.main(["--profile", "labp", "observe", "--logs", str(override_logs), "--json"])
                self.assertEqual(rc2, 0)
                j2 = json.loads(buf2.getvalue())
                self.assertEqual(j2["counts"]["attempts"], 2)

        # 3. Host header guard checks loopback vs explicit --host
        class _FakeSrv:
            def __init__(self, bind_host, port=8766):
                self.bind_host = bind_host
                self.server_port = port

        def _check_host(bind_host, host_hdr):
            h = obs.Handler.__new__(obs.Handler)
            h.server = _FakeSrv(bind_host)
            h.headers = {"Host": host_hdr}
            return h.host_ok()

        self.assertTrue(_check_host("127.0.0.1", "localhost:8766"))
        self.assertFalse(_check_host("127.0.0.1", "10.0.0.5:8766"))
        self.assertTrue(_check_host("10.0.0.5", "10.0.0.5:8766"))
        self.assertTrue(_check_host("0.0.0.0", "bench-host:8766"))
        self.assertFalse(_check_host("0.0.0.0", "bench-host:9999"))

    def test_pico_custom_pin_validation_board_h_and_prebuilt_guard(self):
        # Valid RP2350A custom pins (i2c0 on GP4/GP5, PEX_RST=GP18, ADC=GP27)
        pins_a = cpico.validate_custom_pins("pico2_w", pin_sda=4, pin_scl=5, pin_pex_rst=18, pin_adc=27)
        self.assertTrue(pins_a["is_custom"])
        self.assertEqual(pins_a["i2c_bus"], "i2c0")
        hdr_a = cpico.render_custom_board_h("pico2_w", pin_sda=4, pin_scl=5, pin_pex_rst=18, pin_adc=27)
        self.assertIn("#define PIN_I2C_SDA 4", hdr_a)
        self.assertIn("#define PIN_I2C_SCL 5", hdr_a)
        self.assertIn("#define PIN_PEX_RST 18", hdr_a)
        self.assertIn("#define PIN_NVVDD_ADC 27", hdr_a)
        self.assertIn("#define NVVDD_ADC_BASE 26", hdr_a)

        # Valid RP2350B custom pins (i2c1 on GP2/GP3, PEX_RST=GP35, ADC=GP44)
        pins_b = cpico.validate_custom_pins("rp2350b", pin_sda=2, pin_scl=3, pin_pex_rst=35, pin_adc=44)
        self.assertTrue(pins_b["is_custom"])
        self.assertEqual(pins_b["i2c_bus"], "i2c1")
        hdr_b = cpico.render_custom_board_h("rp2350b", pin_sda=2, pin_scl=3, pin_pex_rst=35, pin_adc=44)
        self.assertIn("#define PIN_PEX_RST 35", hdr_b)
        self.assertIn("#define PIN_NVVDD_ADC 44", hdr_b)
        self.assertIn("#define NVVDD_ADC_BASE 40", hdr_b)

        # Invalid pin combinations MUST raise ValueError
        bad_cases = [
            ("pico2_w", dict(pin_sda=1, pin_scl=2)),          # GP1 is not SDA
            ("pico2_w", dict(pin_sda=0, pin_scl=3)),          # SCL on wrong I2C controller
            ("pico2_w", dict(pin_pex_rst=30)),                # out of RP2350A GP0..29
            ("pico2_w", dict(pin_adc=25)),                    # out of RP2350A ADC GP26..29
            ("rp2350b", dict(pin_adc=26)),                    # out of RP2350B ADC GP40..47
            ("rp2350b", dict(pin_pex_rst=48)),                # out of RP2350B GP0..47
            ("pico2_w", dict(pin_sda=4, pin_scl=5, pin_pex_rst=4)),  # collision
        ]
        for b, kw in bad_cases:
            with self.subTest(board=b, kw=kw):
                with self.assertRaises(ValueError):
                    cpico.validate_custom_pins(b, **kw)

        # Refuses overwriting firmware/prebuilt/ with custom pin build
        with self.assertRaises(ValueError) as ctx:
            cpico.build_firmware(
                boards=["pico2_w"], variants=["normal"], out_dir=cpico.PREBUILT_DIR,
                pin_sda=4, pin_scl=5,
            )
        self.assertIn("firmware/prebuilt/", str(ctx.exception))

    def test_support_bundle_private_mode_0600_and_zero_secret_leaks(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            logs_d = td_p / "logs"
            logs_d.mkdir()

            secret_tokens = [
                "198.51.100.42",
                "198.51.100.41",
                "00:00:5e:00:53:42",
                "00:00:5e:00:53:43",
                "9988776655443",
                "SN9876543210",
                "SuperSecretPass99",
                "bench-secret-host.internal",
                "bench-id-deadbeef01",
                "AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialValue1234567890",
                "PRIVATE_KEY_BODY_LINE_XYZ",
                "alice@bench-secret-host.internal",
                "/home/alice/private-plans/card1.json",
            ]
            (logs_d / "boot-01.log").write_text(
                "connect ssh alice@bench-secret-host.internal 198.51.100.42 mac=00:00:5e:00:53:42\n"
                "ipmi=198.51.100.41 wol=00:00:5e:00:53:43 board_serial=SN9876543210 bare=9988776655443\n"
                "SSHPASS=SuperSecretPass99 url=https://ops:SuperSecretPass99@example.invalid/repo\n"
                "key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialValue1234567890 alice@box\n"
                "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE_KEY_BODY_LINE_XYZ\n-----END OPENSSH PRIVATE KEY-----\n"
                "plan=/home/alice/private-plans/card1.json bench_id=bench-id-deadbeef01\n"
                "SHOT n=0 kind=under FUSECTRL=0xe0040000 DSOV=0x00000001\n",
                encoding="utf-8",
            )
            # Forbidden secret files inside logs_d must be skipped completely
            (logs_d / "id_ed25519").write_text("SHOULD_NEVER_BE_INCLUDED_KEY\n", encoding="utf-8")
            (logs_d / "ipmi.pass.txt").write_text("SHOULD_NEVER_BE_INCLUDED_PASS\n", encoding="utf-8")
            (logs_d / "config.json").write_text('{"raw_secret": "SHOULD_NEVER_BE_INCLUDED_CFG"}\n', encoding="utf-8")

            cfg_p = td_p / "cimp-config.json"
            cfg_p.write_text(json.dumps({
                "version": 1,
                "default_profile": "mysecretprof",
                "profiles": {
                    "mysecretprof": {
                        "bench_host": "198.51.100.42",
                        "bench_mac": "00:00:5e:00:53:42",
                        "wol_mac": "00:00:5e:00:53:43",
                        "ipmi_host": "198.51.100.41",
                        "ipmi_user": "ipmiadmin",
                        "ipmi_passfile": "/home/alice/.ipmi_pass",
                        "bench_id": "bench-id-deadbeef01",
                        "power": "ipmi",
                        "ssh_auth": "key",
                        "ssh_key": "/home/alice/.ssh/id_ed25519",
                        "log_dir": str(logs_d),
                        "cards": {"card_secret": {"gpc": "0x00000023", "smc": "SM now=70 ceiling=110"}},
                    }
                },
            }), encoding="utf-8")
            out_tgz = td_p / "out-support.tar.gz"

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p)}, clear=False):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = cimp_mod.main(["--profile", "mysecretprof", "support-bundle", "--out", str(out_tgz), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(out_tgz.is_file())
            mode = stat.S_IMODE(out_tgz.stat().st_mode)
            self.assertEqual(mode, 0o600, "support bundle archive must be 0600")

            with tarfile.open(out_tgz, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("support/manifest.json", names)
                self.assertIn("support/profile_sanitized.json", names)
                self.assertIn("support/logs/boot-01.log", names)
                for forbidden_name in ("id_ed25519", "ipmi.pass.txt", "config.json"):
                    self.assertFalse(any(n.endswith(forbidden_name) for n in names), f"{forbidden_name} must not be bundled")

                all_text = ""
                for member in tf.getmembers():
                    data = tf.extractfile(member).read().decode("utf-8")
                    all_text += "\n" + data
                for tok in secret_tokens + [
                    "SHOULD_NEVER_BE_INCLUDED_KEY",
                    "SHOULD_NEVER_BE_INCLUDED_PASS",
                    "SHOULD_NEVER_BE_INCLUDED_CFG",
                    "mysecretprof",
                    "ipmiadmin",
                    "\u2014",
                    "\u2013",
                ]:
                    self.assertNotIn(tok, all_text, f"LEAKED secret/PII token in support bundle: {tok!r}")

                manifest = json.loads(tf.extractfile("support/manifest.json").read().decode("utf-8"))
                self.assertEqual(manifest["cimp"]["core_pin_tag"], cb.CORE_PIN_TAG)
                self.assertTrue(manifest["cimp"]["core_pin_ok"])
                self.assertIn("SHOT n=0 kind=under", all_text)


class TestUIAdaptiveOnPoisonFastShotAndBurnAll(unittest.TestCase):
    def _make_ui_state(self, td_p: Path, *, groups: list[str] | None = None):
        snap_src = Path(ROOT) / "tests" / "burn_fixtures" / "synth-snap.json"
        snap_copy = td_p / "snap.json"
        snap_copy.write_bytes(snap_src.read_bytes())
        logs_d = td_p / "logs"
        logs_d.mkdir()
        cfg_p = td_p / "config.json"
        cfg_p.write_text(json.dumps({
            "version": 1,
            "default_profile": "default",
            "profiles": {
                "default": {
                    "bench_host": "bench.invalid",
                    "bench_mac": "00:00:5e:00:00:01",
                    "power": "manual",
                    "log_dir": str(logs_d),
                    "runner_host": "local",
                    "card": "t1",
                    "cards": {"t1": {"tag": "t1", "gpc": "0x00000023", "smc": "SM now=70 ceiling=110"}},
                }
            },
        }), encoding="utf-8")
        return cfg_p, snap_copy

    def test_start_hunt_passes_on_poison_continue_for_adaptive_and_optin_fast_shot(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p, snap_copy = self._make_ui_state(td_p)
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "HOME": str(td_p)}, clear=False):
                st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=str(snap_copy), start_stage=4)
                st._check_local_bench_preflight = lambda **kw: (True, "")
                st._enforce_bench_gate = lambda **kw: (True, "", {})
                st._controller_lock_busy = lambda: False

                # Find adaptive mode and one non-adaptive static mode
                idx_adapt = next(i for i, m in enumerate(ui.HUNT_MODES) if m["key"] == "adaptive")
                idx_static = next(i for i, m in enumerate(ui.HUNT_MODES) if m["key"] not in ("adaptive", "watch"))

                seen: list[list[str]] = []

                class _FakeProc:
                    pid = 51515
                    def poll(self):
                        return None

                real_popen = subprocess.Popen

                def fake_popen(cmd, **kw):
                    if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                        seen.append(list(cmd))
                        return _FakeProc()
                    return real_popen(cmd, **kw)

                with mock.patch.object(ui.subprocess, "Popen", side_effect=fake_popen):
                    # 1. Adaptive default: --on-poison continue ON, --fast-shot ON (default fast mode)
                    st.hunt_mode_idx = idx_adapt
                    self.assertTrue(st.adaptive_fast_shot)
                    self.assertTrue(st.adaptive_on_poison_continue)
                    self.assertEqual(st.advanced_options_summary(), "")
                    self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
                    cmd1 = seen[-1]
                    self.assertIn("--on-poison", cmd1)
                    self.assertEqual(cmd1[cmd1.index("--on-poison") + 1], "continue")
                    p1 = json.loads(Path(cmd1[5]).read_text(encoding="utf-8"))
                    self.assertEqual((p1.get("env") or {}).get("FAST_SHOT"), 1)
                    self.assertEqual((p1.get("env") or {}).get("EARLY_CLASSIFY"), 1)

                    # 2. Adaptive with [X] Fast Shot toggled OFF -> legacy timing, omits FAST_SHOT, shows --no-fast-shot
                    st.hunt_proc = None
                    st.toggle_adaptive_fast_shot()
                    self.assertFalse(st.adaptive_fast_shot)
                    self.assertIn("--no-fast-shot", st.advanced_options_summary())
                    self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
                    cmd2 = seen[-1]
                    p2 = json.loads(Path(cmd2[5]).read_text(encoding="utf-8"))
                    self.assertNotIn("FAST_SHOT", p2.get("env") or {})

                    # 3. Adaptive with [X] Adaptive On-Poison toggled to STOP -> omits --on-poison continue
                    st.hunt_proc = None
                    st.toggle_adaptive_on_poison()
                    self.assertFalse(st.adaptive_on_poison_continue)
                    self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
                    cmd3 = seen[-1]
                    self.assertNotIn("--on-poison", cmd3)

                    # 4. Non-adaptive static mode never auto-adds --on-poison continue
                    st.hunt_proc = None
                    st.reset_advanced_options()
                    st.hunt_mode_idx = idx_static
                    self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
                    cmd4 = seen[-1]
                    self.assertNotIn("--on-poison", cmd4)

    def test_stage6_burn_all_green_core_gates_and_no_step_without_yes(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p, snap_copy = self._make_ui_state(td_p)
            plan_src = Path(ROOT) / "tests" / "burn_fixtures" / "synth-plan.json"
            plan_copy = td_p / "plan.json"
            plan_copy.write_bytes(plan_src.read_bytes())

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p), "HOME": str(td_p)}, clear=False):
                st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=str(snap_copy), start_stage=6)
                st.plan_path = str(plan_copy)
                st.plan_sha = "a" * 64
                st.snap_sha = "b" * 64
                st.plan_synced = True
                st.preburn_brief = {
                    "groups": ["gpc_tpc", "fbp_hbm"],
                    "records": [{"row": 299, "record": "0x12345678", "chain": 0, "block": 1, "old": "0x1", "new": "0x0", "fields": ["GPC"]}],
                    "column_writes": [],
                }
                st.preburn_ready_for_stage6 = lambda: (True, "")
                st._check_verify_not_owed = lambda: (True, "")
                st._check_partial_pending_not_owed = lambda: (True, "")
                st._check_not_suspect = lambda: (True, "")
                st._check_media_functional_not_owed = lambda: (True, "")
                st._check_plan_not_abandoned = lambda: (True, "")
                st._check_local_bench_preflight = lambda **kw: (True, "")
                st._enforce_bench_gate = lambda **kw: (True, "", {})
                st._controller_lock_busy = lambda: False

                # 1. Refused without burn_all_confirmed=True
                rc_unconf = ui.run_interactive_burn_screen(st, test_row_only=False, burn_all=True, burn_all_confirmed=False)
                self.assertEqual(rc_unconf, vb.RC_REFUSED)

                # 2. Refused when Stage 5 sign-off / Stage 6 gate is NOT satisfied
                st.preburn_ready_for_stage6 = lambda: (False, "REFUSED: Stage 5 sign-off missing")
                with mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True):
                    rc_gate = ui.run_interactive_burn_screen(st, test_row_only=False, burn_all=True, burn_all_confirmed=True)
                self.assertEqual(rc_gate, vb.RC_REFUSED)
                st.preburn_ready_for_stage6 = lambda: (True, "")

                # 3. Allowed on Yellow/Extended, Red, and Combined 1-shot Green+Yellow+Red plans (with burn_all_confirmed=True)
                #    and still refused when burn_all_confirmed=False!
                for idx_t, (grp_set, col_writes) in enumerate((
                    (["gpc_tpc", "sys_pipe"], []),
                    (["speed_select", "reconfig", "col_fp64", "col_ecc", "a100_devid"],
                     [{"group": "col_ecc", "name": "OPT_ECC_EN", "row": 6, "bit": 28,
                       "delta_mask": "0x10000000", "before": "0x86500003", "after": "0x96500003"}]),
                    (["compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa",
                      "speed_select", "reconfig", "col_fp64", "col_ecc", "col_row_remap", "a100_devid"],
                     [{"group": "col_ecc", "name": "OPT_ECC_EN", "row": 6, "bit": 28,
                       "delta_mask": "0x10000000", "before": "0x86500003", "after": "0x96500003"},
                      {"group": "col_row_remap", "name": "OPT_ROW_REMAPPER_EN", "row": 48, "bit": 5,
                       "delta_mask": "0x00000020", "before": "0x000fdfd6", "after": "0x000fdff6"}]),
                )):
                    cp.clear_burnstate(cimp_mod, "default")
                    st.preburn_brief = {
                        "groups": grp_set,
                        "records": [{"row": 299, "record": "0x12345678", "chain": 0, "block": 1, "old": "0x1", "new": "0x0", "fields": ["GPC"]}],
                        "column_writes": col_writes,
                    }
                    ok_tier, why_tier = ui._stage6_plan_allows_burn_all(st)
                    self.assertTrue(ok_tier, (grp_set, why_tier))
                    # Unconfirmed still refused
                    rc_tier_unconf = ui.run_interactive_burn_screen(
                        st, test_row_only=False, burn_all=True, burn_all_confirmed=False
                    )
                    self.assertEqual(rc_tier_unconf, vb.RC_REFUSED)
                    # Confirmed passes no_step=True (never --yes)
                    tier_args: list[argparse.Namespace] = []
                    with mock.patch.object(cb, "cmd_run", side_effect=lambda _cm, a: (tier_args.append(a), vb.RC_OK)[1]), \
                         mock.patch.object(ui, "read_bench_boot_id", return_value="bid-burnall-tier-%d" % idx_t), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(sys.stdout, "isatty", return_value=True), \
                         mock.patch("builtins.input", return_value=""):
                        rc_tier = ui.run_interactive_burn_screen(
                            st, test_row_only=False, burn_all=True, burn_all_confirmed=True
                        )
                    self.assertEqual(rc_tier, vb.RC_OK, grp_set)
                    self.assertEqual(len(tier_args), 1)
                    self.assertTrue(tier_args[0].no_step)
                    self.assertFalse(getattr(tier_args[0], "yes", False))

                # 4. Allowed on Green Core with burn_all_confirmed=True -> invokes cb.cmd_run with no_step=True, never --yes
                cp.clear_burnstate(cimp_mod, "default")
                st.preburn_brief = {
                    "groups": ["gpc_tpc", "fbp_hbm"],
                    "records": [{"row": 299, "record": "0x12345678", "chain": 0, "block": 1, "old": "0x1", "new": "0x0", "fields": ["GPC"]}],
                    "column_writes": [],
                }
                seen_args: list[argparse.Namespace] = []

                def fake_cmd_run(_cm, args):
                    seen_args.append(args)
                    return vb.RC_OK

                with mock.patch.object(cb, "cmd_run", side_effect=fake_cmd_run), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-burnall-1"), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    rc_ok = ui.run_interactive_burn_screen(st, test_row_only=False, burn_all=True, burn_all_confirmed=True)
                self.assertEqual(rc_ok, vb.RC_OK)
                self.assertEqual(len(seen_args), 1)
                self.assertTrue(seen_args[0].no_step)
                self.assertFalse(seen_args[0].test_row_only)
                self.assertTrue(getattr(seen_args[0], "_ui_burn_all_confirmed", False))
                self.assertFalse(getattr(seen_args[0], "yes", False))



class TestAstra24c301dABBenchSafetyAndIndependentCaps(unittest.TestCase):
    def test_protected_hold_on_arm1_stops_before_arm2_and_withholds_speedup(self):
        """Regression: rc=15 / dsov0_mistimed / goldilocks on arm 1 MUST stop immediately."""
        for mode_name, rc_code, kind_s, extra_line, cycle_flag in (
            ("rc15_dsov0_mistimed_same_boot", 15, "dsov0_mistimed", "", []),
            ("rc15_dsov0_mistimed_cycle_between", 15, "dsov0_mistimed", "", ["--cycle-between"]),
            ("rc19_possible_hold", 19, "dsov0_unconfirmed", "POSSIBLE_DSOV0_HOLD: operator review", []),
            ("rc0_goldilocks_hold_marker", 0, "goldilocks", ">>> GOLDILOCKS HELD on card a9", []),
        ):
            with self.subTest(case=mode_name):
                with tempfile.TemporaryDirectory() as td:
                    td_p = Path(td)
                    calls_f = td_p / "calls.txt"
                    fake_br = td_p / "fake-br.sh"
                    script = (
                        "#!/bin/bash\n"
                        "echo call >> " + str(calls_f) + "\n"
                        "echo 'bench up 40s boot_id 11111111-2222-3333-4444-555555555555'\n"
                        "echo 'TIMING n=0 step=0 kind=" + kind_s
                        + " fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                    )
                    if extra_line:
                        script += "echo '" + extra_line + "' >> \"$BOOTRUN_LOG\"\n"
                    script += "exit " + str(rc_code) + "\n"
                    fake_br.write_text(script, encoding="utf-8")
                    fake_br.chmod(0o755)
                    buf = io.StringIO()
                    with mock.patch("sys.stdout", buf):
                        rc = ab.main([
                            "--card", "a9", "--shots", "20", "--v", "425",
                            "--bootrun", str(fake_br), "--log-dir", str(td_p / "logs"),
                            "--execute", "--json",
                        ] + cycle_flag)
                    self.assertNotEqual(rc, 0)
                    # Launcher MUST have been invoked ONCE only (never dispatched arm 2!).
                    self.assertEqual(len(calls_f.read_text().splitlines()), 1)
                    out = json.loads(buf.getvalue())
                    self.assertFalse(out["valid"])
                    self.assertFalse(out["speedup_claimed"])
                    self.assertEqual(len(out["arms"]), 1)
                    self.assertTrue(out["arms"][0]["protected_hold"])
                    self.assertGreaterEqual(out["arms"][0]["holds"], 1)
                    self.assertEqual(out["arms"][0]["status"], "PROTECTED_HOLD")

    def test_failed_or_incomplete_arm_stops_and_never_returns_zero(self):
        """Regression: failed rc=17 or 1/20 incomplete shots fails closed and withholds speedup."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            calls_f = td_p / "calls.txt"
            fake_br = td_p / "fake-fail.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "echo call >> " + str(calls_f) + "\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                "exit 17\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "20", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(td_p / "logs"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 17)
            self.assertEqual(len(calls_f.read_text().splitlines()), 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["valid"])
            self.assertFalse(out["speedup_claimed"])
            self.assertEqual(out["arms"][0]["status"], "FAILED")

            # Also test rc=0 but only 1 of 20 requested shots -> INCOMPLETE, stops before arm 2, rc=1
            calls_inc = td_p / "calls-inc.txt"
            fake_inc = td_p / "fake-inc.sh"
            fake_inc.write_text(
                "#!/bin/bash\n"
                "echo call >> " + str(calls_inc) + "\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_inc.chmod(0o755)
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = ab.main([
                    "--card", "a9", "--shots", "20", "--v", "425",
                    "--bootrun", str(fake_inc), "--log-dir", str(td_p / "logs2"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc2, 1)
            self.assertEqual(len(calls_inc.read_text().splitlines()), 1)
            out2 = json.loads(buf2.getvalue())
            self.assertFalse(out2["valid"])
            self.assertEqual(out2["arms"][0]["status"], "INCOMPLETE")

    def test_parse_logs_rejects_empty_second_log_or_protected_hold(self):
        """Regression: --parse-logs returns non-zero on empty second log, hold, or count mismatch."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            log_ok = td_p / "a.log"
            log_ok.write_text(
                "TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\n",
                encoding="utf-8",
            )
            log_empty = td_p / "b.log"
            log_empty.write_text("", encoding="utf-8")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main(["--parse-logs", str(log_ok), str(log_empty), "--json"])
            self.assertEqual(rc, 1)
            obj = json.loads(buf.getvalue())
            self.assertFalse(obj["valid"])
            self.assertFalse(obj["speedup_claimed"])
            self.assertEqual(obj["arms"][1]["status"], "EMPTY")

            # Text output must withhold speedup delta and print INVALID banner
            buf_txt = io.StringIO()
            with mock.patch("sys.stdout", buf_txt):
                rc_txt = ab.main(["--parse-logs", str(log_ok), str(log_empty)])
            self.assertEqual(rc_txt, 1)
            self.assertIn("COMPARISON INVALID / INCOMPLETE", buf_txt.getvalue())

            # Protected dsov0_mistimed in log B must fail closed and show holds=1
            log_hold = td_p / "hold.log"
            log_hold.write_text(
                "TIMING n=0 step=0 kind=dsov0_mistimed fast_shot=1 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=2.00 t_total_ms=155.00 shots_per_sec=6.45\n",
                encoding="utf-8",
            )
            buf_h = io.StringIO()
            with mock.patch("sys.stdout", buf_h):
                rc_h = ab.main(["--parse-logs", str(log_ok), str(log_hold), "--json"])
            self.assertEqual(rc_h, 1)
            obj_h = json.loads(buf_h.getvalue())
            self.assertFalse(obj_h["valid"])
            self.assertEqual(obj_h["arms"][1]["holds"], 1)
            self.assertEqual(obj_h["arms"][1]["status"], "PROTECTED_HOLD")

    def test_same_boot_invalidated_on_boot_id_change_and_independent_run_shots_cap(self):
        """Regression: boot_id change invalidates same-boot comparison, and RUN_SHOTS caps arm independently."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Boot change between arm 1 and arm 2 invalidates same-boot comparison
            fake_chg = td_p / "fake-bootchg.sh"
            fake_chg.write_text(
                "#!/bin/bash\n"
                "if [ \"$FAST_SHOT\" = 1 ]; then\n"
                "  echo 'boot reuse: bench GPU not clean (gfw=0x00); running power cycle'\n"
                "  echo 'bench up 22s boot_id 22222222-2222-3333-4444-555555555555'\n"
                "  for i in 0 1; do echo \"TIMING n=$i step=$i kind=under fast_shot=1 early_closed=1 t_glitch_ms=40.00 t_vrm_ms=3.00 t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=154.00 shots_per_sec=6.49\" >> \"$BOOTRUN_LOG\"; done\n"
                "else\n"
                "  echo 'bench up 40s boot_id 11111111-2222-3333-4444-555555555555'\n"
                "  for i in 0 1; do echo \"TIMING n=$i step=$i kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\" >> \"$BOOTRUN_LOG\"; done\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_chg.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "2", "--v", "425",
                    "--bootrun", str(fake_chg), "--log-dir", str(td_p / "logs-same"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 1)
            obj = json.loads(buf.getvalue())
            self.assertFalse(obj["valid"])
            self.assertTrue(obj["boot_changed"])
            self.assertFalse(obj["speedup_claimed"])
            self.assertEqual(obj["arms"][1]["status"], "BOOT_CHANGED")

            # With --cycle-between, different boot_ids are expected and valid=True
            buf_c = io.StringIO()
            with mock.patch("sys.stdout", buf_c):
                rc_c = ab.main([
                    "--card", "a9", "--shots", "2", "--v", "425", "--cycle-between",
                    "--bootrun", str(fake_chg), "--log-dir", str(td_p / "logs-cycle"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc_c, 0, buf_c.getvalue())
            obj_c = json.loads(buf_c.getvalue())
            self.assertTrue(obj_c["valid"])
            self.assertTrue(obj_c["speedup_claimed"])

            # 2. Independent RUN_SHOTS cap inside adaptive_shots.py via real tests/fake/drive.py:
            #    Even with SHOTCAP=40 and fresh boot (0 prior shots), run_shots=3 fires EXACTLY 3 shots!
            drive = os.path.join(ROOT, "tests", "fake", "drive.py")
            runner = os.path.join(RUNNER_DIR, "adaptive_shots.py")
            boot_id_f = td_p / "boot_id"
            boot_id_f.write_text("33333333-2222-3333-4444-555555555555\n", encoding="utf-8")
            jl_out = td_p / "run3.jsonl"
            cfg = json.dumps({
                "mode": "turbo",
                "min_v": 425,
                "max_v": 425,
                "budget": 40,
                "run_shots": 3,
                "fast_shot": True,
                "early_classify": True,
            })
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": str(td_p / "fake.ev"),
                "FAKE_SHOTS": ",".join(["b"] * 12),
                "FLOOR": "338",
                "SHOTCAP": "40",
                "RUN_SHOTS": "3",
                "FAST_SHOT": "1",
                "EARLY_CLASSIFY": "1",
                "GFW_WAIT": "0.25",
                "RESTORE_WAIT": "0.5",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": str(td_p / "pico.lock"),
                "ADAPT_STATE": str(td_p / "state.json"),
                "ADAPT_WIN": str(td_p / "win.json"),
                "ADAPT_JSONL": str(jl_out),
                "CIMP_BOOT_ID_PATH": str(boot_id_f),
                "CIMP_BOOT_BUDGET_PATH": str(td_p / "boot-budget.json"),
            }
            proc = subprocess.run(
                [sys.executable, drive, runner, "nw3", cfg],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            recs = ab.parse_timing_records(str(jl_out))
            self.assertEqual(len(recs), 3, proc.stdout + proc.stderr)
            for r in recs:
                phase_sum = r["t_glitch_ms"] + r["t_vrm_ms"] + r["t_restore_ms"] + r["t_classify_ms"]
                self.assertAlmostEqual(phase_sum, r["t_total_ms"], delta=1.0)
            # Terminal summary written into run3.jsonl (fast_shot=True) pairs cleanly with a matching-boot default archive
            def_jl = td_p / "def3.jsonl"
            def_rows = [
                json.dumps({"n": i, "step": i, "kind": "under", "fast_shot": False, "early_closed": False,
                            "t_glitch_ms": 40.0, "t_vrm_ms": 650.0, "t_restore_ms": 150.0, "t_classify_ms": 4.0,
                            "t_total_ms": 844.0, "shots_per_sec": 1.18})
                for i in range(3)
            ]
            def_rows.append(json.dumps({
                "record_type": "summary", "complete": True, "rc": 0, "shots": 3, "holds": 0,
                "fast_shot": False, "boot_id": "33333333-2222-3333-4444-555555555555",
            }))
            def_jl.write_text("\n".join(def_rows) + "\n", encoding="utf-8")
            buf_jl = io.StringIO()
            with mock.patch("sys.stdout", buf_jl):
                rc_jl = ab.main(["--parse-logs", str(def_jl), str(jl_out), "--shots", "3", "--json"])
            self.assertEqual(rc_jl, 0, buf_jl.getvalue())
            self.assertTrue(json.loads(buf_jl.getvalue())["valid"])


class TestAstra6135402ReplayStaleDirAndMissingBootId(unittest.TestCase):
    def test_parse_logs_rejects_runner_rc17_partial_held_rc13_unequal_counts_and_missing_completion(self):
        """Regression: terminal failures, PARTIAL HELD/rc13, unequal counts, and truncated logs fail closed."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ok1 = td_p / "ok1.log"
            ok1.write_text(
                "TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            bid = "11111111-2222-3333-4444-555555555555"
            ok2 = td_p / "ok2.log"
            ok2.write_text(
                "bench up 40s boot_id " + bid + "\n"
                "TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\n"
                "TIMING n=1 step=1 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            fast_ok1 = td_p / "fast_ok1.log"
            fast_ok1.write_text(
                "bench up 40s boot_id " + bid + "\n"
                "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=154.00 shots_per_sec=6.49\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            fail17 = td_p / "fail17.log"
            fail17.write_text(
                "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=154.00 shots_per_sec=6.49\n"
                "RESULT: STOPPED: signal received (runner rc 17)\n",
                encoding="utf-8",
            )
            partial13 = td_p / "partial13.log"
            partial13.write_text(
                "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=2.00 t_total_ms=155.00 shots_per_sec=6.45\n"
                ">>> PARTIAL HELD at step 0 shot 1: dsov=0\n"
                "end temp_raw=skipped_after_hold_or_fail runner_rc=13\n",
                encoding="utf-8",
            )
            truncated = td_p / "truncated.log"
            truncated.write_text(
                "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=154.00 shots_per_sec=6.49\n",
                encoding="utf-8",
            )

            # 1. runner rc 17 with --shots 1 -> FAILED, valid=False, rc=1
            buf1 = io.StringIO()
            with mock.patch("sys.stdout", buf1):
                rc1 = ab.main(["--parse-logs", str(ok1), str(fail17), "--shots", "1", "--json"])
            self.assertEqual(rc1, 1)
            j1 = json.loads(buf1.getvalue())
            self.assertFalse(j1["valid"])
            self.assertFalse(j1["speedup_claimed"])
            self.assertEqual(j1["arms"][1]["status"], "FAILED")

            # 2. PARTIAL HELD + rc 13 with --shots 1 -> PROTECTED_HOLD, holds>=1, valid=False, rc=1
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = ab.main(["--parse-logs", str(ok1), str(partial13), "--shots", "1", "--json"])
            self.assertEqual(rc2, 1)
            j2 = json.loads(buf2.getvalue())
            self.assertFalse(j2["valid"])
            self.assertFalse(j2["speedup_claimed"])
            self.assertEqual(j2["arms"][1]["status"], "PROTECTED_HOLD")
            self.assertGreaterEqual(j2["arms"][1]["holds"], 1)

            # 3. Unequal counts (2 vs 1) with --shots omitted -> COUNT_MISMATCH, valid=False, rc=1
            buf3 = io.StringIO()
            with mock.patch("sys.stdout", buf3):
                rc3 = ab.main(["--parse-logs", str(ok2), str(fast_ok1), "--json"])
            self.assertEqual(rc3, 1)
            j3 = json.loads(buf3.getvalue())
            self.assertFalse(j3["valid"])
            self.assertFalse(j3["speedup_claimed"])
            self.assertIn("disagree", j3["reason"])

            # 4. Missing completion evidence -> INCOMPLETE_EVIDENCE, valid=False, rc=1
            buf4 = io.StringIO()
            with mock.patch("sys.stdout", buf4):
                rc4 = ab.main(["--parse-logs", str(ok1), str(truncated), "--shots", "1", "--json"])
            self.assertEqual(rc4, 1)
            j4 = json.loads(buf4.getvalue())
            self.assertFalse(j4["valid"])
            self.assertEqual(j4["arms"][1]["status"], "INCOMPLETE_EVIDENCE")

    def test_reused_log_dir_isolates_retry_and_preserves_prior_evidence(self):
        """Regression: retry in reused dir reads only current 10 ms output and preserves prior 50 ms files."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            reused = td_p / "shared-out"
            reused.mkdir()
            stale1 = reused / "arm-01-default.jsonl"
            stale2 = reused / "arm-02-fast-shot.jsonl"
            stale_line = json.dumps({
                "n": 0, "step": 0, "kind": "under", "fast_shot": False, "early_closed": False,
                "t_glitch_ms": 10.0, "t_vrm_ms": 20.0, "t_restore_ms": 15.0, "t_classify_ms": 5.0,
                "t_total_ms": 50.0, "shots_per_sec": 20.0,
            }) + "\n"
            stale1.write_text(stale_line, encoding="utf-8")
            stale2.write_text(stale_line, encoding="utf-8")

            # Fake launcher writes fresh 10 ms to stdout ONLY (does not write ADAPT_JSONL_OUT)
            fake_br = td_p / "fake-10ms.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "echo 'bench up 40s boot_id 11111111-2222-3333-4444-555555555555'\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot='$FAST_SHOT' early_closed='$EARLY_CLASSIFY' t_glitch_ms=4.00 t_vrm_ms=2.00 t_restore_ms=3.00 t_classify_ms=1.00 t_total_ms=10.00 shots_per_sec=100.00'\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(reused),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            out = json.loads(buf.getvalue())
            self.assertTrue(out["valid"])
            self.assertTrue(out["reused_dir_isolated"])
            self.assertNotEqual(os.path.abspath(out["log_dir"]), os.path.abspath(str(reused)))
            # Must report fresh 10 ms, NOT stale 50 ms!
            self.assertAlmostEqual(out["arms"][0]["median_ms"], 10.0, places=1)
            self.assertAlmostEqual(out["arms"][1]["median_ms"], 10.0, places=1)
            # Earlier evidence in reused dir must remain 100% preserved untouched!
            self.assertEqual(stale1.read_text(encoding="utf-8"), stale_line)
            self.assertEqual(stale2.read_text(encoding="utf-8"), stale_line)

    def test_same_boot_rejects_missing_boot_ids(self):
        """Regression: same-boot comparison with missing/null boot_id fails closed and stops before arm 2."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            calls_f = td_p / "calls.txt"
            fake_nobid = td_p / "fake-nobid.sh"
            fake_nobid.write_text(
                "#!/bin/bash\n"
                "echo call >> " + str(calls_f) + "\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_nobid.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_nobid), "--log-dir", str(td_p / "logs"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 1)
            self.assertEqual(len(calls_f.read_text().splitlines()), 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["valid"])
            self.assertFalse(out["speedup_claimed"])
            self.assertTrue(out["boot_unverified"])
            self.assertEqual(out["arms"][0]["status"], "BOOT_ID_MISSING")


class TestAstra31c9960BootConflictArchivedBindingAndDirPerm(unittest.TestCase):
    def test_within_arm_boot_id_contradiction_fails_same_boot_and_cycle_between(self):
        """Regression: JSONL footer boot_id A must NEVER override launcher boot_id B."""
        boot_a = "aaaaaaaa-1111-2222-3333-444444444444"
        boot_b = "bbbbbbbb-1111-2222-3333-444444444444"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_br = td_p / "fake-conflict.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "if [ \"$FAST_SHOT\" = 1 ]; then\n"
                "  echo 'bench up 25s boot_id " + boot_b + "'\n"
                "  echo '{\"n\":0,\"step\":0,\"kind\":\"under\",\"fast_shot\":true,\"early_closed\":true,\"t_glitch_ms\":40.0,\"t_vrm_ms\":3.0,\"t_restore_ms\":110.0,\"t_classify_ms\":1.0,\"t_total_ms\":154.0,\"shots_per_sec\":6.49}' > \"$ADAPT_JSONL_OUT\"\n"
                "  echo '{\"record_type\":\"summary\",\"complete\":true,\"rc\":0,\"shots\":1,\"holds\":0,\"fast_shot\":true,\"boot_id\":\"" + boot_a + "\"}' >> \"$ADAPT_JSONL_OUT\"\n"
                "else\n"
                "  echo 'bench up 40s boot_id " + boot_a + "'\n"
                "  echo '{\"n\":0,\"step\":0,\"kind\":\"under\",\"fast_shot\":false,\"early_closed\":false,\"t_glitch_ms\":40.0,\"t_vrm_ms\":650.0,\"t_restore_ms\":150.0,\"t_classify_ms\":4.0,\"t_total_ms\":844.0,\"shots_per_sec\":1.18}' > \"$ADAPT_JSONL_OUT\"\n"
                "  echo '{\"record_type\":\"summary\",\"complete\":true,\"rc\":0,\"shots\":1,\"holds\":0,\"fast_shot\":false,\"boot_id\":\"" + boot_a + "\"}' >> \"$ADAPT_JSONL_OUT\"\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(td_p / "logs"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["valid"])
            self.assertFalse(out["speedup_claimed"])
            self.assertTrue(out["boot_changed"])
            self.assertEqual(out["arms"][1]["status"], "BOOT_ID_CONFLICT")
            self.assertEqual(out["arms"][1]["observed_boot_ids"], sorted([boot_a, boot_b]))

    def test_parse_logs_enforces_distinct_files_arm_mode_boot_policy_and_declared_count(self):
        """Regression: --parse-logs rejects same file, wrong arm mode, mismatched boot_ids, and 1-row vs 20-shot completion."""
        boot_a = "aaaaaaaa-1111-2222-3333-444444444444"
        boot_b = "bbbbbbbb-1111-2222-3333-444444444444"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            def_a = td_p / "def_a.jsonl"
            def_a.write_text(
                json.dumps({"n": 0, "step": 0, "kind": "under", "fast_shot": False, "early_closed": False,
                            "t_glitch_ms": 40.0, "t_vrm_ms": 650.0, "t_restore_ms": 150.0, "t_classify_ms": 4.0,
                            "t_total_ms": 844.0, "shots_per_sec": 1.18}) + "\n"
                + json.dumps({"record_type": "summary", "complete": True, "rc": 0, "shots": 1, "holds": 0,
                              "fast_shot": False, "boot_id": boot_a}) + "\n",
                encoding="utf-8",
            )
            def_a_copy = td_p / "def_a_copy.jsonl"
            def_a_copy.write_text(def_a.read_text(encoding="utf-8"), encoding="utf-8")

            fast_b = td_p / "fast_b.jsonl"
            fast_b.write_text(
                json.dumps({"n": 0, "step": 0, "kind": "under", "fast_shot": True, "early_closed": True,
                            "t_glitch_ms": 40.0, "t_vrm_ms": 3.0, "t_restore_ms": 110.0, "t_classify_ms": 1.0,
                            "t_total_ms": 154.0, "shots_per_sec": 6.49}) + "\n"
                + json.dumps({"record_type": "summary", "complete": True, "rc": 0, "shots": 1, "holds": 0,
                              "fast_shot": True, "boot_id": boot_b}) + "\n",
                encoding="utf-8",
            )

            # 1. Same baseline file supplied for both arms -> SAME_FILE, rc=1
            buf1 = io.StringIO()
            with mock.patch("sys.stdout", buf1):
                rc1 = ab.main(["--parse-logs", str(def_a), str(def_a), "--json"])
            self.assertEqual(rc1, 1)
            j1 = json.loads(buf1.getvalue())
            self.assertFalse(j1["valid"])
            self.assertFalse(j1["speedup_claimed"])

            # 2. Distinct baseline copy supplied as fast-shot arm -> WRONG_ARM_MODE, rc=1
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = ab.main(["--parse-logs", str(def_a), str(def_a_copy), "--json"])
            self.assertEqual(rc2, 1)
            j2 = json.loads(buf2.getvalue())
            self.assertFalse(j2["valid"])
            self.assertEqual(j2["arms"][1]["status"], "WRONG_ARM_MODE")

            # 3. Different boot IDs under default same-boot mode -> BOOT_CHANGED, rc=1; allowed with --cycle-between!
            buf3 = io.StringIO()
            with mock.patch("sys.stdout", buf3):
                rc3 = ab.main(["--parse-logs", str(def_a), str(fast_b), "--json"])
            self.assertEqual(rc3, 1)
            j3 = json.loads(buf3.getvalue())
            self.assertFalse(j3["valid"])
            self.assertTrue(j3["boot_changed"])
            self.assertEqual(j3["arms"][1]["status"], "BOOT_CHANGED")

            buf3c = io.StringIO()
            with mock.patch("sys.stdout", buf3c):
                rc3c = ab.main(["--parse-logs", str(def_a), str(fast_b), "--cycle-between", "--json"])
            self.assertEqual(rc3c, 0, buf3c.getvalue())
            self.assertTrue(json.loads(buf3c.getvalue())["valid"])

            # 4. 1 surviving timing row + completion line claiming 20 shots -> INCOMPLETE, rc=1
            trunc_def = td_p / "trunc_def.log"
            trunc_def.write_text(
                "bench up 40s boot_id " + boot_a + "\n"
                "TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 "
                "t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18\n"
                "sequence exhausted, no hold (20 shots; 20/20 this boot; SHOT CAP 20 reached)\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            trunc_fast = td_p / "trunc_fast.log"
            trunc_fast.write_text(
                "bench up 40s boot_id " + boot_a + "\n"
                "TIMING n=0 step=0 kind=under fast_shot=1 early_closed=1 t_glitch_ms=40.00 t_vrm_ms=3.00 "
                "t_restore_ms=110.00 t_classify_ms=1.00 t_total_ms=154.00 shots_per_sec=6.49\n"
                "sequence exhausted, no hold (20 shots; 20/20 this boot; SHOT CAP 20 reached)\n"
                "end temp_raw=355 runner_rc=0\n",
                encoding="utf-8",
            )
            buf4 = io.StringIO()
            with mock.patch("sys.stdout", buf4):
                rc4 = ab.main(["--parse-logs", str(trunc_def), str(trunc_fast), "--json"])
            self.assertEqual(rc4, 1)
            j4 = json.loads(buf4.getvalue())
            self.assertFalse(j4["valid"])
            self.assertFalse(j4["speedup_claimed"])
            self.assertEqual(j4["arms"][0]["status"], "INCOMPLETE")
            self.assertIn("20", j4["reason"])

    def test_prepare_run_dir_isolates_when_listdir_raises_permission_error(self):
        """Regression: PermissionError listing an existing dir must allocate a fresh subdir (never reuse)."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            reused = td_p / "unlistable-out"
            reused.mkdir()
            prior = reused / "arm-01-default.jsonl"
            prior.write_text('{"t_total_ms": 50.0}\n', encoding="utf-8")

            with mock.patch("os.listdir", side_effect=PermissionError("permission denied")):
                run_dir, isolated = ab._prepare_run_dir(str(reused))
            self.assertTrue(isolated)
            self.assertNotEqual(os.path.abspath(run_dir), os.path.abspath(str(reused)))
            self.assertTrue(os.path.isdir(run_dir))
            self.assertEqual(prior.read_text(encoding="utf-8"), '{"t_total_ms": 50.0}\n')

            # Real OS PermissionError test under UID 65534 on a 0o300 (writable+searchable, non-readable) dir
            if os.geteuid() == 0:
                import shutil
                os.chmod(td, 0o755)
                mod_dir = td_p / "mod"
                mod_dir.mkdir(mode=0o755)
                for fn in ("ab_speed_bench.py", "fast_shot.py"):
                    dst = mod_dir / fn
                    shutil.copy2(os.path.join(RUNNER_DIR, fn), dst)
                    os.chmod(dst, 0o644)
                dir300 = td_p / "uid65534-300"
                dir300.mkdir(mode=0o700)
                prior300 = dir300 / "arm-01-default.jsonl"
                prior300.write_text('{"t_total_ms": 50.0}\n', encoding="utf-8")
                os.chown(dir300, 65534, 65534)
                os.chown(prior300, 65534, 65534)
                os.chmod(dir300, 0o300)
                try:
                    probe_code = (
                        "import json, os, sys; "
                        "sys.path.insert(0, %r); "
                        "import ab_speed_bench as ab; "
                        "rd, iso = ab._prepare_run_dir(%r); "
                        "print(json.dumps({'run_dir': rd, 'isolated': iso}))"
                        % (str(mod_dir), str(dir300))
                    )
                    pr = subprocess.run(
                        [sys.executable, "-c", probe_code],
                        user=65534, group=65534, capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(pr.returncode, 0, pr.stdout + pr.stderr)
                    res_p = json.loads(pr.stdout.strip())
                    self.assertTrue(res_p["isolated"])
                    self.assertNotEqual(os.path.abspath(res_p["run_dir"]), os.path.abspath(str(dir300)))
                    self.assertTrue(os.path.isdir(res_p["run_dir"]))
                finally:
                    os.chmod(dir300, 0o700)


class TestAstra00c70faControllerModeAndDuplicateShotIds(unittest.TestCase):
    def test_controller_rejects_two_baseline_runs_as_wrong_arm_mode(self):
        """Regression: controller --execute must reject fast-shot arm emitting baseline fast_shot=False evidence."""
        boot_a = "aaaaaaaa-1111-2222-3333-444444444444"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Fake launcher ignores FAST_SHOT=1 and writes baseline fast_shot=False JSONL + summary on BOTH arms
            fake_br = td_p / "fake-both-baseline.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "echo 'bench up 40s boot_id " + boot_a + "'\n"
                "echo '{\"n\":0,\"step\":0,\"kind\":\"under\",\"fast_shot\":false,\"early_closed\":false,\"t_glitch_ms\":40.0,\"t_vrm_ms\":650.0,\"t_restore_ms\":150.0,\"t_classify_ms\":4.0,\"t_total_ms\":844.0,\"shots_per_sec\":1.18}' > \"$ADAPT_JSONL_OUT\"\n"
                "echo '{\"record_type\":\"summary\",\"complete\":true,\"rc\":0,\"shots\":1,\"holds\":0,\"fast_shot\":false,\"early_classify\":false,\"boot_id\":\"" + boot_a + "\"}' >> \"$ADAPT_JSONL_OUT\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(td_p / "logs"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc, 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["valid"])
            self.assertFalse(out["speedup_claimed"])
            self.assertEqual(out["arms"][0]["status"], "OK")
            self.assertEqual(out["arms"][1]["status"], "WRONG_ARM_MODE")
            self.assertIn("fast_shot=1", out["reason"])

    def test_duplicate_shot_ids_rejected_in_parse_logs_and_controller(self):
        """Regression: duplicate shot IDs (n=0 copied twice with 2-shot footer) fail closed in both replay and execute."""
        boot_a = "aaaaaaaa-1111-2222-3333-444444444444"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            good_def = td_p / "good_def.jsonl"
            good_def.write_text(
                json.dumps({"n": 0, "step": 0, "kind": "under", "fast_shot": False, "early_closed": False,
                            "t_glitch_ms": 40.0, "t_vrm_ms": 650.0, "t_restore_ms": 150.0, "t_classify_ms": 4.0,
                            "t_total_ms": 844.0, "shots_per_sec": 1.18}) + "\n"
                + json.dumps({"n": 1, "step": 1, "kind": "under", "fast_shot": False, "early_closed": False,
                              "t_glitch_ms": 40.0, "t_vrm_ms": 650.0, "t_restore_ms": 150.0, "t_classify_ms": 4.0,
                              "t_total_ms": 844.0, "shots_per_sec": 1.18}) + "\n"
                + json.dumps({"record_type": "summary", "complete": True, "rc": 0, "shots": 2, "holds": 0,
                              "fast_shot": False, "boot_id": boot_a}) + "\n",
                encoding="utf-8",
            )
            dup_fast = td_p / "dup_fast.jsonl"
            row0_fast = json.dumps({"n": 0, "step": 0, "kind": "under", "fast_shot": True, "early_closed": True,
                                    "t_glitch_ms": 40.0, "t_vrm_ms": 3.0, "t_restore_ms": 110.0, "t_classify_ms": 1.0,
                                    "t_total_ms": 154.0, "shots_per_sec": 6.49})
            dup_fast.write_text(
                row0_fast + "\n"
                + row0_fast + "\n"
                + json.dumps({"record_type": "summary", "complete": True, "rc": 0, "shots": 2, "holds": 0,
                              "fast_shot": True, "boot_id": boot_a}) + "\n",
                encoding="utf-8",
            )

            # 1. --parse-logs rejects duplicated shot n=0 despite 2-shot summary
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = ab.main(["--parse-logs", str(good_def), str(dup_fast), "--json"])
            self.assertEqual(rc, 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["valid"])
            self.assertFalse(out["speedup_claimed"])
            self.assertEqual(out["arms"][1]["status"], "DUPLICATE_SHOTS")
            self.assertEqual(out["arms"][1]["distinct_shots"], 1)
            self.assertEqual(out["arms"][1]["duplicate_shot_ids"], [0])

            # 2. Controller --execute also rejects duplicate shot IDs immediately on arm 1 (stops before arm 2)
            calls_f = td_p / "calls.txt"
            fake_dup = td_p / "fake-dup.sh"
            fake_dup.write_text(
                "#!/bin/bash\n"
                "echo call >> " + str(calls_f) + "\n"
                "echo 'bench up 40s boot_id " + boot_a + "'\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                "echo 'TIMING n=0 step=0 kind=under fast_shot=0 early_closed=0 t_glitch_ms=40.00 t_vrm_ms=650.00 t_restore_ms=150.00 t_classify_ms=4.00 t_total_ms=844.00 shots_per_sec=1.18' >> \"$BOOTRUN_LOG\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_dup.chmod(0o755)
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = ab.main([
                    "--card", "a9", "--shots", "2", "--v", "425",
                    "--bootrun", str(fake_dup), "--log-dir", str(td_p / "logs"),
                    "--execute", "--json",
                ])
            self.assertEqual(rc2, 1)
            self.assertEqual(len(calls_f.read_text().splitlines()), 1)
            out2 = json.loads(buf2.getvalue())
            self.assertFalse(out2["valid"])
            self.assertEqual(out2["arms"][0]["status"], "DUPLICATE_SHOTS")

    def test_controller_and_parse_logs_agree_on_early_classify_mode_mismatch(self):
        """Regression: fast_shot=True with early_classify=False fails WRONG_ARM_MODE in BOTH controller and --parse-logs."""
        boot_a = "aaaaaaaa-1111-2222-3333-444444444444"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_br = td_p / "fake-no-early.sh"
            fake_br.write_text(
                "#!/bin/bash\n"
                "echo 'bench up 40s boot_id " + boot_a + "'\n"
                "if [ \"$FAST_SHOT\" = 1 ]; then\n"
                "  echo '{\"n\":0,\"step\":0,\"kind\":\"under\",\"fast_shot\":true,\"early_closed\":false,\"t_glitch_ms\":40.0,\"t_vrm_ms\":3.0,\"t_restore_ms\":110.0,\"t_classify_ms\":2.0,\"t_total_ms\":155.0,\"shots_per_sec\":6.45}' > \"$ADAPT_JSONL_OUT\"\n"
                "  echo '{\"record_type\":\"summary\",\"complete\":true,\"rc\":0,\"shots\":1,\"holds\":0,\"fast_shot\":true,\"early_classify\":false,\"boot_id\":\"" + boot_a + "\"}' >> \"$ADAPT_JSONL_OUT\"\n"
                "else\n"
                "  echo '{\"n\":0,\"step\":0,\"kind\":\"under\",\"fast_shot\":false,\"early_closed\":false,\"t_glitch_ms\":40.0,\"t_vrm_ms\":650.0,\"t_restore_ms\":150.0,\"t_classify_ms\":4.0,\"t_total_ms\":844.0,\"shots_per_sec\":1.18}' > \"$ADAPT_JSONL_OUT\"\n"
                "  echo '{\"record_type\":\"summary\",\"complete\":true,\"rc\":0,\"shots\":1,\"holds\":0,\"fast_shot\":false,\"early_classify\":false,\"boot_id\":\"" + boot_a + "\"}' >> \"$ADAPT_JSONL_OUT\"\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_br.chmod(0o755)
            log_dir = td_p / "logs"
            buf_exec = io.StringIO()
            with mock.patch("sys.stdout", buf_exec):
                rc_exec = ab.main([
                    "--card", "a9", "--shots", "1", "--v", "425",
                    "--bootrun", str(fake_br), "--log-dir", str(log_dir),
                    "--execute", "--json",
                ])
            self.assertEqual(rc_exec, 1)
            j_exec = json.loads(buf_exec.getvalue())
            self.assertFalse(j_exec["valid"])
            self.assertFalse(j_exec["speedup_claimed"])
            self.assertEqual(j_exec["arms"][0]["status"], "OK")
            self.assertEqual(j_exec["arms"][1]["status"], "WRONG_ARM_MODE")

            # Replaying the EXACT same two files through --parse-logs must agree 1:1
            buf_rep = io.StringIO()
            with mock.patch("sys.stdout", buf_rep):
                rc_rep = ab.main([
                    "--parse-logs", j_exec["arms"][0]["jsonl"], j_exec["arms"][1]["jsonl"], "--json",
                ])
            self.assertEqual(rc_rep, 1)
            j_rep = json.loads(buf_rep.getvalue())
            self.assertFalse(j_rep["valid"])
            self.assertFalse(j_rep["speedup_claimed"])
            self.assertEqual(j_rep["arms"][0]["status"], "OK")
            self.assertEqual(j_rep["arms"][1]["status"], "WRONG_ARM_MODE")
            self.assertIn("early_classify=1", j_rep["reason"])


class TestB279FastTraceAndSmartAutoTrace(unittest.TestCase):
    def test_fast_trace_stops_at_header_count_and_handles_non_debug(self):
        class _FakeSer:
            def __init__(self, lines):
                self._lines = list(lines)
                self.timeout = 0.5
                self.written = []
                self.reads = 0

            def reset_input_buffer(self):
                pass

            def write(self, data):
                self.written.append(data)

            def flush(self):
                pass

            def read_until(self, _eol=b"\n"):
                self.reads += 1
                if self._lines:
                    return self._lines.pop(0)
                return b""

        class _FakeCard:
            def __init__(self, lines):
                self.s = _FakeSer(lines)

            def trace(self):
                raise AssertionError("fast_trace must not fall back when serial.read_until works")

        c1 = _FakeCard([
            b"trace n=4 sample_ns=240.0\n",
            b"03a0 03b0 03c0 03d0\n",
            b"\n",
        ])
        vals = fs.fast_trace(c1, fast_shot=True)
        self.assertEqual(vals, [0x03A0, 0x03B0, 0x03C0, 0x03D0])
        self.assertEqual(c1.s.written, [b"y\n"])
        self.assertEqual(c1.s.reads, 2)

        c2 = _FakeCard([b"trace: built without DEBUG\n"])
        self.assertEqual(fs.fast_trace(c2, fast_shot=True), [])
        self.assertEqual(c2.s.reads, 1)

    def test_smart_auto_trace_skips_repeat_unders_and_feeds_partial_poison_to_trough(self):
        td_ctx = tempfile.TemporaryDirectory()
        self.addCleanup(td_ctx.cleanup)
        td_p = Path(td_ctx.name)
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")

        def _run_trough(shots_csv: str, trace_env: str, budget: int):
            sub = td_p / ("run_" + (trace_env or "auto") + "_" + str(len(shots_csv)))
            sub.mkdir(exist_ok=True)
            log_p = sub / "fake.log"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": os.path.join(ROOT, "tests", "fake"),
                "FAKE_LOG": str(log_p),
                "FAKE_SHOTS": shots_csv,
                "FAKE_V": "clk=400 MHz  nvvdd=0.7500 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
                "FAKE_TRACE_DELTA": "-50",
                "FAKE_TRACE_BASE": "756",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": str(sub / "vfi-pico.lock"),
                "FLOOR": "338",
                "ADAPT_STATE": str(sub / "state.json"),
                "ADAPT_WIN": str(sub / "win.json"),
                "ADAPT_JSONL": str(sub / "adaptive.jsonl"),
                "CIMP_BOOT_BUDGET_PATH": str(sub / "budget.json"),
                "SENTINEL": "0x820410",
                "GFW_WAIT": "0.2",
                "RESTORE_WAIT": "0.5",
                "FAST_SHOT": "1",
                "EARLY_CLASSIFY": "1",
                "POISON_RESET": "1",
                "PARTIAL_CONTINUE": "1",
                "TRACE": trace_env,
            }
            cfg = json.dumps({
                "mode": "trough",
                "min_v": 338,
                "max_v": 406,
                "allow_overlap": True,
                "budget": budget,
            })
            p = subprocess.run(
                [sys.executable, drive, runner, "b279", cfg],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            return p.returncode, p.stdout + p.stderr

        # Smart auto trace: cond shot 0 skipped, calibration + first shot of each cell + partial/poison/goldilocks traced,
        # repeat clean unders at already-traced cells skipped!
        rc, out = _run_trough("u,u,u,u,u,u,u,u,p,R,g", "", budget=15)
        self.assertEqual(rc, 0, out)
        self.assertIn(">>> GOLDILOCKS HELD", out)
        self.assertNotIn("trace step 0 ", out)
        self.assertIn("outcome=partial ", out)
        self.assertIn("outcome=poison ", out)
        tr_lines = [ln for ln in out.splitlines() if ln.startswith("trace step ")]
        sh_lines = [ln for ln in out.splitlines() if ln.startswith("SHOT ")]
        self.assertGreaterEqual(len(tr_lines), 4)
        self.assertLess(len(tr_lines), len(sh_lines))

        # Explicit TRACE=1 still traces every single shot
        rc1, out1 = _run_trough("u,u,u,u,g", "1", budget=10)
        self.assertEqual(rc1, 0, out1)
        tr1 = [ln for ln in out1.splitlines() if ln.startswith("trace step ")]
        sh1 = [ln for ln in out1.splitlines() if ln.startswith("SHOT ")]
        self.assertEqual(len(tr1), len(sh1))

        # Early-closed shots (code b: GFW=0x301, DSOV=1, CRC=0x55, PLM=0xffffffff) MUST NOT trigger stall_01!
        rc_b, out_b = _run_trough("b,b,b,b,b,b,b,b,g", "", budget=12)
        self.assertEqual(rc_b, 0, out_b)
        self.assertIn(">>> GOLDILOCKS HELD", out_b)
        self.assertNotIn("stall_01", out_b)
        self.assertIn("early_closed=1", out_b)

if __name__ == "__main__":
    unittest.main()
