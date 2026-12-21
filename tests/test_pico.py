"""Offline unit and mocked/local-lock integration tests for tools/cimp/cimp_pico.py and `./cimp pico`.

No USB hardware, no SSH, no network required.
Covers canonical cardlock parity (/run/lock/vfi-pico.lock & /run/lock/vfi-burn.lock),
continuous locking across probe/reset/flash/verify, card off/parked guards, controller
lock/burnstate guards, normal-only UF2 catalog, board/build IDs, and TUI busy suppression.
"""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import fcntl
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT, "tools")
CIMP_DIR = os.path.join(ROOT, "tools", "cimp")
for d in (TOOLS_DIR, CIMP_DIR):
    if d not in sys.path:
        sys.path.insert(0, d)

import cardlock  # noqa: E402
import cimp_pico as cpico  # noqa: E402


def _make_uf2_bytes(payload: bytes, family_id: int = cpico.FAMILY_RP2350_ARM_S, *, corrupt_magic: bool = False) -> bytes:
    """Build a minimal valid 512-byte-per-block UF2 binary for offline testing."""
    chunk_sz = 256
    chunks = [payload[i:i + chunk_sz] for i in range(0, max(1, len(payload)), chunk_sz)]
    n = len(chunks)
    out = bytearray()
    for idx, ch in enumerate(chunks):
        blk = bytearray(512)
        m0 = 0xDEADBEEF if (corrupt_magic and idx == 0) else cpico.UF2_MAGIC_START0
        struct.pack_into(
            "<8I",
            blk,
            0,
            m0,
            cpico.UF2_MAGIC_START1,
            cpico.UF2_FLAG_FAMILY_ID,
            0x10000000 + idx * chunk_sz,
            len(ch),
            idx,
            n,
            family_id,
        )
        blk[32:32 + len(ch)] = ch
        struct.pack_into("<I", blk, 508, cpico.UF2_MAGIC_END)
        out.extend(blk)
    return bytes(out)


class _FakeAtomicExec:
    """Deterministic TargetExec double for offline flash_pico() tests against the atomic runner."""

    def __init__(self, runner_resp: dict, *, stderr_lines: list[str] | None = None, local: bool = True, profile: str = "", cimp_mod=None):
        self.local = local
        self.profile = profile
        self.cimp_mod = cimp_mod
        self.host_label = "fake-bench"
        self.pico_port = "/dev/ttyACM0"
        self.bench_py = sys.executable
        self._resp = dict(runner_resp)
        self._stderr = "\n".join(stderr_lines or [])
        self.requests: list[dict] = []
        self.sh_calls: list[str] = []
        self.staged: list[tuple[str, str, str]] = []

    def run_python(self, py_code: str, args=None, *, timeout=30.0):
        if args:
            try:
                self.requests.append(json.loads(args[0]))
            except Exception:
                pass
        return subprocess.CompletedProcess(["python3"], 0, stdout=json.dumps(self._resp), stderr=self._stderr)

    def run_sh(self, script: str, *, timeout=30.0):
        self.sh_calls.append(script)
        return subprocess.CompletedProcess(["bash"], 0, stdout="OK\n", stderr="")

    def stage_file(self, local_path, remote_path, *, expected_sha256):
        self.staged.append((str(local_path), str(remote_path), expected_sha256))


class TestPicoUF2AndCatalog(unittest.TestCase):
    def test_canonical_lock_paths_match_cardlock_exact(self):
        self.assertEqual(cpico.CANONICAL_PICO_LOCK, cardlock.PICO_LOCK_PATH)
        self.assertEqual(cpico.CANONICAL_BURN_LOCK, cardlock.LOCK_PATH)
        self.assertNotIn("/tmp/cimp-pico.lock", cpico._REMOTE_PROBE_PY)
        self.assertNotIn("/tmp/cimp-pico.lock", cpico._REMOTE_FLASH_PY)
        self.assertIn(cardlock.PICO_LOCK_PATH, cpico._REMOTE_PROBE_PY)
        self.assertIn(cardlock.LOCK_PATH, cpico._REMOTE_PROBE_PY)
        self.assertIn(cardlock.PICO_LOCK_PATH, cpico._REMOTE_FLASH_PY)
        self.assertIn(cardlock.LOCK_PATH, cpico._REMOTE_FLASH_PY)

    def test_repo_prebuilt_catalog_normal_only_board_and_build_pinned(self):
        cat = cpico.verify_prebuilt_catalog()
        self.assertTrue(cat["ok"], cat["errors"])
        expected_keys = {"pico2:normal", "pico2_w:normal", "rp2350b:normal"}
        self.assertEqual(set(cat["images"].keys()), expected_keys)
        shas = set()
        for key, img in cat["images"].items():
            bkey = key.split(":")[0]
            self.assertTrue(img["ok"], (key, img))
            self.assertTrue(img["is_rp2350"])
            self.assertFalse(img["is_rp2040"])
            self.assertTrue(img["is_push3"])
            self.assertFalse(img["is_debug"])
            self.assertEqual(img["program"], "pwmvid")
            self.assertEqual(img["fw_marker"], "fw=lab-psr1-push3")
            self.assertEqual(img["board_id"], cpico.BOARD_SPECS[bkey]["board_id"])
            self.assertEqual(img["build_id"], cpico.TARGET_BUILD_ID)
            shas.add(img["sha256"])
        self.assertEqual(len(shas), 3)
        self.assertEqual(list(Path(cpico.PREBUILT_DIR).glob("*-debug.uf2")), [])

    def test_inspect_uf2_rejects_rp2040_detect_corrupt_magic_non512_and_empty(self):
        with tempfile.TemporaryDirectory() as td:
            rp2040 = Path(td) / "old-rp2040.uf2"
            rp2040.write_bytes(_make_uf2_bytes(b"clk=150 MHz fw=lab-psr1-push3\n", family_id=cpico.FAMILY_RP2040))
            r1 = cpico.inspect_uf2(rp2040)
            self.assertFalse(r1["ok"])
            self.assertTrue(r1["is_rp2040"])

            det = Path(td) / "detect.uf2"
            det.write_bytes(_make_uf2_bytes(b"GA100 VFI detect\x00pwm_detect\x00"))
            r_det = cpico.inspect_uf2(det)
            self.assertFalse(r_det["ok"])
            self.assertEqual(r_det["program"], "detect")

            bad_m = Path(td) / "bad-magic.uf2"
            bad_m.write_bytes(_make_uf2_bytes(b"fw=lab-psr1-push3", corrupt_magic=True))
            self.assertFalse(cpico.inspect_uf2(bad_m)["ok"])

            trunc = Path(td) / "trunc.uf2"
            trunc.write_bytes(b"short" * 20)
            self.assertFalse(cpico.inspect_uf2(trunc)["ok"])

            stock = Path(td) / "stock.uf2"
            stock.write_bytes(_make_uf2_bytes(b"clk=150 MHz last reset: power-on\n"))
            r4 = cpico.inspect_uf2(stock)
            self.assertTrue(r4["ok"] and not r4["is_push3"])
            with self.assertRaises(ValueError):
                cpico.resolve_uf2("pico2_w", uf2_path=str(stock))
            self.assertTrue(cpico.resolve_uf2("pico2_w", uf2_path=str(stock), allow_unverified=True)["ok"])

    def test_debug_auto_install_refused_and_explicit_optin_enforced(self):
        with self.assertRaises(ValueError) as ctx:
            cpico.resolve_uf2("pico2_w", debug=True)
        self.assertIn("1.50 V", str(ctx.exception))

        self.assertEqual(cpico.main(argv=["build", "--board", "pico2_w", "--debug"]), 2)

        with tempfile.TemporaryDirectory() as td:
            dbg = Path(td) / "pico2w-debug.uf2"
            dbg.write_bytes(_make_uf2_bytes(b"clk=400 MHz fw=lab-psr1-push3-debug board=pico2_w-rp2350a build=p3-r1\x00"))
            with self.assertRaises(ValueError):
                cpico.resolve_uf2("pico2_w", uf2_path=str(dbg))
            ok = cpico.resolve_uf2("pico2_w", uf2_path=str(dbg), allow_debug=True)
            self.assertTrue(ok["ok"] and ok["is_debug"])
            with self.assertRaises(ValueError):
                cpico.resolve_uf2("rp2350b", uf2_path=str(dbg), allow_debug=True)

    def test_resolve_uf2_detects_tampered_sha256_and_fetch_https(self):
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td)
            for fn in ("manifest.json", "SHA256SUMS.txt", "pico2w-rp2350a-push3.uf2"):
                shutil.copyfile(Path(cpico.PREBUILT_DIR) / fn, pdir / fn)
            raw = bytearray((pdir / "pico2w-rp2350a-push3.uf2").read_bytes())
            raw[100] ^= 0xFF
            (pdir / "pico2w-rp2350a-push3.uf2").write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                cpico.resolve_uf2("pico2_w", uf2_dir=str(pdir))

            with self.assertRaises(ValueError):
                cpico.fetch_uf2_from_release("http://example.com/fw", "pico2w-rp2350a-push3.uf2", cache_dir=td)
            with self.assertRaises(ValueError):
                cpico.fetch_uf2_from_release("https://example.com/fw", "../evil.uf2", cache_dir=td)


class TestPicoBannerUSBAndRealLocks(unittest.TestCase):
    def test_parse_pico_banner_board_build_mismatch_and_outdated(self):
        p3 = cpico.parse_pico_banner(
            "clk=150 MHz  fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r1  last reset: power-on",
            expected_board="pico2_w",
        )
        self.assertEqual(p3["status"], "READY")
        self.assertTrue(p3["campaign_ready"] and p3["overlap_ready"])
        self.assertFalse(p3["board_mismatch"] or p3["build_outdated"])

        mis = cpico.parse_pico_banner(
            "clk=150 MHz  fw=lab-psr1-push3 board=pico2-rp2350a build=p3-r1",
            expected_board="rp2350b",
        )
        self.assertEqual(mis["status"], "BOARD_MISMATCH")
        self.assertTrue(mis["board_mismatch"] and not mis["campaign_ready"])

        old_b = cpico.parse_pico_banner(
            "clk=150 MHz  fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r0",
            expected_board="pico2_w",
        )
        self.assertTrue(old_b["build_outdated"])

        leg = cpico.parse_pico_banner("clk=400 MHz  fw=lab-psr1-push3-debug  last reset: power-on")
        self.assertEqual(leg["status"], "READY_DEBUG")
        self.assertTrue(leg["build_outdated"])

        self.assertEqual(cpico.parse_pico_banner("clk=150 MHz  fw=lab-psr1-push2")["status"], "OUTDATED")
        self.assertEqual(cpico.parse_pico_banner("clk=150 MHz  last reset: power-on")["status"], "UNPATCHED_OR_UNKNOWN")
        self.assertEqual(cpico.parse_pico_banner("")["status"], "NO_RESPONSE")

    def test_classify_usb_inventory_all_states(self):
        self.assertEqual(cpico.classify_usb_inventory("ID 2e8a:000f RP2350", [], [])["state"], "FRESH_BOOTSEL_RP2350")
        self.assertEqual(cpico.classify_usb_inventory("ID 2e8a:0003 RP2", [], [])["state"], "WRONG_CHIP_RP2040")
        self.assertEqual(cpico.classify_usb_inventory("2e8a:000f\n2e8a:000f", [], [])["state"], "MULTI_BOOTSEL_RP2350")
        self.assertEqual(cpico.classify_usb_inventory("ID 2e8a:0009 Pico", ["/dev/ttyACM0"], [])["state"], "RUNNING_CDC")
        self.assertEqual(cpico.classify_usb_inventory("ID 1d6b:0002 Hub", [], [])["state"], "NO_PICO")

    def test_real_remote_probe_and_flash_honor_canonical_pico_and_burn_locks(self):
        """Run the actual _REMOTE_PROBE_PY and _REMOTE_FLASH_PY locally against real flock locks."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pico_lk = td_p / "vfi-pico.lock"
            burn_lk = td_p / "vfi-burn.lock"
            fake_port = td_p / "fake-ttyACM0"
            fake_port.write_text("", encoding="utf-8")

            env = dict(os.environ, VFI_PICO_LOCK=str(pico_lk), VFI_BURN_LOCK=str(burn_lk))

            # 1. Held VFI_PICO_LOCK blocks _REMOTE_PROBE_PY from opening serial & blocks _REMOTE_FLASH_PY immediately
            pfd = os.open(str(pico_lk), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(pfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p1 = subprocess.run(
                    [sys.executable, "-c", cpico._REMOTE_PROBE_PY, str(fake_port), "0"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(p1.returncode, 0, p1.stderr)
                d1 = json.loads(p1.stdout)
                self.assertTrue(d1["serial"]["locked_busy"])
                self.assertIn(str(pico_lk), d1["serial"]["error"])

                req = {"port": str(fake_port), "dry_run": True, "card_parked": True}
                p2 = subprocess.run(
                    [sys.executable, "-c", cpico._REMOTE_FLASH_PY, json.dumps(req)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(p2.returncode, 0, p2.stderr)
                d2 = json.loads(p2.stdout)
                self.assertFalse(d2["ok"])
                self.assertEqual(d2["error_code"], "LOCK_BUSY")
                self.assertIn(str(pico_lk), d2["error"])
            finally:
                fcntl.flock(pfd, fcntl.LOCK_UN)
                os.close(pfd)

            # 2. Held VFI_BURN_LOCK blocks BOTH _REMOTE_PROBE_PY and _REMOTE_FLASH_PY immediately
            bfd = os.open(str(burn_lk), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(bfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p3 = subprocess.run(
                    [sys.executable, "-c", cpico._REMOTE_PROBE_PY, str(fake_port), "0"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(p3.returncode, 0, p3.stderr)
                d3 = json.loads(p3.stdout)
                self.assertTrue(d3["burn_lock_busy"])
                self.assertTrue(d3["serial"]["locked_busy"])

                req = {"port": str(fake_port), "dry_run": True, "card_parked": True}
                p4 = subprocess.run(
                    [sys.executable, "-c", cpico._REMOTE_FLASH_PY, json.dumps(req)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(p4.returncode, 0, p4.stderr)
                d4 = json.loads(p4.stdout)
                self.assertFalse(d4["ok"])
                self.assertEqual(d4["error_code"], "LOCK_BUSY")
                self.assertIn(str(burn_lk), d4["error"])
            finally:
                fcntl.flock(bfd, fcntl.LOCK_UN)
                os.close(bfd)


class TestPicoFlashFlowAndGuards(unittest.TestCase):
    def test_atomic_flash_success_already_ready_and_failure_gates(self):
        post_ok = {
            "lsusb": "Bus 001 Device 004: ID 2e8a:0009 Raspberry Pi Pico",
            "bootsel_devs": [],
            "tty_ports": ["/dev/ttyACM0"],
            "picotool": "/usr/local/bin/picotool",
            "ga100vfi": {"installed": True, "has_poison_guard": True, "has_aligned_wr32": True, "detail": "ok"},
            "host_gpu": {"modules_readable": True, "nvidia_loaded": False, "ga100_devices": [], "card_present": False, "active_driver": False},
            "serial": {
                "port": "/dev/ttyACM0",
                "locked_busy": False,
                "banner": "clk=150 MHz  fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r1  last reset: power-on",
            },
        }
        fx = _FakeAtomicExec({"ok": True, "already_ready": False, "dry_run": False, "method": "picotool", "initial_probe": post_ok, "final_probe": post_ok})
        res = cpico.flash_pico(fx, board="pico2_w", card_parked=True, log_fn=lambda _m: None)
        self.assertTrue(res["ok"] and res["status"]["campaign_ready"])
        self.assertEqual(res["method"], "picotool")
        self.assertEqual(len(fx.staged), 1)
        self.assertTrue(fx.requests[0]["card_parked"])

        # Already ready skips flash
        fx_r = _FakeAtomicExec({"ok": True, "already_ready": True, "method": "none", "initial_probe": post_ok, "final_probe": post_ok})
        res_r = cpico.flash_pico(fx_r, board="pico2_w", if_needed=True, log_fn=lambda _m: None)
        self.assertTrue(res_r["ok"] and res_r["already_ready"])

        # Powered unparked card error propagated fail-closed
        fx_unp = _FakeAtomicExec({"ok": False, "error_code": "CARD_NOT_CONFIRMED_PARKED", "error": "REFUSED: target card may be powered; re-run with --card-parked"})
        with self.assertRaises(RuntimeError) as ctx_u:
            cpico.flash_pico(fx_unp, board="pico2_w", log_fn=lambda _m: None)
        self.assertIn("--card-parked", str(ctx_u.exception))

        # Post-flash board mismatch fails closed
        post_bad = dict(post_ok, serial={"port": "/dev/ttyACM0", "locked_busy": False, "banner": "clk=150 MHz fw=lab-psr1-push3 board=rp2350b build=p3-r1"})
        fx_bm = _FakeAtomicExec({"ok": True, "already_ready": False, "dry_run": False, "method": "picotool", "initial_probe": post_ok, "final_probe": post_bad})
        with self.assertRaises(RuntimeError) as ctx_bm:
            cpico.flash_pico(fx_bm, board="pico2_w", card_parked=True, log_fn=lambda _m: None)
        self.assertIn("post-flash board mismatch", str(ctx_bm.exception))

    def test_controller_lock_refuses_flash_in_both_bench_and_local_modes(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_dir = td_p / "cfg"
            prof_dir = cfg_dir / "profiles" / "p1"
            prof_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({"version": 1, "profiles": {"p1": {}}}), encoding="utf-8")
            lk = prof_dir / "bench.lock"

            class _FakeCimp:
                def config_path(self):
                    return str(cfg_file)
                def acquire_controller_lock(self, profile):
                    raise SystemExit("REFUSED: controller bench lock busy")

            # 1. Remote bench mode blocked by controller lock
            fx_rem = _FakeAtomicExec({"ok": True}, local=False, profile="p1", cimp_mod=_FakeCimp())
            with self.assertRaises(RuntimeError) as ctx_rem:
                cpico.flash_pico(fx_rem, board="pico2_w", dry_run=True, log_fn=lambda _m: None)
            self.assertIn("controller bench lock busy", str(ctx_rem.exception))
            self.assertEqual(fx_rem.requests, [])

            # 2. --local mode ALSO blocked if an existing controller lock is actively held
            fd = os.open(str(lk), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fx_loc = _FakeAtomicExec({"ok": True}, local=True, profile="p1", cimp_mod=_FakeCimp())
                with self.assertRaises(RuntimeError) as ctx_loc:
                    cpico.flash_pico(fx_loc, board="pico2_w", dry_run=True, log_fn=lambda _m: None)
                self.assertIn("controller lock", str(ctx_loc.exception))
                self.assertEqual(fx_loc.requests, [])
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)


class TestPicoCLIAndTUIIntegration(unittest.TestCase):
    def test_cimp_pico_cli_list_and_verify_uf2(self):
        cimp_bin = os.path.join(ROOT, "cimp")
        p1 = subprocess.run([cimp_bin, "pico", "list", "--json"], capture_output=True, text=True, timeout=20)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertTrue(d1["prebuilt"]["ok"])
        self.assertEqual(sorted(d1["prebuilt"]["images"].keys()), ["pico2:normal", "pico2_w:normal", "rp2350b:normal"])

        uf2_p = os.path.join(ROOT, "firmware", "prebuilt", "pico2w-rp2350a-push3.uf2")
        p2 = subprocess.run([cimp_bin, "pico", "verify-uf2", uf2_p, "--json"], capture_output=True, text=True, timeout=20)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        d2 = json.loads(p2.stdout)
        self.assertTrue(d2["ok"] and d2["is_rp2350"] and d2["is_push3"])
        self.assertEqual(d2["program"], "pwmvid")
        self.assertEqual(d2["board_id"], "pico2_w-rp2350a")
        self.assertEqual(d2["build_id"], cpico.TARGET_BUILD_ID)

    def test_tui_pico_overlay_suppresses_probe_when_busy_or_held_even_local(self):
        import cimp_ui as ui
        st = object.__new__(ui.UIState)
        st.pico_board = "pico2_w"
        st.pico_auto_bootsel = False
        st.pico_local = True
        st.pico_status = None
        st.pico_error = ""
        st.update_applied = False
        st.activity = []
        st.status_msg = ""
        st.hunt_alive = lambda: False
        st._controller_lock_busy = lambda: False
        st.has_active_hold = lambda: False
        st._armed_or_cold_cycle_required = lambda: False
        st._verify_owed = lambda: False

        self.assertEqual(st._pico_bench_busy_reason(), "")

        # Active hunt blocks pico_refresh_status even when pico_local=True (never probes serial!)
        st.hunt_alive = lambda: True
        ok, msg = st.pico_refresh_status()
        self.assertFalse(ok)
        self.assertIn("active hunt", msg)

        # Active hold blocks pico_refresh_status
        st.hunt_alive = lambda: False
        st.has_active_hold = lambda: True
        ok2, msg2 = st.pico_refresh_status()
        self.assertFalse(ok2)
        self.assertIn("hold", msg2)

        # Post-update stale code blocks pico_refresh_status
        st.has_active_hold = lambda: False
        st.update_applied = True
        ok3, msg3 = st.pico_refresh_status()
        self.assertFalse(ok3)
        self.assertIn("restart", msg3.lower())




class TestAstraPicoRegressions(unittest.TestCase):
    def test_real_arm_check_writer_blocks_both_bench_and_local_pico_flash(self):
        """P1: real mark_boot_armed(..., reason='arm-check') (armed_boot_id) blocks BOTH remote-bench and --local flash_pico."""
        import cimp as cimp_mod
        import cimp_plan as cp

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_dir = td_p / "cfg"
            cfg_dir.mkdir(parents=True)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({"version": 1, "profiles": {"testp": {"bench_host": "bench.lan"}}}), encoding="utf-8")

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_file)}):
                cp.mark_boot_armed(cimp_mod, "testp", "a9", "boot-armcheck-7777", reason="arm-check")

                fx_bench = _FakeAtomicExec({"ok": True}, local=False, profile="testp", cimp_mod=cimp_mod)
                with self.assertRaises(RuntimeError) as ctx_b:
                    cpico.flash_pico(fx_bench, board="pico2_w", dry_run=True, card_parked=True, log_fn=lambda _m: None)
                self.assertIn("armed_boot_id", str(ctx_b.exception))
                self.assertEqual(fx_bench.requests, [])

                fx_loc1 = _FakeAtomicExec({"ok": True}, local=True, profile="testp", cimp_mod=cimp_mod)
                with self.assertRaises(RuntimeError) as ctx_l1:
                    cpico.flash_pico(fx_loc1, board="pico2_w", dry_run=True, card_parked=True, log_fn=lambda _m: None)
                self.assertIn("armed_boot_id", str(ctx_l1.exception))
                self.assertEqual(fx_loc1.requests, [])

                fx_loc2 = _FakeAtomicExec({"ok": True}, local=True, profile="", cimp_mod=None)
                with self.assertRaises(RuntimeError) as ctx_l2:
                    cpico.flash_pico(fx_loc2, board="pico2_w", dry_run=True, card_parked=True, log_fn=lambda _m: None)
                self.assertIn("armed_boot_id", str(ctx_l2.exception))
                self.assertEqual(fx_loc2.requests, [])

    def test_status_probe_holds_both_burn_and_pico_locks_during_serial_read(self):
        """P2: _REMOTE_PROBE_PY must hold BOTH burn_lock and pico_lock simultaneously throughout read_serial_banner_unlocked."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            burn_lk = td_p / "vfi-burn.lock"
            pico_lk = td_p / "vfi-pico.lock"
            fake_port = td_p / "fake-ttyACM0"
            fake_port.write_text("", encoding="utf-8")

            hook_lines = [
                "            _burn_contended = False",
                "            _pico_contended = False",
                "            try:",
                "                _fd1 = cardlock.take(burn_lock_path)",
                "                os.close(_fd1)",
                "            except BlockingIOError:",
                "                _burn_contended = True",
                "            try:",
                "                _fd2 = cardlock.take(pico_lock_path)",
                "                os.close(_fd2)",
                "            except BlockingIOError:",
                "                _pico_contended = True",
                "            serial_probe['banner'] = 'clk=150 MHz fw=lab-psr1-push3 burn_held=%s pico_held=%s' % (_burn_contended, _pico_contended)",
            ]
            marker = '            serial_probe["banner"] = read_serial_banner_unlocked(cand_port)'
            self.assertIn(marker, cpico._REMOTE_PROBE_PY)
            mod_code = "import sys\nsys.path.insert(0, %r)\nimport cardlock\n" % (TOOLS_DIR,) + cpico._REMOTE_PROBE_PY.replace(
                marker, "\n".join(hook_lines), 1
            )

            env = dict(os.environ, VFI_BURN_LOCK=str(burn_lk), VFI_PICO_LOCK=str(pico_lk))
            p = subprocess.run([sys.executable, "-c", mod_code, str(fake_port), "0"], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            d = json.loads(p.stdout)
            self.assertIn("burn_held=True pico_held=True", d["serial"]["banner"])

    def test_active_driver_appearing_during_bootsel_wait_blocks_write_both_methods(self):
        """P1: active GPU driver appearing in BOOTSEL-ready snapshot blocks BOTH picotool and mount writes."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            burn_lk = td_p / "vfi-burn.lock"
            pico_lk = td_p / "vfi-pico.lock"
            fake_uf2 = td_p / "fw.uf2"
            fake_uf2.write_bytes(b"UF2")

            inject_lines = [
                "def _spy_run(cmd, *a, **kw):",
                "    raise AssertionError('WRITE COMMAND MUST NOT EXECUTE: %r' % (cmd,))",
                "subprocess.run = _spy_run",
                "_seq = [",
                "    {",
                "        'lsusb': 'ID 2e8a:0009 Pico', 'bootsel_devs': [], 'tty_ports': ['/dev/ttyACM0'],",
                "        'picotool': '/usr/local/bin/picotool',",
                "        'ga100vfi': {'installed': True, 'has_poison_guard': True, 'has_aligned_wr32': True},",
                "        'host_gpu': {'modules_readable': True, 'nvidia_loaded': False, 'ga100_devices': [{'bdf': '0000:01:00.0', 'device': '0x20c2', 'driver': 'pci-stub'}], 'card_present': True, 'active_driver': False},",
                "        'burn_lock_busy': False, 'burn_lock_error': '', 'pico_lock_path': pico_lock_path,",
                "        'serial': {'port': '/dev/ttyACM0', 'banner': 'clk=150 MHz fw=lab-psr1-push3', 'locked_busy': False, 'error': ''},",
                "        'state': 'RUNNING_CDC',",
                "    },",
                "    {",
                "        'lsusb': 'ID 2e8a:000f RP2350', 'bootsel_devs': [{'path': '/dev/sdb1', 'label': 'RP2350', 'tran': 'usb', 'mountpoint': ''}], 'tty_ports': [],",
                "        'picotool': '/usr/local/bin/picotool',",
                "        'ga100vfi': {'installed': True, 'has_poison_guard': True, 'has_aligned_wr32': True},",
                "        'host_gpu': {'modules_readable': True, 'nvidia_loaded': True, 'ga100_devices': [{'bdf': '0000:01:00.0', 'device': '0x20c2', 'driver': 'nvidia'}], 'card_present': True, 'active_driver': True},",
                "        'burn_lock_busy': False, 'burn_lock_error': '', 'pico_lock_path': pico_lock_path,",
                "        'serial': {'port': '', 'banner': '', 'locked_busy': False, 'error': ''},",
                "        'state': 'FRESH_BOOTSEL_RP2350',",
                "    },",
                "]",
                "def _snapshot(skip_serial=False):",
                "    return _seq.pop(0) if len(_seq) > 1 else _seq[0]",
                "def probe_host_gpu():",
                "    return _seq[-1]['host_gpu']",
                "time.sleep = lambda _s: None",
            ]
            target = "burn_fd = -1"
            self.assertIn(target, cpico._REMOTE_FLASH_PY)
            mod_flash = cpico._REMOTE_FLASH_PY.replace(target, "\n".join(inject_lines) + "\n" + target, 1)

            for method in ("picotool", "mount"):
                with self.subTest(method=method):
                    req = {
                        "port": "/dev/nonexistent-tty",
                        "remote_uf2": str(fake_uf2),
                        "method": method,
                        "auto_bootsel": False,
                        "wait_bootsel_s": 5,
                        "if_needed": False,
                        "dry_run": False,
                        "card_parked": True,
                        "want_marker": "fw=lab-psr1-push3",
                        "want_board_id": "pico2_w-rp2350a",
                        "want_build_id": "p3-r1",
                        "mount_script": "echo SHOULD_NEVER_RUN",
                    }
                    env = dict(os.environ, VFI_BURN_LOCK=str(burn_lk), VFI_PICO_LOCK=str(pico_lk))
                    p = subprocess.run([sys.executable, "-c", mod_flash, json.dumps(req)], capture_output=True, text=True, env=env, timeout=15)
                    self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                    d = json.loads(p.stdout)
                    self.assertFalse(d["ok"])
                    self.assertEqual(d["error_code"], "CARD_ACTIVE_DRIVER")
                    self.assertIn("bootsel-ready", d["error"])


    def test_tui_custom_uf2_picker_validation_and_reset(self):
        import cimp_ui as ui
        st = object.__new__(ui.UIState)
        st.pico_board = "pico2_w"
        st.pico_custom_uf2 = ""
        st.activity = []
        st.status_msg = ""

        with tempfile.TemporaryDirectory() as td:
            # 1. Valid custom non-push3 RP2350 UF2 accepted & flagged
            cust = Path(td) / "my-custom.uf2"
            cust.write_bytes(_make_uf2_bytes(b"my custom rp2350 firmware\n"))
            ok1, msg1 = st.pico_set_custom_uf2(str(cust))
            self.assertTrue(ok1, msg1)
            self.assertIn("CUSTOM/UNVERIFIED", msg1)
            info1, err1 = st.pico_selected_uf2_info()
            self.assertEqual(err1, "")
            self.assertTrue(info1["is_custom"] and not info1["is_push3"])

            # 2. RP2040 custom UF2 rejected immediately
            bad2040 = Path(td) / "rp2040.uf2"
            bad2040.write_bytes(_make_uf2_bytes(b"old", family_id=cpico.FAMILY_RP2040))
            ok2, msg2 = st.pico_set_custom_uf2(str(bad2040))
            self.assertFalse(ok2)
            self.assertIn("REFUSED", msg2)

            # 3. Mismatched board_id custom UF2 rejected until [B]Board matches
            wrong_b = Path(td) / "wrong-board.uf2"
            wrong_b.write_bytes(_make_uf2_bytes(b"clk=150 MHz fw=lab-psr1-push3 board=rp2350b build=p3-r1\x00"))
            ok3, msg3 = st.pico_set_custom_uf2(str(wrong_b))
            self.assertFalse(ok3)
            self.assertIn("board=rp2350b", msg3)

            # 4. Empty path resets back to built-in normal prebuilt
            ok4, msg4 = st.pico_set_custom_uf2("")
            self.assertTrue(ok4, msg4)
            self.assertEqual(st.pico_custom_uf2, "")
            info4, err4 = st.pico_selected_uf2_info()
            self.assertEqual(err4, "")
            self.assertFalse(info4["is_custom"])
            self.assertEqual(info4["filename"], "pico2w-rp2350a-push3.uf2")

        ui_src = Path(ROOT, "tools", "cimp", "cimp_ui.py").read_text(encoding="utf-8")
        self.assertIn("[C]CustomUF2", ui_src)
        self.assertIn("FLASH CUSTOM", ui_src)


    def test_inspect_and_picker_reject_truncated_duplicate_and_inconsistent_uf2_blocks(self):
        """P1: UF2 with only block 0 of 2 declared blocks (or duplicate/inconsistent numBlocks) MUST be rejected."""
        import cimp_ui as ui

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Two-block valid RP2350 UF2 truncated cleanly at the 512-byte boundary (block 0 of 2 only!)
            two_blk = _make_uf2_bytes(b"A" * 300)
            self.assertEqual(len(two_blk), 1024)
            trunc1 = td_p / "trunc-1-of-2.uf2"
            trunc1.write_bytes(two_blk[:512])

            r1 = cpico.inspect_uf2(trunc1)
            self.assertFalse(r1["ok"])
            self.assertIn("incomplete", "; ".join(r1["errors"]))

            st = object.__new__(ui.UIState)
            st.pico_board = "pico2_w"
            st.pico_custom_uf2 = ""
            st.activity = []
            st.status_msg = ""
            ok_pick, msg_pick = st.pico_set_custom_uf2(str(trunc1))
            self.assertFalse(ok_pick)
            self.assertIn("incomplete", msg_pick)

            # 2. Duplicate block 0 repeated twice for declared ntot=2
            dup = td_p / "dup-block0.uf2"
            dup.write_bytes(two_blk[:512] + two_blk[:512])
            r2 = cpico.inspect_uf2(dup)
            self.assertFalse(r2["ok"])
            self.assertIn("duplicate", "; ".join(r2["errors"]))

            # 3. Inconsistent numBlocks (block 0 declares 2, block 1 declares 3)
            bad_ntot = bytearray(two_blk)
            struct.pack_into("<I", bad_ntot, 512 + 24, 3)
            inc = td_p / "inconsistent-ntot.uf2"
            inc.write_bytes(bytes(bad_ntot))
            r3 = cpico.inspect_uf2(inc)
            self.assertFalse(r3["ok"])
            self.assertIn("inconsistent", "; ".join(r3["errors"]))

    def test_tui_custom_picker_enter_clears_and_escape_retains_and_swap_and_status_truthful(self):
        """P1+P2: real _run_pico_overlay + _prompt_line: Esc retains, empty Enter clears, file swap during confirm blocked, empty-banner status truthful."""
        import cimp_ui as ui

        class _SeqScr:
            def __init__(self, keys):
                self._keys = list(keys)
            def getmaxyx(self):
                return (32, 120)
            def erase(self):
                pass
            def refresh(self):
                pass
            def nodelay(self, _v):
                pass
            def timeout(self, _v):
                pass
            def move(self, _y, _x):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def getch(self):
                return self._keys.pop(0) if self._keys else 27

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            uf2_a = td_p / "custom.uf2"
            bytes_a = _make_uf2_bytes(b"custom firmware image A\n")
            bytes_b = _make_uf2_bytes(b"custom firmware image B\n")
            uf2_a.write_bytes(bytes_a)
            sha_a = hashlib.sha256(bytes_a).hexdigest()

            st = object.__new__(ui.UIState)
            st.profile = "card8"
            st.eff = {"bench_host": "bench.lan"}
            st.cimp = None
            st.pico_board = "pico2_w"
            st.pico_auto_bootsel = False
            st.pico_local = True
            st.pico_custom_uf2 = str(uf2_a)
            st.pico_status = {"host": "local", "local": True, "usb": {"rp2350_bootsel": 0, "rp2040_bootsel": 0, "cdc_serial": 0, "tty_ports": [], "rp2350_vols": []}, "device_state": "NO_PICO", "picotool": "", "serial": {}, "fw": None, "ga100vfi": {}, "campaign_ready": False}
            st.pico_error = ""
            st.update_applied = False
            st.activity = []
            st.status_msg = ""
            st.hunt_alive = lambda: False
            st._controller_lock_busy = lambda: False
            st.has_active_hold = lambda: False
            st._armed_or_cold_cycle_required = lambda: False
            st._verify_owed = lambda: False
            st._disable_live_temp = lambda: None
            col = {"hdr": 0, "dim": 0, "sel": 0, "green": 0, "cyan": 0, "bar": 0, "yellow": 0, "red": 0}

            # 1. P2 #1: Real _prompt_line via _run_pico_overlay: [C] + Esc retains custom; [C] + empty Enter clears to built-in
            with mock.patch.object(ui.curses, "echo"), \
                 mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui, "_consume_bracketed_paste", return_value=(False, b"")):
                ui._run_pico_overlay(_SeqScr([ord("c"), 27, ord("q")]), st, col)
                self.assertEqual(st.pico_custom_uf2, str(uf2_a))

                ui._run_pico_overlay(_SeqScr([ord("c"), 10, ord("q")]), st, col)
                self.assertEqual(st.pico_custom_uf2, "")

            # 2. P1 #3: File swapped from A -> B while confirmation prompt is open MUST refuse before flash_pico runs
            st.pico_custom_uf2 = str(uf2_a)
            flash_called = []

            def swap_during_confirm(*_a, **_kw):
                uf2_a.write_bytes(bytes_b)
                return "FLASH CUSTOM"

            with mock.patch.object(ui, "_call_prompt", side_effect=swap_during_confirm), \
                 mock.patch.object(ui.cpico, "flash_pico", side_effect=lambda *a, **kw: flash_called.append((a, kw))):
                ui._run_pico_overlay(_SeqScr([ord("f"), ord("q")]), st, col)
            self.assertEqual(flash_called, [])
            self.assertIn("changed while confirmation prompt was open", st.status_msg)

            # Direct cpico.flash_pico(expected_sha256=sha_a) also refuses B!
            fx_dir = _FakeAtomicExec({"ok": True})
            with self.assertRaises(ValueError) as ctx_swap:
                cpico.flash_pico(fx_dir, board="pico2_w", uf2_path=str(uf2_a), allow_unverified=True, expected_sha256=sha_a, log_fn=lambda _m: None)
            self.assertIn("changed since approval", str(ctx_swap.exception))
            self.assertEqual(fx_dir.staged, [])

            # 3. P2 #2: Custom UF2 returning live_verified=False (empty banner) MUST NOT log "live-verified"
            uf2_a.write_bytes(bytes_a)
            fake_unv_res = {
                "ok": True,
                "already_ready": False,
                "live_verified": False,
                "status": {
                    "host": "local", "local": True,
                    "usb": {"rp2350_bootsel": 0, "rp2040_bootsel": 0, "cdc_serial": 1, "tty_ports": ["/dev/ttyACM0"], "rp2350_vols": []},
                    "device_state": "RUNNING_CDC", "picotool": "",
                    "serial": {"port": "/dev/ttyACM0", "banner": "", "locked_busy": False, "error": ""},
                    "fw": {"raw": "", "fw_marker": "", "board_id": "", "build_id": "", "status": "NO_RESPONSE", "note": "no response"},
                    "ga100vfi": {}, "campaign_ready": False,
                },
            }
            with mock.patch.object(ui, "_call_prompt", return_value="FLASH CUSTOM"), \
                 mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui.curses, "endwin"), \
                 mock.patch.object(ui, "_set_bracketed_paste"), \
                 mock.patch.object(ui.cpico, "flash_pico", return_value=fake_unv_res), \
                 mock.patch("builtins.input", return_value=""):
                ui._run_pico_overlay(_SeqScr([ord("f"), ord("q")]), st, col)
            self.assertNotIn("live-verified", st.status_msg)
            self.assertIn("unverified:", st.status_msg)
            self.assertIn("campaign_ready=NO", st.status_msg)


    def test_private_per_op_staging_and_target_digest_check_under_locks(self):
        """P1: equal-PID controllers get distinct private staging paths carrying expected_sha256, and target checks digest under held locks."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            u_a = td_p / "a.uf2"
            u_b = td_p / "b.uf2"
            b_a = _make_uf2_bytes(b"custom image alpha\n")
            b_b = _make_uf2_bytes(b"custom image beta\n")
            u_a.write_bytes(b_a)
            u_b.write_bytes(b_b)
            sha_a = hashlib.sha256(b_a).hexdigest()
            sha_b = hashlib.sha256(b_b).hexdigest()

            post_cust = {
                "lsusb": "ID 2e8a:0009 Pico", "bootsel_devs": [], "tty_ports": ["/dev/ttyACM0"],
                "picotool": "/usr/local/bin/picotool", "ga100vfi": {},
                "host_gpu": {"modules_readable": True, "nvidia_loaded": False, "ga100_devices": [], "card_present": False, "active_driver": False},
                "serial": {"port": "/dev/ttyACM0", "locked_busy": False, "banner": ""},
            }
            fx1 = _FakeAtomicExec({"ok": True, "already_ready": False, "dry_run": False, "method": "picotool", "initial_probe": post_cust, "final_probe": post_cust})
            fx2 = _FakeAtomicExec({"ok": True, "already_ready": False, "dry_run": False, "method": "picotool", "initial_probe": post_cust, "final_probe": post_cust})

            cpico.flash_pico(fx1, board="pico2_w", uf2_path=str(u_a), allow_unverified=True, log_fn=lambda _m: None)
            cpico.flash_pico(fx2, board="pico2_w", uf2_path=str(u_b), allow_unverified=True, log_fn=lambda _m: None)

            # Distinct private staging paths despite identical os.getpid()!
            self.assertNotEqual(fx1.staged[0][1], fx2.staged[0][1])
            self.assertIn("/tmp/cimp-pico-stage-", fx1.staged[0][1])
            self.assertEqual(fx1.requests[0]["expected_sha256"], sha_a)
            self.assertEqual(fx2.requests[0]["expected_sha256"], sha_b)

            # Target-side _REMOTE_FLASH_PY checks staged file digest under held locks BEFORE writing!
            burn_lk = td_p / "vfi-burn.lock"
            pico_lk = td_p / "vfi-pico.lock"
            st_dir = td_p / "stage_op"
            st_dir.mkdir(mode=0o700)
            st_uf2 = st_dir / "fw.uf2"
            st_uf2.write_bytes(b_b)  # Tampered/swapped bytes on target != sha_a!

            inject_lines = [
                "def _spy_run(cmd, *a, **kw):",
                "    raise AssertionError('WRITE COMMAND MUST NOT EXECUTE: %r' % (cmd,))",
                "subprocess.run = _spy_run",
                "def _snapshot(skip_serial=False):",
                "    return {",
                "        'lsusb': 'ID 2e8a:000f RP2350', 'bootsel_devs': [{'path': '/dev/sdb1', 'label': 'RP2350', 'tran': 'usb', 'mountpoint': ''}], 'tty_ports': [],",
                "        'picotool': '/usr/local/bin/picotool', 'ga100vfi': {},",
                "        'host_gpu': {'modules_readable': True, 'nvidia_loaded': False, 'ga100_devices': [], 'card_present': False, 'active_driver': False},",
                "        'burn_lock_busy': False, 'burn_lock_error': '', 'pico_lock_path': pico_lock_path,",
                "        'serial': {'port': '', 'banner': '', 'locked_busy': False, 'error': ''}, 'state': 'FRESH_BOOTSEL_RP2350',",
                "    }",
                "def probe_host_gpu():",
                "    return {'modules_readable': True, 'nvidia_loaded': False, 'ga100_devices': [], 'card_present': False, 'active_driver': False}",
            ]
            mod_flash = cpico._REMOTE_FLASH_PY.replace("burn_fd = -1", "\n".join(inject_lines) + "\nburn_fd = -1", 1)
            req = {
                "port": "/dev/nonexistent", "remote_uf2": str(st_uf2), "remote_stage_dir": str(st_dir),
                "expected_sha256": sha_a, "method": "picotool", "auto_bootsel": False, "wait_bootsel_s": 0,
                "if_needed": False, "dry_run": False, "card_parked": True, "mount_script": "echo NO",
            }
            env = dict(os.environ, VFI_BURN_LOCK=str(burn_lk), VFI_PICO_LOCK=str(pico_lk))
            p = subprocess.run([sys.executable, "-c", mod_flash, json.dumps(req)], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            d = json.loads(p.stdout)
            self.assertFalse(d["ok"])
            self.assertEqual(d["error_code"], "STAGED_SHA_MISMATCH")

    def test_release_fallback_enforces_expected_sha256_and_unknown_serial_not_live_verified(self):
        """P2: release download fallback checks caller expected_sha256; unrecognized serial text sets live_verified=False & not campaign ready."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            empty_pre = td_p / "empty_pre"
            empty_pre.mkdir()
            empty_cache = td_p / "empty_cache"
            empty_cache.mkdir()

            uf2_b = _make_uf2_bytes(b"clk=150 MHz fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r1\x00")
            sha_rel = hashlib.sha256(uf2_b).hexdigest()
            sums_b = ("%s  pico2w-rp2350a-push3.uf2\n" % sha_rel).encode("utf-8")

            class _Resp:
                def __init__(self, b: bytes):
                    self._buf = io.BytesIO(b)
                def read(self, n=-1):
                    return self._buf.read(n)
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False

            def fake_urlopen(url, timeout=20):
                return _Resp(sums_b if url.endswith("SHA256SUMS.txt") else uf2_b)

            with mock.patch.object(cpico, "PREBUILT_DIR", str(empty_pre)), \
                 mock.patch.object(cpico, "default_cache_dir", return_value=empty_cache), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                with self.assertRaises(ValueError) as ctx_rel:
                    cpico.resolve_uf2("pico2_w", release_url="https://example.com/rel", expected_sha256="0" * 64)
            self.assertIn("does not match approved sha256", str(ctx_rel.exception))

            # P2: unrecognized serial reply "boot complete" on custom UF2 -> live_verified=False, campaign_ready=False, truthful logs!
            cust_f = td_p / "cust.uf2"
            cust_f.write_bytes(_make_uf2_bytes(b"custom firmware payload\n"))
            post_boot = {
                "lsusb": "ID 2e8a:0009 Pico", "bootsel_devs": [], "tty_ports": ["/dev/ttyACM0"],
                "picotool": "/usr/local/bin/picotool", "ga100vfi": {},
                "host_gpu": {"modules_readable": True, "nvidia_loaded": False, "ga100_devices": [], "card_present": False, "active_driver": False},
                "serial": {"port": "/dev/ttyACM0", "locked_busy": False, "banner": "boot complete"},
            }
            fx = _FakeAtomicExec({"ok": True, "already_ready": False, "dry_run": False, "method": "picotool", "initial_probe": post_boot, "final_probe": post_boot})
            logs: list[str] = []
            res = cpico.flash_pico(fx, board="pico2_w", uf2_path=str(cust_f), allow_unverified=True, log_fn=logs.append)
            self.assertTrue(res["ok"])
            self.assertFalse(res["live_verified"])
            self.assertEqual(res["status"]["fw"]["status"], "UNPATCHED_OR_UNKNOWN")
            self.assertFalse(res["status"]["campaign_ready"])
            joined = "\n".join(logs)
            self.assertNotIn("VERIFIED LIVE PICO", joined)
            self.assertNotIn("PICO READY FOR CAMPAIGN", joined)
            self.assertIn("PICO NOT CAMPAIGN-READY", joined)

    def test_inspect_uf2_rejects_incomplete_extension_tagged_secondary_group(self):
        """P2: extension-tagged (0x8000) secondary UF2 group with only 1 of 2 blocks MUST be rejected while NOT_MAIN_FLASH passes."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Primary ARM-S block 0 of 1 (complete)
            prim = _make_uf2_bytes(b"primary payload\n")
            # Secondary flashable group (0x12345678) with extension tag flag 0x8000, declaring 2 blocks but only block 0 present!
            sec_blk = bytearray(512)
            struct.pack_into(
                "<8I", sec_blk, 0,
                cpico.UF2_MAGIC_START0, cpico.UF2_MAGIC_START1,
                cpico.UF2_FLAG_FAMILY_ID | 0x8000,
                0x10010000, 16, 0, 2, 0x12345678,
            )
            struct.pack_into("<I", sec_blk, 508, cpico.UF2_MAGIC_END)
            bad_sec = td_p / "bad-ext-secondary.uf2"
            bad_sec.write_bytes(prim + bytes(sec_blk))
            r_bad = cpico.inspect_uf2(bad_sec)
            self.assertFalse(r_bad["ok"])
            self.assertIn("incomplete", "; ".join(r_bad["errors"]))

            # Non-main-flash metadata block (0x00000001) + complete primary ARM-S passes
            meta_blk = bytearray(512)
            struct.pack_into(
                "<8I", meta_blk, 0,
                cpico.UF2_MAGIC_START0, cpico.UF2_MAGIC_START1,
                cpico.UF2_FLAG_FAMILY_ID | 0x00000001,
                0x0, 16, 0, 2, 0x12345678,
            )
            struct.pack_into("<I", meta_blk, 508, cpico.UF2_MAGIC_END)
            ok_meta = td_p / "ok-not-main-flash.uf2"
            ok_meta.write_bytes(prim + bytes(meta_blk))
            r_ok = cpico.inspect_uf2(ok_meta)
            self.assertTrue(r_ok["ok"], r_ok["errors"])



    def test_release_download_rejects_wrong_board_and_never_poisons_cache_on_refusal(self):
        """Regression: wrong-board release image refused in resolver & CLI fetch; rejected digest leaves cache clean/intact."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            empty_pre = td_p / "empty_pre"
            empty_pre.mkdir()
            cache_dir = td_p / "cache"
            cache_dir.mkdir()

            rp2350b_real = (Path(cpico.PREBUILT_DIR) / "rp2350b-push3.uf2").read_bytes()
            pico2w_real = (Path(cpico.PREBUILT_DIR) / "pico2w-rp2350a-push3.uf2").read_bytes()
            sha_b = hashlib.sha256(rp2350b_real).hexdigest()
            sha_w = hashlib.sha256(pico2w_real).hexdigest()

            class _Resp:
                def __init__(self, b: bytes):
                    self._buf = io.BytesIO(b)
                def read(self, n=-1):
                    return self._buf.read(n)
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False

            # Case 1 (P1): release serves genuine rp2350b image under pico2w filename with matching SHA256SUMS!
            sums_wrong_board = ("%s  pico2w-rp2350a-push3.uf2\n" % sha_b).encode("utf-8")
            def urlopen_wrong_board(url, timeout=20):
                return _Resp(sums_wrong_board if url.endswith("SHA256SUMS.txt") else rp2350b_real)

            with mock.patch.object(cpico, "PREBUILT_DIR", str(empty_pre)), \
                 mock.patch.object(cpico, "default_cache_dir", return_value=cache_dir), \
                 mock.patch("urllib.request.urlopen", side_effect=urlopen_wrong_board):
                with self.assertRaises(ValueError) as ctx1:
                    cpico.resolve_uf2("pico2_w", release_url="https://example.com/rel")
                self.assertIn("board='rp2350b', expected 'pico2_w-rp2350a'", str(ctx1.exception))
                # Cache MUST remain completely empty after refusal!
                self.assertEqual(list(cache_dir.iterdir()), [])

                # Direct CLI `fetch --board pico2_w` MUST also refuse!
                rc = cpico.main(argv=["fetch", "--board", "pico2_w", "--release-url", "https://example.com/rel"])
                self.assertEqual(rc, 2)
                self.assertEqual(list(cache_dir.iterdir()), [])

            # Case 2 (P2): genuine matching-board pico2w image with wrong expected_sha256 MUST NOT publish to empty cache
            sums_good = ("%s  pico2w-rp2350a-push3.uf2\n" % sha_w).encode("utf-8")
            def urlopen_good(url, timeout=20):
                return _Resp(sums_good if url.endswith("SHA256SUMS.txt") else pico2w_real)

            with mock.patch.object(cpico, "PREBUILT_DIR", str(empty_pre)), \
                 mock.patch.object(cpico, "default_cache_dir", return_value=cache_dir), \
                 mock.patch("urllib.request.urlopen", side_effect=urlopen_good):
                with self.assertRaises(ValueError) as ctx2:
                    cpico.resolve_uf2("pico2_w", release_url="https://example.com/rel", expected_sha256="f" * 64)
                self.assertIn("does not match approved sha256", str(ctx2.exception))
                # Initially empty cache stays empty, so ordinary lookup without release_url does NOT see rejected bytes!
                self.assertEqual(list(cache_dir.iterdir()), [])
                with self.assertRaises(FileNotFoundError):
                    cpico.resolve_uf2("pico2_w")

            # Case 3 (P2): existing cache entry retains its exact original bytes when a direct fetch is refused
            existing_dst = cache_dir / "pico2w-rp2350a-push3.uf2"
            orig_bytes = b"ORIGINAL_CACHE_SENTINEL"
            existing_dst.write_bytes(orig_bytes)
            with mock.patch("urllib.request.urlopen", side_effect=urlopen_good):
                with self.assertRaises(ValueError):
                    cpico.fetch_uf2_from_release(
                        "https://example.com/rel",
                        "pico2w-rp2350a-push3.uf2",
                        cache_dir=cache_dir,
                        expected_marker="fw=lab-psr1-push3",
                        expected_board_id="pico2_w-rp2350a",
                        expected_sha256="f" * 64,
                    )
            self.assertEqual(existing_dst.read_bytes(), orig_bytes)
            self.assertEqual([p.name for p in cache_dir.iterdir()], ["pico2w-rp2350a-push3.uf2"])

    def test_inspect_uf2_requires_nonempty_main_flash_arm_s_and_ignores_metadata_identity(self):
        """Regression: metadata-only or zero-byte ARM-S rejected; identity derived strictly from main-flash ARM-S data."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)

            # 1. ARM-S block marked NOT_MAIN_FLASH (0x00000001) carrying forged push3 markers -> MUST FAIL!
            fake_ident = b"clk=150 MHz fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r1\x00"
            meta_arm_s = bytearray(512)
            struct.pack_into(
                "<8I", meta_arm_s, 0,
                cpico.UF2_MAGIC_START0, cpico.UF2_MAGIC_START1,
                cpico.UF2_FLAG_FAMILY_ID | 0x00000001,
                0x10000000, len(fake_ident), 0, 2, cpico.FAMILY_RP2350_ARM_S,
            )
            meta_arm_s[32 : 32 + len(fake_ident)] = fake_ident
            struct.pack_into("<I", meta_arm_s, 508, cpico.UF2_MAGIC_END)
            f_meta_only = td_p / "meta-only-arm-s.uf2"
            f_meta_only.write_bytes(bytes(meta_arm_s))
            r_mo = cpico.inspect_uf2(f_meta_only)
            self.assertFalse(r_mo["ok"])
            self.assertFalse(r_mo["is_rp2350"])
            self.assertEqual(r_mo["fw_marker"], "")
            self.assertEqual(r_mo["board_id"], "")
            self.assertIn("no nonempty main-flash payload", "; ".join(r_mo["errors"]))

            # 2. Zero-byte main-flash ARM-S block -> MUST FAIL!
            zero_arm_s = bytearray(512)
            struct.pack_into(
                "<8I", zero_arm_s, 0,
                cpico.UF2_MAGIC_START0, cpico.UF2_MAGIC_START1,
                cpico.UF2_FLAG_FAMILY_ID,
                0x10000000, 0, 0, 1, cpico.FAMILY_RP2350_ARM_S,
            )
            struct.pack_into("<I", zero_arm_s, 508, cpico.UF2_MAGIC_END)
            f_zero = td_p / "zero-byte-arm-s.uf2"
            f_zero.write_bytes(bytes(zero_arm_s))
            r_z = cpico.inspect_uf2(f_zero)
            self.assertFalse(r_z["ok"])
            self.assertIn("no nonempty main-flash payload", "; ".join(r_z["errors"]))

            # 3. Complete valid main-flash ARM-S image + NOT_MAIN_FLASH metadata block carrying spoofed identity:
            #    image stays valid (legitimate metadata preserved), AND identity comes ONLY from main-flash ARM-S!
            prim_custom = _make_uf2_bytes(b"clean custom payload without markers\n")
            f_spoof = td_p / "prim-plus-meta-spoof.uf2"
            f_spoof.write_bytes(prim_custom + bytes(meta_arm_s))
            r_sp = cpico.inspect_uf2(f_spoof)
            self.assertTrue(r_sp["ok"], r_sp["errors"])
            self.assertTrue(r_sp["is_rp2350"])
            self.assertEqual(r_sp["fw_marker"], "")
            self.assertEqual(r_sp["board_id"], "")
            self.assertEqual(r_sp["build_id"], "")


if __name__ == "__main__":
    unittest.main()
