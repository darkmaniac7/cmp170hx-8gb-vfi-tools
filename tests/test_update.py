"""Offline unit and local-git integration tests for tools/cimp/cimp_update.py.

Uses temporary local bare/clone git repositories; zero network access required.
Covers pre-pull frozen core pin verification, continuous bench/repo lock mutual
exclusion, burnstate idle checks, URL credential redaction, and TUI restart lockout.
"""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP_DIR = os.path.join(ROOT, "tools", "cimp")
if CIMP_DIR not in sys.path:
    sys.path.insert(0, CIMP_DIR)

import cimp_burn as cburn  # noqa: E402
import cimp_update as cupd  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = "tester"
    env["GIT_AUTHOR_EMAIL"] = "tester@localhost"
    env["GIT_COMMITTER_NAME"] = "tester"
    env["GIT_COMMITTER_EMAIL"] = "tester@localhost"
    p = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, env=env, check=True)
    return p.stdout.strip()


def _copy_frozen_core_files(dest_repo: Path) -> None:
    """Copy all 18 real pinned frozen core files into a disposable test repository."""
    for rel in cburn.FROZEN_CORE_SHA256:
        src = Path(ROOT) / rel
        dst = dest_repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)


def _make_bare_and_clone(td: Path, *, with_frozen_core: bool = True) -> tuple[Path, Path, Path]:
    """Create a bare origin repo, an upstream writer clone, and a user clone on `main`."""
    if _HW_GUARD.landlock_blocks_reparenting():
        raise unittest.SkipTest(
            "Landlock ABI 1 (kernels 5.13-5.18) denies every cross-directory rename or link, which git object "
            "writes need; run the updater repo tests on kernel 5.19 or newer"
        )
    bare = td / "origin.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")

    writer = td / "writer"
    _git(td, "clone", str(bare), str(writer))
    _git(writer, "checkout", "-B", "main")
    (writer / "README.md").write_text("v1\n", encoding="utf-8")
    if with_frozen_core:
        _copy_frozen_core_files(writer)
    _git(writer, "add", ".")
    _git(writer, "commit", "-m", "initial")
    _git(writer, "push", "-u", "origin", "main")

    user = td / "user"
    _git(td, "clone", "-b", "main", str(bare), str(user))
    return bare, writer, user


def _isolated_cimp_env(td: Path) -> dict[str, str]:
    cfg_dir = td / "cimp_cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = cfg_dir / "config.json"
    cfg_file.write_text(json.dumps({"version": 1, "profiles": {"testp": {}}}), encoding="utf-8")
    return {
        "CIMP_CONFIG": str(cfg_file),
        "VFI_PICO_LOCK": str(td / "no-pico.lock"),
        "VFI_BURN_LOCK": str(td / "no-burn.lock"),
    }


class TestLocalBuildInfoAndRedaction(unittest.TestCase):
    def test_real_repo_and_non_git_dir(self):
        info = cupd.local_build_info()
        self.assertTrue(info["is_git"])
        self.assertEqual(info["version"], cupd.APP_VERSION)
        self.assertGreater(info["build_num"], 0)
        self.assertEqual(len(info["git_sha"]), 7)
        self.assertIn("b%d" % info["build_num"], info["display"])
        self.assertIn(info["git_sha"], info["display"])

        with tempfile.TemporaryDirectory() as td:
            ng = cupd.local_build_info(td)
            self.assertFalse(ng["is_git"])
            self.assertEqual(ng["build_num"], 0)
            self.assertEqual(ng["display"], "v%s" % cupd.APP_VERSION)

    def test_dirty_flag_and_commit_count_increment(self):
        with tempfile.TemporaryDirectory() as td:
            _, _, user = _make_bare_and_clone(Path(td), with_frozen_core=False)
            b1 = cupd.local_build_info(user)
            self.assertEqual(b1["build_num"], 1)
            self.assertFalse(b1["dirty"])
            self.assertNotIn("*", b1["display"])

            (user / "README.md").write_text("modified\n", encoding="utf-8")
            b2 = cupd.local_build_info(user)
            self.assertTrue(b2["dirty"])
            self.assertIn("*)", b2["display"])

    def test_url_credentials_redacted_across_version_check_update_and_errors(self):
        secret = "ghp_SyntheticSecretToken999"
        cred_url = "https://alice:%s@github.com/example-org/example-repo.git" % secret
        self.assertEqual(cupd.redact_url(cred_url), "https://github.com/example-org/example-repo.git")
        self.assertNotIn(secret, cupd.redact_text("fatal: could not read from %s" % cred_url))

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, _, user = _make_bare_and_clone(td_p, with_frozen_core=False)
            _git(user, "remote", "set-url", "origin", cred_url)

            # 1. local_build_info & version --json must never expose credentials
            loc = cupd.local_build_info(user)
            self.assertEqual(loc["origin_url"], "https://github.com/example-org/example-repo.git")
            self.assertNotIn(secret, json.dumps(loc))

            # 2. check_for_update offline/error output must never expose credentials
            def fake_fail_git(repo_dir, args, timeout=4.0, text=True):
                if args and args[0] == "ls-remote":
                    return subprocess.CompletedProcess(
                        ["git"], 128, stdout="", stderr="fatal: unable to access '%s': Failed to connect\n" % cred_url
                    )
                return subprocess.run(["git", "-C", str(repo_dir)] + list(args), capture_output=True, text=text, timeout=timeout)

            with mock.patch.object(cupd, "_run_git", side_effect=fake_fail_git):
                with mock.patch.object(cupd, "_query_github_api_head", side_effect=OSError("offline")):
                    chk = cupd.check_for_update(user, force=True)
            dump_chk = json.dumps(chk)
            self.assertNotIn(secret, dump_chk)
            self.assertNotIn("alice:", dump_chk)
            self.assertEqual(chk["remote_url"], "https://github.com/example-org/example-repo.git")

            # 3. apply_update logs and error messages must never expose credentials
            logs: list[str] = []
            with mock.patch.dict(os.environ, _isolated_cimp_env(td_p)):
                with mock.patch.object(cupd, "_run_git", side_effect=lambda rd, args, timeout=4.0, text=True: (
                    subprocess.CompletedProcess(["git"], 128, stdout="", stderr="fatal: unable to access '%s'\n" % cred_url)
                    if args and args[0] == "fetch"
                    else subprocess.run(["git", "-C", str(rd)] + list(args), capture_output=True, text=text, timeout=timeout)
                )):
                    with self.assertRaises(RuntimeError) as ctx_err:
                        cupd.apply_update(user, verify_core_pin=False, log_fn=logs.append)
            self.assertNotIn(secret, str(ctx_err.exception))
            self.assertNotIn(secret, "\n".join(logs))


class TestPrePullCorePinAndLocks(unittest.TestCase):
    def test_pre_pull_core_pin_blocks_tampered_and_missing_core_leaving_head_intact(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            env = _isolated_cimp_env(td_p)

            # 1. Clean non-pinned update passes all 18 pre-pull + post-merge pins
            (writer / "README.md").write_text("v2\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "clean docs update")
            _git(writer, "push", "origin", "main")
            good_sha = _git(writer, "rev-parse", "HEAD")

            with mock.patch.dict(os.environ, env):
                res = cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertTrue(res["ok"] and res["updated"] and res["core_pin_ok"])
            self.assertEqual(_git(user, "rev-parse", "HEAD"), good_sha)

            # 2. 1-line comment change to a pinned file MUST fail BEFORE advancing HEAD
            pinned_rel = sorted(cburn.FROZEN_CORE_SHA256.keys())[0]
            pinned_path = writer / pinned_rel
            pinned_path.write_text(pinned_path.read_text(encoding="utf-8") + "\n# tampered comment\n", encoding="utf-8")
            _git(writer, "add", pinned_rel)
            _git(writer, "commit", "-m", "tamper pinned file")
            _git(writer, "push", "origin", "main")

            with mock.patch.dict(os.environ, env):
                with self.assertRaises(RuntimeError) as ctx_tamper:
                    cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertIn("frozen core pin check", str(ctx_tamper.exception))
            self.assertIn("git pull --ff-only", str(ctx_tamper.exception))
            self.assertEqual(_git(user, "rev-parse", "HEAD"), good_sha)

            # CLI main_update --yes --json must return exit code 2, ok=False, HEAD unchanged
            buf = io.StringIO()
            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", buf):
                    rc = cupd.main_update(["--yes", "--json"], repo_dir=user)
            self.assertEqual(rc, 2)
            out_j = json.loads(buf.getvalue())
            self.assertFalse(out_j["ok"])
            self.assertEqual(_git(user, "rev-parse", "HEAD"), good_sha)

            # 3. Deleting tools/burn in fetched commit MUST fail closed (never skip!), leaving HEAD intact
            shutil.rmtree(writer / "tools" / "burn")
            _git(writer, "add", "-A")
            _git(writer, "commit", "-m", "remove burn dir")
            _git(writer, "push", "origin", "main")

            with mock.patch.dict(os.environ, env):
                with self.assertRaises(RuntimeError) as ctx_miss:
                    cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertIn("missing in", str(ctx_miss.exception))
            self.assertEqual(_git(user, "rev-parse", "HEAD"), good_sha)

    def test_shared_activity_locks_burnstate_and_post_confirm_precheck(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2")
            _git(writer, "push", "origin", "main")
            sha_before = _git(user, "rev-parse", "HEAD")

            env = _isolated_cimp_env(td_p)
            cfg_dir = Path(env["CIMP_CONFIG"]).parent
            prof_dir = cfg_dir / "profiles" / "testp"
            prof_dir.mkdir(parents=True, exist_ok=True)

            # 1. Held controller profile bench.lock blocks CLI/shared apply_update
            lock_f = prof_dir / "bench.lock"
            fd = os.open(str(lock_f), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.dict(os.environ, env):
                    with self.assertRaises(RuntimeError) as ctx_lk:
                        cupd.apply_update(user, log_fn=lambda _m: None)
                self.assertIn("lock busy", str(ctx_lk.exception))
                self.assertEqual(_git(user, "rev-parse", "HEAD"), sha_before)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

            # 2. Armed / verify_required / corrupt burnstate blocks apply_update
            bs_f = prof_dir / "bench-burnstate.json"
            for payload in (
                json.dumps({"armed": True}),
                json.dumps({"verify_required": True}),
                "{corrupt-json",
            ):
                bs_f.write_text(payload, encoding="utf-8")
                with mock.patch.dict(os.environ, env):
                    with self.assertRaises(RuntimeError) as ctx_bs:
                        cupd.apply_update(user, log_fn=lambda _m: None)
                self.assertIn("burnstate", str(ctx_bs.exception).lower() + " " + str(ctx_bs.exception))
                self.assertEqual(_git(user, "rev-parse", "HEAD"), sha_before)
            bs_f.unlink()

            # 3. Held local VFI_PICO_LOCK blocks apply_update
            pico_lk = Path(env["VFI_PICO_LOCK"])
            pfd = os.open(str(pico_lk), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(pfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.dict(os.environ, env):
                    with self.assertRaises(RuntimeError) as ctx_plk:
                        cupd.apply_update(user, log_fn=lambda _m: None)
                self.assertIn("lock busy", str(ctx_plk.exception))
                self.assertEqual(_git(user, "rev-parse", "HEAD"), sha_before)
            finally:
                fcntl.flock(pfd, fcntl.LOCK_UN)
                os.close(pfd)
            pico_lk.unlink()

            # 4. Post-confirmation precheck_fn (race while prompt was open) blocks BEFORE checkout change
            with mock.patch.dict(os.environ, env):
                with self.assertRaises(RuntimeError) as ctx_pc:
                    cupd.apply_update(
                        user,
                        precheck_fn=lambda: "REFUSED: hunt started while prompt open",
                        log_fn=lambda _m: None,
                    )
            self.assertIn("hunt started while prompt open", str(ctx_pc.exception))
            self.assertEqual(_git(user, "rev-parse", "HEAD"), sha_before)

            # 5. Once idle, apply_update succeeds cleanly
            with mock.patch.dict(os.environ, env):
                res = cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertTrue(res["ok"] and res["updated"] and res["core_pin_ok"])

    def test_up_to_date_ahead_branch_diff_diverged_disabled_and_api_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            env = _isolated_cimp_env(td_p)

            c0 = cupd.check_for_update(user, force=True)
            self.assertEqual(c0["status"], "UP_TO_DATE")

            # Local unpublished commit -> AHEAD
            (user / "local.txt").write_text("ahead\n", encoding="utf-8")
            _git(user, "add", "local.txt")
            _git(user, "commit", "-m", "local ahead")
            self.assertEqual(cupd.check_for_update(user, force=True)["status"], "AHEAD")

            # Feature branch + remote moves -> BRANCH_DIFF
            _git(user, "checkout", "-b", "feat/work")
            (writer / "README.md").write_text("v3\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v3")
            _git(writer, "push", "origin", "main")
            c_br = cupd.check_for_update(user, force=True)
            self.assertEqual(c_br["status"], "BRANCH_DIFF")
            self.assertFalse(c_br["can_pull"])

            # Diverged main fails closed under --ff-only
            _git(user, "checkout", "main")
            with mock.patch.dict(os.environ, env):
                with self.assertRaises(RuntimeError) as ctx_div:
                    cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertIn("diverged", str(ctx_div.exception))

            with mock.patch.dict(os.environ, {"CIMP_NO_UPDATE_CHECK": "1"}):
                self.assertEqual(cupd.check_for_update(user, force=False)["status"], "DISABLED")


class TestBadgeCLIAndTUILockout(unittest.TestCase):
    def test_format_header_badge_and_cli_version(self):
        loc = {"version": "2.1.0", "display": "v2.1.0 b226 (4a9f8a4)", "short_display": "b226 (4a9f8a4)"}
        b1, u1 = cupd.format_header_badge(loc, None, max_len=40)
        self.assertEqual(b1, "v2.1.0 b226 (4a9f8a4)")
        self.assertFalse(u1)

        upd = {"status": "UPDATE_AVAILABLE", "remote_sha": "abcdef1"}
        b2, u2 = cupd.format_header_badge(loc, upd, max_len=40)
        self.assertEqual(b2, "v2.1.0 b226 (4a9f8a4) [UPD->abcdef1]")
        self.assertTrue(u2)

        b3, u3 = cupd.format_header_badge(loc, upd, max_len=24)
        self.assertLessEqual(len(b3), 24)
        self.assertIn("[UPD", b3)

        cimp_bin = os.path.join(ROOT, "cimp")
        p1 = subprocess.run([cimp_bin, "--version"], capture_output=True, text=True, timeout=15)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        self.assertIn("CiMP v" + cupd.APP_VERSION, p1.stdout)

    def test_tui_header_badge_and_post_update_stale_code_lockout(self):
        import cimp_ui as ui

        class _FakeScr:
            def __init__(self, h=30, w=120):
                self._h, self._w = h, w
                self.writes = []
            def getmaxyx(self):
                return self._h, self._w
            def addnstr(self, y, x, s, n, attr=0):
                self.writes.append((y, x, s[:n], attr))

        st = object.__new__(ui.UIState)
        st.profile = "card8"
        st.eff = {"bench_host": "bench.lan"}
        st.card_label = "a9"
        st.info = None
        st.watch_snap = {}
        st.live_temp_enabled = False
        st.stage = 1
        st.done_stages = set()
        st.status_msg = ""
        st.build_info = {"version": "2.1.0", "display": "v2.1.0 b226 (4a9f8a4)", "short_display": "b226 (4a9f8a4)"}
        st.update_info = {"status": "UPDATE_AVAILABLE", "remote_sha": "feed123", "can_pull": True}
        st.update_prompt_shown = False
        st.update_applied = False
        st.hunt_proc = None
        st.hunt_alive = lambda: False
        st._controller_lock_busy = lambda: False
        st.has_active_hold = lambda: False
        st._armed_or_cold_cycle_required = lambda: False
        st._verify_owed = lambda: False

        scr = _FakeScr(30, 120)
        col = {"hdr": 1, "dim": 2, "sel": 3, "green": 4, "cyan": 5, "bar": 6, "yellow": 7}
        with mock.patch.object(ui, "_next_step_text", return_value=("Ready", "green")):
            ui._draw_header_and_footer(scr, st, col, "[T]Test [W]Upd")
        row0 = [w for w in scr.writes if w[0] == 0]
        self.assertTrue(any("v2.1.0 b226 (4a9f8a4) [UPD->feed123]" in txt and x > 60 for _, x, txt, _ in row0), row0)

        # Post-update lockout blocks ALL bench actions and Pico operations even before process exit
        st.update_applied = True
        ok_pf, why_pf = st._check_local_bench_preflight()
        self.assertFalse(ok_pf)
        self.assertIn("restart", why_pf.lower())
        why_pico = st._pico_bench_busy_reason()
        self.assertIn("restart", why_pico.lower())
        self.assertFalse(st.can_prompt_update_now())

        # Verify TUI exits _curses_loop immediately on successful update
        ui_src = Path(ROOT, "tools", "cimp", "cimp_ui.py").read_text(encoding="utf-8")
        self.assertIn("upd_rc = _run_update_flow(from_startup=True)\n            if upd_rc is not None:\n                return upd_rc", ui_src)
        self.assertIn("upd_rc = _run_update_flow(from_startup=False)\n                if upd_rc is not None:\n                    return upd_rc", ui_src)




class TestAstraReviewRegressions(unittest.TestCase):
    def test_real_arm_check_writer_armed_boot_id_blocks_updater(self):
        """P1: real cimp_plan.mark_boot_armed(..., reason='arm-check') (armed_boot_id, no verify_required) blocks apply_update."""
        import cimp as cimp_mod
        import cimp_plan as cp

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2")
            _git(writer, "push", "origin", "main")
            sha_before = _git(user, "rev-parse", "HEAD")

            env = _isolated_cimp_env(td_p)
            with mock.patch.dict(os.environ, env):
                cp.mark_boot_armed(cimp_mod, "testp", "a9", "boot-armcheck-9999", reason="arm-check")
                with self.assertRaises(cupd.UpdateError) as ctx:
                    cupd.apply_update(user, log_fn=lambda _m: None)
            self.assertIn("armed_boot_id", str(ctx.exception))
            self.assertFalse(ctx.exception.checkout_changed)
            self.assertEqual(_git(user, "rev-parse", "HEAD"), sha_before)

    def test_first_use_absent_device_locks_held_during_update_guard(self):
        """P1: when VFI_BURN_LOCK and VFI_PICO_LOCK do not exist yet, _acquire_update_guards creates & holds both."""
        tools_dir = os.path.join(ROOT, "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import cardlock

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, _, user = _make_bare_and_clone(td_p, with_frozen_core=False)
            env = _isolated_cimp_env(td_p)
            burn_lp = Path(env["VFI_BURN_LOCK"])
            pico_lp = Path(env["VFI_PICO_LOCK"])
            self.assertFalse(burn_lp.exists())
            self.assertFalse(pico_lp.exists())

            with mock.patch.dict(os.environ, env):
                with cupd._acquire_update_guards(user, check_bench_activity=True):
                    self.assertTrue(burn_lp.is_file())
                    self.assertTrue(pico_lp.is_file())
                    with self.assertRaises(BlockingIOError):
                        cardlock.take(str(burn_lp))
                    with self.assertRaises(BlockingIOError):
                        cardlock.take(str(pico_lp))

            fd_b = cardlock.take(str(burn_lp))
            os.close(fd_b)
            fd_p = cardlock.take(str(pico_lp))
            os.close(fd_p)

    def test_long_credential_spanning_160_char_cutoff_redacted_on_timeout_and_stderr(self):
        """P2: timeout and git stderr carrying a >160-char credential must be fully redacted BEFORE truncation."""
        prefix_tok = "SYNTH_PREFIX_987654"
        tail_tok = "SYNTH_TAIL_123456"
        long_secret = prefix_tok + ("X" * 190) + tail_tok
        cred_url = "https://bot:%s@github.com/example-org/example-repo.git" % long_secret

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, _, user = _make_bare_and_clone(td_p, with_frozen_core=False)
            _git(user, "remote", "set-url", "origin", cred_url)

            def fake_timeout(repo_dir, args, timeout=4.0, text=True):
                if args and args[0] == "ls-remote":
                    raise subprocess.TimeoutExpired(
                        cmd=["git", "-C", str(repo_dir), "ls-remote", "--heads", cred_url, "refs/heads/main"],
                        timeout=4.0,
                    )
                return subprocess.run(["git", "-C", str(repo_dir)] + list(args), capture_output=True, text=text, timeout=timeout)

            buf1 = io.StringIO()
            with mock.patch.object(cupd, "_run_git", side_effect=fake_timeout):
                with mock.patch.object(cupd, "_query_github_api_head", side_effect=OSError("offline")):
                    with mock.patch("sys.stdout", buf1):
                        rc1 = cupd.main_version(["--check", "--json"], repo_dir=user)
            self.assertEqual(rc1, 1)
            raw1 = buf1.getvalue()
            self.assertNotIn(prefix_tok, raw1)
            self.assertNotIn(tail_tok, raw1)
            self.assertNotIn("bot:", raw1)

            def fake_stderr(repo_dir, args, timeout=4.0, text=True):
                if args and args[0] == "ls-remote":
                    return subprocess.CompletedProcess(
                        ["git"], 128, stdout="", stderr="fatal: unable to access '%s': Connection refused\n" % cred_url
                    )
                return subprocess.run(["git", "-C", str(repo_dir)] + list(args), capture_output=True, text=text, timeout=timeout)

            buf2 = io.StringIO()
            with mock.patch.object(cupd, "_run_git", side_effect=fake_stderr):
                with mock.patch.object(cupd, "_query_github_api_head", side_effect=OSError("offline")):
                    with mock.patch("sys.stdout", buf2):
                        rc2 = cupd.main_version(["--check", "--json"], repo_dir=user)
            self.assertEqual(rc2, 1)
            raw2 = buf2.getvalue()
            self.assertNotIn(prefix_tok, raw2)
            self.assertNotIn(tail_tok, raw2)
            self.assertNotIn("bot:", raw2)

    def test_curses_loop_exits_on_post_merge_failure_but_stays_interactive_on_pre_merge_refusal(self):
        """P1: post-merge disk verification failure exits _curses_loop with rc=2 & update_applied=True; pre-merge refusal returns to UI."""
        import cimp_ui as ui

        class _FakeScr:
            def __init__(self, keys):
                self._keys = list(keys)
                self.read_count = 0
            def getmaxyx(self):
                return (30, 120)
            def erase(self):
                pass
            def refresh(self):
                pass
            def keypad(self, _v):
                pass
            def timeout(self, _v):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def getch(self):
                self.read_count += 1
                return self._keys.pop(0) if self._keys else ord("q")

        def _make_state():
            st = object.__new__(ui.UIState)
            st.profile = "testp"
            st.eff = {"bench_host": "bench.lan", "log_dir": "/tmp"}
            st.card_label = "a9"
            st.info = None
            st.watch_snap = {}
            st.watch = None
            st.live_temp_enabled = False
            st.stage = 1
            st.done_stages = set()
            st.status_msg = ""
            st.activity = []
            st.build_info = {"version": "2.1.0", "display": "v2.1.0 b227 (a06c4dc)", "short_display": "b227 (a06c4dc)", "git_sha": "a06c4dc", "is_git": True, "dirty": False}
            st.update_info = {"status": "UPDATE_AVAILABLE", "remote_sha": "feed123", "branch": "main", "remote_url": "https://github.com/org/repo.git", "can_pull": True}
            st.update_check_done = True
            st.update_check_running = False
            st.update_prompt_shown = False
            st.update_applied = False
            st.red_unlocked = False
            st.hunt_proc = None
            st.detached_hunt_pid = None
            st.detached_hunt_active = lambda: False
            st.goldilocks_seen = False
            st._active_session_run_dir = lambda: ("", False)
            st.bench_conflict_rebind_cmd = ""
            st.hunt_alive = lambda: False
            st._controller_lock_busy = lambda: False
            st.has_active_hold = lambda: False
            st._armed_or_cold_cycle_required = lambda: False
            st._verify_owed = lambda: False
            st._refresh_bench_conflict = lambda for_cycle=False: False
            st._disable_live_temp = lambda: None
            st._get_partial_pending = lambda: []
            st.reload_cold_cycle_from_burnstate = lambda: None
            return st

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2")
            _git(writer, "push", "origin", "main")
            env = _isolated_cimp_env(td_p)

            orig_apply = cupd.apply_update
            def real_apply_disk_fail(*, branch="main", precheck_fn=None):
                with mock.patch.dict(os.environ, env):
                    with mock.patch.object(cupd, "_verify_disk_core_pin", return_value=(False, ["tools/cardlock.py (injected fail)"])):
                        return orig_apply(user, branch=branch, precheck_fn=precheck_fn, log_fn=lambda _m: None)

            st_post = _make_state()
            scr_post = _FakeScr([ord("q")])
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui.curses, "endwin"), \
                 mock.patch.object(ui, "_init_colors", return_value={"hdr": 0, "dim": 0, "sel": 0, "green": 0, "cyan": 0, "bar": 0, "yellow": 0, "red": 0, "title": 0}), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_draw_header_and_footer", return_value=(3, 26)), \
                 mock.patch.object(ui, "_draw_stage1"), \
                 mock.patch.object(ui, "_set_bracketed_paste"), \
                 mock.patch.object(ui, "_call_prompt", return_value="UPDATE"), \
                 mock.patch.object(ui.cupd, "apply_update", side_effect=real_apply_disk_fail), \
                 mock.patch("builtins.input", return_value=""):
                rc_post = ui._curses_loop(scr_post, st_post)
            self.assertEqual(rc_post, 2)
            self.assertTrue(st_post.update_applied)
            self.assertEqual(scr_post.read_count, 0)

        st_pre = _make_state()
        scr_pre = _FakeScr([ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "flushinp"), \
             mock.patch.object(ui.curses, "endwin"), \
             mock.patch.object(ui, "_init_colors", return_value={"hdr": 0, "dim": 0, "sel": 0, "green": 0, "cyan": 0, "bar": 0, "yellow": 0, "red": 0, "title": 0}), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_draw_header_and_footer", return_value=(3, 26)), \
             mock.patch.object(ui, "_draw_stage1"), \
             mock.patch.object(ui, "_set_bracketed_paste"), \
             mock.patch.object(ui, "_call_prompt", return_value="UPDATE"), \
             mock.patch.object(ui.cupd, "apply_update", side_effect=cupd.UpdateError("REFUSED pre-merge", checkout_changed=False)), \
             mock.patch("builtins.input", return_value=""):
            rc_pre = ui._curses_loop(scr_pre, st_pre)
        self.assertEqual(rc_pre, 0)
        self.assertFalse(st_pre.update_applied)
        self.assertGreaterEqual(scr_pre.read_count, 1)


    def test_merge_timeout_in_post_merge_hook_exits_tui_with_failure(self):
        """P1: a slow post-merge hook timing out AFTER git advanced HEAD must raise checkout_changed/uncertain and exit _curses_loop with rc=2."""
        import cimp_ui as ui

        class _FakeScr:
            def __init__(self, keys):
                self._keys = list(keys)
                self.read_count = 0
            def getmaxyx(self):
                return (30, 120)
            def erase(self):
                pass
            def refresh(self):
                pass
            def keypad(self, _v):
                pass
            def timeout(self, _v):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def getch(self):
                self.read_count += 1
                return self._keys.pop(0) if self._keys else ord("q")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2-hook\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2 hook")
            _git(writer, "push", "origin", "main")
            new_sha = _git(writer, "rev-parse", "HEAD")

            # Install a slow post-merge hook that outlasts merge timeout AFTER git advances HEAD
            hook = user / ".git" / "hooks" / "post-merge"
            hook.write_text("#!/bin/sh\nsleep 2\nexit 0\n", encoding="utf-8")
            hook.chmod(0o755)

            env = _isolated_cimp_env(td_p)
            orig_apply = cupd.apply_update

            def apply_short_timeout(*, branch="main", precheck_fn=None):
                with mock.patch.dict(os.environ, env):
                    return orig_apply(user, branch=branch, timeout=0.4, precheck_fn=precheck_fn, log_fn=lambda _m: None)

            st = object.__new__(ui.UIState)
            st.profile = "testp"
            st.eff = {"bench_host": "bench.lan", "log_dir": "/tmp"}
            st.card_label = "a9"
            st.info = None
            st.watch_snap = {}
            st.watch = None
            st.live_temp_enabled = False
            st.stage = 1
            st.done_stages = set()
            st.status_msg = ""
            st.activity = []
            st.build_info = {"version": "2.1.0", "display": "v2.1.0 b228 (c7e41a1)", "short_display": "b228 (c7e41a1)", "git_sha": "c7e41a1", "is_git": True, "dirty": False}
            st.update_info = {"status": "UPDATE_AVAILABLE", "remote_sha": new_sha[:7], "branch": "main", "remote_url": "https://github.com/org/repo.git", "can_pull": True}
            st.update_check_done = True
            st.update_check_running = False
            st.update_prompt_shown = False
            st.update_applied = False
            st.red_unlocked = False
            st.hunt_proc = None
            st.detached_hunt_pid = None
            st.detached_hunt_active = lambda: False
            st.goldilocks_seen = False
            st._active_session_run_dir = lambda: ("", False)
            st.bench_conflict_rebind_cmd = ""
            st.hunt_alive = lambda: False
            st._controller_lock_busy = lambda: False
            st.has_active_hold = lambda: False
            st._armed_or_cold_cycle_required = lambda: False
            st._verify_owed = lambda: False
            st._refresh_bench_conflict = lambda for_cycle=False: False
            st._disable_live_temp = lambda: None
            st._get_partial_pending = lambda: []
            st.reload_cold_cycle_from_burnstate = lambda: None

            scr = _FakeScr([ord("q")])
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui.curses, "endwin"), \
                 mock.patch.object(ui, "_init_colors", return_value={"hdr": 0, "dim": 0, "sel": 0, "green": 0, "cyan": 0, "bar": 0, "yellow": 0, "red": 0, "title": 0}), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_draw_header_and_footer", return_value=(3, 26)), \
                 mock.patch.object(ui, "_draw_stage1"), \
                 mock.patch.object(ui, "_set_bracketed_paste"), \
                 mock.patch.object(ui, "_call_prompt", return_value="UPDATE"), \
                 mock.patch.object(ui.cupd, "apply_update", side_effect=apply_short_timeout), \
                 mock.patch("builtins.input", return_value=""):
                rc = ui._curses_loop(scr, st)

            self.assertEqual(_git(user, "rev-parse", "HEAD"), new_sha)
            self.assertEqual(rc, 2)
            self.assertTrue(st.update_applied)
            self.assertEqual(scr.read_count, 0)

    def test_unprivileged_uid_refuses_canonical_locks_in_0755_and_1777_dirs_without_poisoning_root(self):
        """P1: non-root UID 65534 must refuse in BOTH 0755 and 1777 lock dirs, create zero non-root locks, and leave root cardlock working."""
        if os.geteuid() != 0:
            self.skipTest("requires root to spawn separate UID 65534 child and verify root cardlock.take()")
        tools_dir = os.path.join(ROOT, "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import cardlock

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            os.chmod(td_p, 0o755)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2-uid\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2")
            _git(writer, "push", "origin", "main")
            sha_before = _git(user, "rev-parse", "HEAD")

            # Make repo + config writable by UID 65534 so ONLY the device lock contract is under test
            cfg_dir = td_p / "cimp_cfg"
            cfg_dir.mkdir()
            os.chown(cfg_dir, 65534, 65534)
            os.chmod(cfg_dir, 0o755)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({"version": 1, "profiles": {"testp": {}}}), encoding="utf-8")
            os.chown(cfg_file, 65534, 65534)
            os.chmod(cfg_file, 0o644)
            for root_d, dirs, files in os.walk(user):
                os.chown(root_d, 65534, 65534)
                for fn in files:
                    os.chown(os.path.join(root_d, fn), 65534, 65534)
            for root_d, dirs, files in os.walk(td_p / "origin.git"):
                os.chmod(root_d, 0o755)
                for fn in files:
                    try:
                        os.chmod(os.path.join(root_d, fn), 0o644)
                    except OSError:
                        pass

            tools_copy = td_p / "tools"
            shutil.copytree(Path(ROOT) / "tools", tools_copy)
            for rd, ds, fs in os.walk(tools_copy):
                os.chmod(rd, 0o755)
                for fn in fs:
                    try:
                        os.chmod(os.path.join(rd, fn), 0o644)
                    except OSError:
                        pass
            mod_dir = tools_copy / "cimp"

            for mode_name, dmode in (("root_0755", 0o755), ("sticky_1777", 0o1777)):
                for supply_mode in ("implicit_default", "explicit_env"):
                    with self.subTest(dir_mode=mode_name, supply=supply_mode):
                        lk_dir = td_p / ("locks_%s_%s" % (mode_name, supply_mode))
                        lk_dir.mkdir()
                        os.chmod(lk_dir, dmode)
                        burn_p = lk_dir / "vfi-burn.lock"
                        pico_p = lk_dir / "vfi-pico.lock"

                        pci_nv = td_p / ("pci_nv_%s_%s" % (mode_name, supply_mode))
                        (pci_nv / "0000:41:00.0").mkdir(parents=True, exist_ok=True)
                        (pci_nv / "0000:41:00.0" / "vendor").write_text("0x10de\n", encoding="utf-8")
                        os.chmod(pci_nv, 0o755)
                        os.chmod(pci_nv / "0000:41:00.0", 0o755)
                        os.chmod(pci_nv / "0000:41:00.0" / "vendor", 0o644)
                        dev_clean = td_p / ("dev_clean_%s_%s" % (mode_name, supply_mode))
                        dev_clean.mkdir(exist_ok=True)
                        os.chmod(dev_clean, 0o755)

                        child_py = (
                            "import sys, os\n"
                            "sys.path.insert(0, %r)\n"
                            "import cimp_update as cupd\n"
                            "cupd.CANONICAL_BURN_LOCK = %r\n"
                            "cupd.CANONICAL_PICO_LOCK = %r\n"
                            "cupd.PCI_DEVICES_DIR = %r\n"
                            "cupd.DEV_DIR = %r\n"
                            "try:\n"
                            "    cupd.apply_update(%r, log_fn=lambda _m: None)\n"
                            "    print('UNEXPECTED_SUCCESS')\n"
                            "    raise SystemExit(1)\n"
                            "except cupd.UpdateError as e:\n"
                            "    print('REFUSED:' + str(e))\n"
                            "    raise SystemExit(0)\n"
                        ) % (str(mod_dir), str(burn_p), str(pico_p), str(pci_nv), str(dev_clean), str(user))

                        env = {k: v for k, v in os.environ.items() if k not in ("VFI_BURN_LOCK", "VFI_PICO_LOCK")}
                        env["CIMP_CONFIG"] = str(cfg_file)
                        env["HOME"] = str(td_p)
                        if supply_mode == "explicit_env":
                            env["VFI_BURN_LOCK"] = str(burn_p)
                            env["VFI_PICO_LOCK"] = str(pico_p)
                        p = subprocess.run(
                            [sys.executable, "-c", child_py],
                            user=65534,
                            group=65534,
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                        self.assertIn("as non-root UID 65534", p.stdout)
                        self.assertIn("git pull --ff-only", p.stdout)
                        # Neither lock file may have been created under UID 65534
                        self.assertFalse(burn_p.exists())
                        self.assertFalse(pico_p.exists())
                        self.assertEqual(_git(user, "-c", "safe.directory=*", "rev-parse", "HEAD"), sha_before)
                        # Root cardlock.take() still works cleanly afterward!
                        fd_b = cardlock.take(str(burn_p))
                        os.close(fd_b)
                        fd_p = cardlock.take(str(pico_p))
                        os.close(fd_p)

    def test_manual_core_update_docs_pin_reviewed_sha_with_no_second_fetch(self):
        """P2: docs/CIMP.md manual frozen-core update instructions must pin REVIEW_SHA and use git merge --ff-only."""
        doc_txt = Path(ROOT, "docs", "CIMP.md").read_text(encoding="utf-8")
        self.assertIn("REVIEW_SHA=$(git rev-parse FETCH_HEAD)", doc_txt)
        self.assertIn('git merge --ff-only "${REVIEW_SHA}"', doc_txt)
        self.assertIn("tools/cimp/cimp_burn.py", doc_txt)
        sec = doc_txt[doc_txt.index("### Bypassing updates & manual core updates"):]
        self.assertNotIn("git pull --ff-only origin main", sec)


    def test_post_merge_log_fn_failure_still_exits_tui_with_failure(self):
        """P1: a console write failure on the final success message after HEAD advances MUST exit _curses_loop with rc=2."""
        import cimp_ui as ui

        class _FakeScr:
            def __init__(self, keys):
                self._keys = list(keys)
                self.read_count = 0
            def getmaxyx(self):
                return (30, 120)
            def erase(self):
                pass
            def refresh(self):
                pass
            def keypad(self, _v):
                pass
            def timeout(self, _v):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def getch(self):
                self.read_count += 1
                return self._keys.pop(0) if self._keys else ord("q")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            _, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2-logfail\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2 logfail")
            _git(writer, "push", "origin", "main")
            new_sha = _git(writer, "rev-parse", "HEAD")
            env = _isolated_cimp_env(td_p)
            orig_apply = cupd.apply_update

            def fail_final_log(msg):
                if "Updated CiMP:" in msg:
                    raise OSError("simulated broken console pipe on final log")

            def apply_broken_final_log(*, branch="main", precheck_fn=None):
                with mock.patch.dict(os.environ, env):
                    return orig_apply(user, branch=branch, precheck_fn=precheck_fn, log_fn=fail_final_log)

            st = object.__new__(ui.UIState)
            st.profile = "testp"
            st.eff = {"bench_host": "bench.lan", "log_dir": "/tmp"}
            st.card_label = "a9"
            st.info = None
            st.watch_snap = {}
            st.watch = None
            st.live_temp_enabled = False
            st.stage = 1
            st.done_stages = set()
            st.status_msg = ""
            st.activity = []
            st.build_info = {"version": "2.1.0", "display": "v2.1.0 b229 (f9e22e5)", "short_display": "b229 (f9e22e5)", "git_sha": "f9e22e5", "is_git": True, "dirty": False}
            st.update_info = {"status": "UPDATE_AVAILABLE", "remote_sha": new_sha[:7], "branch": "main", "remote_url": "https://github.com/org/repo.git", "can_pull": True}
            st.update_check_done = True
            st.update_check_running = False
            st.update_prompt_shown = False
            st.update_applied = False
            st.red_unlocked = False
            st.hunt_proc = None
            st.detached_hunt_pid = None
            st.detached_hunt_active = lambda: False
            st.goldilocks_seen = False
            st._active_session_run_dir = lambda: ("", False)
            st.bench_conflict_rebind_cmd = ""
            st.hunt_alive = lambda: False
            st._controller_lock_busy = lambda: False
            st.has_active_hold = lambda: False
            st._armed_or_cold_cycle_required = lambda: False
            st._verify_owed = lambda: False
            st._refresh_bench_conflict = lambda for_cycle=False: False
            st._disable_live_temp = lambda: None
            st._get_partial_pending = lambda: []
            st.reload_cold_cycle_from_burnstate = lambda: None

            scr = _FakeScr([ord("q")])
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui.curses, "endwin"), \
                 mock.patch.object(ui, "_init_colors", return_value={"hdr": 0, "dim": 0, "sel": 0, "green": 0, "cyan": 0, "bar": 0, "yellow": 0, "red": 0, "title": 0}), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_draw_header_and_footer", return_value=(3, 26)), \
                 mock.patch.object(ui, "_draw_stage1"), \
                 mock.patch.object(ui, "_set_bracketed_paste"), \
                 mock.patch.object(ui, "_call_prompt", return_value="UPDATE"), \
                 mock.patch.object(ui.cupd, "apply_update", side_effect=apply_broken_final_log), \
                 mock.patch("builtins.input", return_value=""):
                rc = ui._curses_loop(scr, st)

            self.assertEqual(_git(user, "rev-parse", "HEAD"), new_sha)
            self.assertEqual(rc, 2)
            self.assertTrue(st.update_applied)
            self.assertEqual(scr.read_count, 0)


    def test_u1_nonroot_assessment_policy_and_root_unchanged(self):
        """U1: fail-closed assessment rejects NVIDIA PCI, /dev/nvidia*, existing/symlink locks, and unreadable state,
        accepts clean non-NVIDIA PCI or empty WSL PCI, and keeps root (UID 0) lock behavior unchanged."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            lk_dir = td_p / "run_lock"
            lk_dir.mkdir()
            burn_p = lk_dir / "vfi-burn.lock"
            pico_p = lk_dir / "vfi-pico.lock"
            checks = [("local burn device", burn_p), ("local Pico device", pico_p)]

            pci_clean = td_p / "pci_clean"
            for bdf, vid in (("4080:00:00.0", "0x1af4"), ("b17b:00:00.0", "0x1414")):
                (pci_clean / bdf).mkdir(parents=True)
                (pci_clean / bdf / "vendor").write_text(vid + "\n", encoding="utf-8")

            pci_nv = td_p / "pci_nv"
            (pci_nv / "0000:41:00.0").mkdir(parents=True)
            (pci_nv / "0000:41:00.0" / "vendor").write_text("0x10de\n", encoding="utf-8")

            pci_bad_vendor = td_p / "pci_bad_vendor"
            (pci_bad_vendor / "0000:00:00.0").mkdir(parents=True)
            (pci_bad_vendor / "0000:00:00.0" / "vendor").write_text("not-hex\n", encoding="utf-8")

            pci_empty = td_p / "pci_empty"
            pci_empty.mkdir()

            dev_clean = td_p / "dev_clean"
            dev_clean.mkdir()
            (dev_clean / "dxg").write_text("", encoding="utf-8")

            dev_nv = td_p / "dev_nv"
            dev_nv.mkdir()
            (dev_nv / "nvidia0").write_text("", encoding="utf-8")

            pv_wsl = td_p / "proc_version_wsl"
            pv_wsl.write_text("Linux version 6.6.87.2-microsoft-standard-WSL2\n", encoding="utf-8")
            pv_linux = td_p / "proc_version_linux"
            pv_linux.write_text("Linux version 6.8.0-generic\n", encoding="utf-8")

            # Clean non-NVIDIA controller (bare-metal Linux or WSL) -> allowed
            ok, why = cupd._assess_nonroot_canonical_lock_skip(
                checks, pci_devices_dir=pci_clean, dev_dir=dev_clean, proc_version_path=pv_linux,
            )
            self.assertTrue(ok, why)
            self.assertFalse(burn_p.exists())
            self.assertFalse(pico_p.exists())

            # Empty PCI dir allowed ONLY on WSL kernel
            ok_wsl, why_wsl = cupd._assess_nonroot_canonical_lock_skip(
                checks, pci_devices_dir=pci_empty, dev_dir=dev_clean, proc_version_path=pv_wsl,
            )
            self.assertTrue(ok_wsl, why_wsl)

            # All refusal cases
            refusal_cases = [
                ("nvidia_pci", pci_nv, dev_clean, pv_linux, None, "NVIDIA PCI"),
                ("dev_nvidia", pci_clean, dev_nv, pv_wsl, None, "NVIDIA device node"),
                ("missing_pci_dir", td_p / "no_pci", dev_clean, pv_wsl, None, "cannot read PCI"),
                ("corrupt_pci_vendor", pci_bad_vendor, dev_clean, pv_wsl, None, "cannot read PCI vendor"),
                ("empty_pci_non_wsl", pci_empty, dev_clean, pv_linux, None, "empty on non-WSL"),
                ("missing_dev_dir", pci_clean, td_p / "no_dev", pv_wsl, None, "cannot read"),
                ("burn_lock_exists", pci_clean, dev_clean, pv_wsl, "burn_file", "already exists"),
                ("pico_lock_exists", pci_clean, dev_clean, pv_wsl, "pico_file", "already exists"),
                ("burn_dangling_symlink", pci_clean, dev_clean, pv_wsl, "burn_symlink", "already exists"),
            ]
            for label, pdir, ddir, pver, lock_setup, want_sub in refusal_cases:
                with self.subTest(case=label):
                    for lp in (burn_p, pico_p):
                        if lp.is_symlink() or lp.exists():
                            lp.unlink()
                    if lock_setup == "burn_file":
                        burn_p.write_text("", encoding="utf-8")
                    elif lock_setup == "pico_file":
                        pico_p.write_text("", encoding="utf-8")
                    elif lock_setup == "burn_symlink":
                        burn_p.symlink_to(td_p / "dangling-target")
                    ok_r, why_r = cupd._assess_nonroot_canonical_lock_skip(
                        checks, pci_devices_dir=pdir, dev_dir=ddir, proc_version_path=pver,
                    )
                    self.assertFalse(ok_r, f"{label} unexpectedly allowed")
                    self.assertIn(want_sub, why_r)
                    for lp in (burn_p, pico_p):
                        if lp.is_symlink() or lp.exists():
                            lp.unlink()

            # Root (UID 0) behavior unchanged: creates and acquires BOTH canonical locks even with no NVIDIA PCI devices.
            if os.geteuid() == 0:
                _, _, user = _make_bare_and_clone(td_p, with_frozen_core=True)
                cfg_file = td_p / "cfg.json"
                cfg_file.write_text(json.dumps({"version": 1, "profiles": {}}), encoding="utf-8")
                env = {k: v for k, v in os.environ.items() if k not in ("VFI_BURN_LOCK", "VFI_PICO_LOCK")}
                env["CIMP_CONFIG"] = str(cfg_file)
                with mock.patch.dict(os.environ, env, clear=True), \
                     mock.patch.object(cupd, "CANONICAL_BURN_LOCK", str(burn_p)), \
                     mock.patch.object(cupd, "CANONICAL_PICO_LOCK", str(pico_p)), \
                     mock.patch.object(cupd, "PCI_DEVICES_DIR", str(pci_clean)), \
                     mock.patch.object(cupd, "DEV_DIR", str(dev_clean)):
                    with cupd._acquire_update_guards(user, check_bench_activity=True):
                        self.assertTrue(burn_p.is_file())
                        self.assertTrue(pico_p.is_file())

    def test_u1_real_nonroot_controller_updates_without_locks_and_enforces_all_guards(self):
        """U1 end-to-end as real non-root UID (UID 65534 subprocess when root, or current UID when already non-root):
        updates cleanly with 0 canonical lock files in both 0755 and 1777 dirs, refuses NVIDIA PCI, existing locks,
        unreadable lock/PCI dirs, busy bench.lock, armed burnstate, and mid-fetch lock appearance."""
        run_as_child = (os.geteuid() == 0)
        tools_dir = os.path.join(ROOT, "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import cardlock

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            os.chmod(td_p, 0o755)
            bare, writer, user = _make_bare_and_clone(td_p, with_frozen_core=True)
            (writer / "README.md").write_text("v2-real-uid\n", encoding="utf-8")
            _git(writer, "add", "README.md")
            _git(writer, "commit", "-m", "v2")
            _git(writer, "push", "origin", "main")
            sha_v1 = _git(user, "rev-parse", "HEAD")
            sha_v2 = _git(writer, "rev-parse", "HEAD")

            cfg_dir = td_p / "cimp_cfg"
            cfg_dir.mkdir()
            os.chmod(cfg_dir, 0o755)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text(json.dumps({"version": 1, "profiles": {"travel": {}}}), encoding="utf-8")
            os.chmod(cfg_file, 0o644)

            if run_as_child:
                os.chown(cfg_dir, 65534, 65534)
                os.chown(cfg_file, 65534, 65534)
                for target_tree in (user, bare):
                    for root_d, _dirs, files in os.walk(target_tree):
                        os.chown(root_d, 65534, 65534)
                        for fn in files:
                            os.chown(os.path.join(root_d, fn), 65534, 65534)

            tools_copy = td_p / "tools"
            shutil.copytree(Path(ROOT) / "tools", tools_copy)
            for rd, _ds, fs in os.walk(tools_copy):
                os.chmod(rd, 0o755)
                for fn in fs:
                    try:
                        os.chmod(os.path.join(rd, fn), 0o644)
                    except OSError:
                        pass
            mod_dir = tools_copy / "cimp"

            pci_clean = td_p / "pci_clean"
            (pci_clean / "4080:00:00.0").mkdir(parents=True)
            (pci_clean / "4080:00:00.0" / "vendor").write_text("0x1af4\n", encoding="utf-8")
            pci_nv = td_p / "pci_nv"
            (pci_nv / "0000:41:00.0").mkdir(parents=True)
            (pci_nv / "0000:41:00.0" / "vendor").write_text("0x10de\n", encoding="utf-8")
            pci_empty = td_p / "pci_empty"
            pci_empty.mkdir()
            dev_clean = td_p / "dev_clean"
            dev_clean.mkdir()
            pv_wsl = td_p / "proc_version_wsl"
            pv_wsl.write_text("Linux version 6.6.87.2-microsoft-standard-WSL2\n", encoding="utf-8")
            for d_x in (pci_clean, pci_clean / "4080:00:00.0", pci_nv, pci_nv / "0000:41:00.0", pci_empty, dev_clean):
                os.chmod(d_x, 0o755)
            for f_x in (pci_clean / "4080:00:00.0" / "vendor", pci_nv / "0000:41:00.0" / "vendor", pv_wsl):
                os.chmod(f_x, 0o644)

            def _run_nonroot(
                burn_p: Path,
                pico_p: Path,
                pci_p: Path,
                *,
                pv_p: Path | None = None,
                race_create_burn: bool = False,
            ) -> subprocess.CompletedProcess:
                child_py = (
                    "import sys\n"
                    "from pathlib import Path\n"
                    "sys.path.insert(0, %r)\n"
                    "import cimp_update as cupd\n"
                    "cupd.CANONICAL_BURN_LOCK = %r\n"
                    "cupd.CANONICAL_PICO_LOCK = %r\n"
                    "cupd.PCI_DEVICES_DIR = %r\n"
                    "cupd.DEV_DIR = %r\n"
                    "if %r:\n"
                    "    cupd.PROC_VERSION_PATH = %r\n"
                    "if %r:\n"
                    "    _orig_rg = cupd._run_git\n"
                    "    def _rg_race(rd, args, **kw):\n"
                    "        r = _orig_rg(rd, args, **kw)\n"
                    "        if args and args[0] == 'fetch':\n"
                    "            Path(%r).write_text('', encoding='utf-8')\n"
                    "        return r\n"
                    "    cupd._run_git = _rg_race\n"
                    "try:\n"
                    "    res = cupd.apply_update(%r, log_fn=lambda _m: None)\n"
                    "    print('OK:' + str(res.get('updated')))\n"
                    "    raise SystemExit(0)\n"
                    "except cupd.UpdateError as e:\n"
                    "    print('REFUSED:' + str(e))\n"
                    "    raise SystemExit(2)\n"
                ) % (
                    str(mod_dir), str(burn_p), str(pico_p), str(pci_p), str(dev_clean),
                    bool(pv_p), str(pv_p or ""), race_create_burn, str(burn_p), str(user),
                )
                env = {k: v for k, v in os.environ.items() if k not in ("VFI_BURN_LOCK", "VFI_PICO_LOCK")}
                env["CIMP_CONFIG"] = str(cfg_file)
                env["HOME"] = str(td_p)
                env["GIT_CONFIG_GLOBAL"] = "/dev/null"
                env["GIT_CONFIG_NOSYSTEM"] = "1"
                kw = {"env": env, "capture_output": True, "text": True, "timeout": 20}
                if run_as_child:
                    kw["user"] = 65534
                    kw["group"] = 65534
                return subprocess.run([sys.executable, "-c", child_py], **kw)

            # 1. Local NVIDIA PCI refuses
            lk_nv = td_p / "lk_nv"
            lk_nv.mkdir()
            os.chmod(lk_nv, 0o1777)
            p_nv = _run_nonroot(lk_nv / "vfi-burn.lock", lk_nv / "vfi-pico.lock", pci_nv)
            self.assertEqual(p_nv.returncode, 2, p_nv.stdout + p_nv.stderr)
            self.assertIn("NVIDIA PCI", p_nv.stdout)
            self.assertIn("git pull --ff-only", p_nv.stdout)
            self.assertFalse((lk_nv / "vfi-burn.lock").exists())

            # 2. Existing canonical lock file refuses (even unheld, no NVIDIA card)
            lk_ex = td_p / "lk_ex"
            lk_ex.mkdir()
            os.chmod(lk_ex, 0o755)
            burn_ex = lk_ex / "vfi-burn.lock"
            burn_ex.write_text("", encoding="utf-8")
            p_ex = _run_nonroot(burn_ex, lk_ex / "vfi-pico.lock", pci_clean)
            self.assertEqual(p_ex.returncode, 2, p_ex.stdout + p_ex.stderr)
            self.assertIn("already exists", p_ex.stdout)
            self.assertEqual(_git(user, "-c", "safe.directory=*", "rev-parse", "HEAD"), sha_v1)

            # 3. Root-only 0700/0711 lock dir and 0700 PCI dir refuse UID 65534
            if run_as_child:
                for dm in (0o700, 0o711):
                    lk_u = td_p / ("lk_%o" % dm)
                    lk_u.mkdir()
                    os.chmod(lk_u, dm)
                    p_u = _run_nonroot(lk_u / "vfi-burn.lock", lk_u / "vfi-pico.lock", pci_clean)
                    self.assertEqual(p_u.returncode, 2, p_u.stdout + p_u.stderr)
                    self.assertIn("as non-root UID 65534", p_u.stdout)
                pci_u = td_p / "pci_0700"
                pci_u.mkdir()
                os.chmod(pci_u, 0o700)
                p_pu = _run_nonroot(lk_nv / "vfi-burn.lock", lk_nv / "vfi-pico.lock", pci_u)
                self.assertEqual(p_pu.returncode, 2, p_pu.stdout + p_pu.stderr)
                self.assertIn("as non-root UID 65534", p_pu.stdout)

            # 4. Controller bench.lock and armed burnstate STILL refuse non-root controller
            prof_dir = cfg_dir / "profiles" / "travel"
            prof_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(cfg_dir / "profiles", 0o755)
            os.chmod(prof_dir, 0o755)
            prof_lock = prof_dir / "bench.lock"
            prof_lock.write_text("", encoding="utf-8")
            os.chmod(prof_lock, 0o600)
            if run_as_child:
                os.chown(cfg_dir / "profiles", 65534, 65534)
                os.chown(prof_dir, 65534, 65534)
                os.chown(prof_lock, 65534, 65534)
            fd_pl = os.open(str(prof_lock), os.O_RDWR)
            try:
                fcntl.flock(fd_pl, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p_busy = _run_nonroot(lk_nv / "vfi-burn.lock", lk_nv / "vfi-pico.lock", pci_clean)
                self.assertEqual(p_busy.returncode, 2, p_busy.stdout + p_busy.stderr)
                self.assertIn("lock busy", p_busy.stdout.lower())
            finally:
                fcntl.flock(fd_pl, fcntl.LOCK_UN)
                os.close(fd_pl)

            bs_p = prof_dir / "bench-burnstate.json"
            bs_p.write_text(json.dumps({"armed_boot_id": "boot-live-1", "reason": "armed"}), encoding="utf-8")
            if run_as_child:
                os.chown(bs_p, 65534, 65534)
            p_bs = _run_nonroot(lk_nv / "vfi-burn.lock", lk_nv / "vfi-pico.lock", pci_clean)
            self.assertEqual(p_bs.returncode, 2, p_bs.stdout + p_bs.stderr)
            self.assertIn("armed", p_bs.stdout.lower())
            bs_p.unlink()

            # 5. Mid-fetch canonical lock race refuses BEFORE git merge --ff-only
            lk_race = td_p / "lk_race"
            lk_race.mkdir()
            os.chmod(lk_race, 0o1777)
            p_race = _run_nonroot(lk_race / "vfi-burn.lock", lk_race / "vfi-pico.lock", pci_clean, race_create_burn=True)
            self.assertEqual(p_race.returncode, 2, p_race.stdout + p_race.stderr)
            self.assertIn("already exists", p_race.stdout)
            self.assertEqual(_git(user, "-c", "safe.directory=*", "rev-parse", "HEAD"), sha_v1)

            # 6. Clean non-root controller updates cleanly in BOTH 0755 and 1777 lock dirs (plus WSL empty PCI)
            #    and creates ZERO canonical lock files; root cardlock.take() still works cleanly afterward.
            for idx_m, (dmode, pdir_use, pv_use) in enumerate((
                (0o755, pci_clean, None),
                (0o1777, pci_empty, pv_wsl),
            )):
                if idx_m > 0:
                    if run_as_child:
                        for root_d, _dirs, files in os.walk(bare):
                            os.chown(root_d, 0, 0)
                            for fn in files:
                                os.chown(os.path.join(root_d, fn), 0, 0)
                    (writer / "README.md").write_text("v3-real-uid\n", encoding="utf-8")
                    _git(writer, "add", "README.md")
                    _git(writer, "commit", "-m", "v3")
                    _git(writer, "push", "origin", "main")
                    if run_as_child:
                        for root_d, _dirs, files in os.walk(bare):
                            os.chown(root_d, 65534, 65534)
                            for fn in files:
                                os.chown(os.path.join(root_d, fn), 65534, 65534)
                    want_sha = _git(writer, "rev-parse", "HEAD")
                else:
                    want_sha = sha_v2
                lk_d = td_p / ("lk_clean_%d_%o" % (idx_m, dmode))
                lk_d.mkdir()
                os.chmod(lk_d, dmode)
                bp_c = lk_d / "vfi-burn.lock"
                pp_c = lk_d / "vfi-pico.lock"
                p_ok = _run_nonroot(bp_c, pp_c, pdir_use, pv_p=pv_use)
                self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
                self.assertIn("OK:True", p_ok.stdout)
                self.assertEqual(_git(user, "-c", "safe.directory=*", "rev-parse", "HEAD"), want_sha)
                self.assertFalse(bp_c.exists())
                self.assertFalse(pp_c.exists())
                if run_as_child:
                    fd_b = cardlock.take(str(bp_c))
                    os.close(fd_b)
                    fd_p = cardlock.take(str(pp_c))
                    os.close(fd_p)

    def test_u1_windows_guide_step8_documents_git_pull_upgrade_from_b127_to_b130(self):
        """U1 docs: docs/WINDOWS.md Step 8 documents plain git pull --ff-only with CiMP closed for b127-b130."""
        wdoc = Path(ROOT, "docs", "WINDOWS.md").read_text(encoding="utf-8")
        self.assertIn("b127", wdoc)
        self.assertIn("b130", wdoc)
        self.assertIn("git pull --ff-only", wdoc)
        self.assertIn("Close CiMP first", wdoc)

if __name__ == "__main__":
    unittest.main()
