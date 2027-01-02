"""Offline tests of tools/cimp/cimp_plansha.py: the controller-side plan SHA gate. Pure stdlib:
hashlib on the local files, a fake scp binary over a local "bench" tree for the real fetch,
name validation, and the three documented status strings. No ssh, no bench, no network.

Run:  python3 -I tests/test_cimp_plansha.py"""
import io
import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import contextlib
import os
import shutil
import stat
import sys
import tempfile
import unittest

REPO = _os_g.path.dirname(_os_g.path.dirname(_os_g.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
import cimp_plansha as ps  # noqa: E402

FAKE_SCP = """#!/bin/sh
# Test double for scp: a download (host:src -> local dst) is a real copy from the
# local "bench" tree, whose paths are absolute on this machine; anything else succeeds.
[ "$1" = "-q" ] && shift
src=$1; dst=$2
case "$src" in
  *:*) src=${src#*:}; [ -f "$src" ] || exit 1 ;;
  *) exit 1 ;;
esac
cp "$src" "$dst"
"""


def _write(path, data):
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    with open(path, "wb") as f:
        f.write(data)


class VerifyPlanFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.local = os.path.join(self.tmp, "plan-local")
        self.remote = os.path.join(self.tmp, "plan-remote")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for name, data in (("plan.json", b"plan-bytes"), ("dump.json", b"dump-bytes")):
            _write(os.path.join(self.local, name), data)
            _write(os.path.join(self.remote, name), data)
        self.scp = os.path.join(self.bin, "scp")
        _write(self.scp, FAKE_SCP.encode())
        os.chmod(self.scp, 0o755)

    def _verify(self, **kw):
        return ps.verify_plan_files(self.local, "plan.json dump.json", "h", self.remote,
                                    scp_bin=self.scp, **kw)

    def test_match(self):
        ok, lines = self._verify()
        self.assertTrue(ok, lines)
        self.assertEqual(lines, ["PLAN SHA MATCH"])

    def test_match_with_card_tag(self):
        ok, lines = self._verify(card="e")
        self.assertTrue(ok, lines)
        self.assertEqual(lines, ["PLAN SHA MATCH (e)"])

    def test_content_mismatch_names_the_file(self):
        _write(os.path.join(self.remote, "dump.json"), b"changed")
        ok, lines = self._verify()
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_MISMATCH)
        self.assertIn("dump.json", lines[0])

    def test_missing_local_file(self):
        os.remove(os.path.join(self.local, "dump.json"))
        ok, lines = self._verify()
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_LOCAL)
        self.assertIn("dump.json", lines[0])

    def test_missing_remote_file(self):
        os.remove(os.path.join(self.remote, "dump.json"))
        ok, lines = self._verify()
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_BENCH)
        self.assertIn("dump.json", lines[0])

    def test_scp_binary_missing(self):
        ok, lines = ps.verify_plan_files(self.local, "plan.json", "h", self.remote,
                                         scp_bin=os.path.join(self.bin, "no-scp-here"))
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_BENCH)
        # The detail names the real cause: the controller cannot run scp at all, so the
        # bench copy was never fetched. It is not "missing on the bench".
        self.assertIn("not runnable", lines[0])

    def test_hanging_scp_times_out_and_fails_closed(self):
        # A hung bench must not hang the boot: subprocess.run kills the scp at the timeout.
        # One python process, no sh wrapper, so the kill reaps it directly; a wrapper's
        # orphaned child would keep the capture pipes open and stall the test.
        slow_scp = os.path.join(self.bin, "slow-scp")
        _write(slow_scp, ("#!%s\nimport time\ntime.sleep(30)\n" % sys.executable).encode())
        os.chmod(slow_scp, 0o755)
        ok, lines = ps.verify_plan_files(self.local, "plan.json", "h", self.remote,
                                         scp_bin=slow_scp, timeout_s=1)
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_BENCH)
        self.assertIn("timed out", lines[0])

    def test_metacharacter_name_fails_closed(self):
        # A hand-crafted plan file name with shell metacharacters passes name validation,
        # but the fetch cannot address it: SFTP-mode scp (OpenSSH >= 9.0 default, which the
        # fake double mirrors) looks for a literal file name. Even with identical bytes on
        # both sides the verdict is fail-closed, never a false MATCH, and the gate runs no
        # remote shell, so a metacharacter cannot execute anything.
        name = "plan;rm.json"
        _write(os.path.join(self.local, name), b"plan-bytes")
        _write(os.path.join(self.remote, name), b"plan-bytes")
        ok, lines = ps.verify_plan_files(self.local, name, "h", self.remote, scp_bin=self.scp)
        self.assertFalse(ok)
        self.assertEqual(lines[-1], ps.STATUS_BENCH)
        self.assertIn(name, lines[0])
        for _root, _dirs, files in os.walk(self.tmp):
            self.assertNotIn("rm.json", files)

    def test_subdirectory_name_mirrored(self):
        _write(os.path.join(self.local, "sub", "plan.json"), b"sub-bytes")
        _write(os.path.join(self.remote, "sub", "plan.json"), b"sub-bytes")
        ok, lines = ps.verify_plan_files(self.local, "sub/plan.json", "h", self.remote,
                                         scp_bin=self.scp)
        self.assertTrue(ok, lines)

    def test_unsafe_names_refused(self):
        for bad in ("-x", "/abs/x", "../escape", "a/../../b"):
            with self.subTest(name=bad):
                ok, lines = ps.verify_plan_files(self.local, bad, "h", self.remote,
                                                 scp_bin=self.scp)
                self.assertFalse(ok)
                self.assertEqual(lines[-1], ps.STATUS_LOCAL)
                self.assertIn("unsafe", lines[0])

    def test_empty_file_list_refused(self):
        ok, lines = ps.verify_plan_files(self.local, "   ", "h", self.remote, scp_bin=self.scp)
        self.assertFalse(ok)
        self.assertIn("no plan files", lines[0])

    def test_fetched_copies_are_private(self):
        # The gate copies plan evidence onto the controller; the copies must not be readable
        # by other users while they live in the temp dir.
        modes = []

        def spy(scp_bin, host, plan_remote, names, tmpdir, timeout_s):
            rc = ps._fetch(scp_bin, host, plan_remote, names, tmpdir, timeout_s)
            modes.extend(stat.S_IMODE(os.stat(os.path.join(tmpdir, n)).st_mode) for n in names)
            return rc

        ok, _lines = self._verify(fetch=spy)
        self.assertTrue(ok)
        self.assertEqual(modes, [0o600, 0o600])


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.local = os.path.join(self.tmp, "plan-local")
        _write(os.path.join(self.local, "plan.json"), b"plan-bytes")

    def _run_main(self, argv, remote_bytes=None, fetch_rc=None):
        orig = ps._fetch

        def fake(scp_bin, host, plan_remote, names, tmpdir, timeout_s):
            if fetch_rc is not None:
                return fetch_rc
            for n in names:
                _write(os.path.join(tmpdir, n), remote_bytes)
            return None

        ps._fetch = fake
        self.addCleanup(setattr, ps, "_fetch", orig)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ps.main(argv)
        return rc, buf.getvalue()

    def test_usage_error(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(ps.main(["only", "two"]), 1)

    def test_match_and_mismatch_exit_codes(self):
        argv = [self.local, "plan.json", "h", "/r", "e", "/bin/scp"]
        rc, out = self._run_main(argv, remote_bytes=b"plan-bytes")
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "PLAN SHA MATCH (e)")
        rc, out = self._run_main(argv, remote_bytes=b"other")
        self.assertEqual(rc, 1)
        self.assertIn("PLAN SHA MISMATCH: stop", out)

    def test_fetch_failure_exit_code(self):
        rc, out = self._run_main([self.local, "plan.json", "h", "/r"],
                                 fetch_rc=("plan.json", "missing or unreadable"))
        self.assertEqual(rc, 1)
        self.assertIn("PLAN SHA FAILED (bench hash): stop", out)


if __name__ == "__main__":
    unittest.main()