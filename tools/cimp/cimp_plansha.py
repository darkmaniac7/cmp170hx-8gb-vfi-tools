"""Plan-file SHA gate, controller side.

The reviewed plan files and the bench copies must match byte for byte before a
boot spends a power cycle on a stale plan. Both sides are hashed here with one
hashlib implementation; the bench copies are fetched with scp, the OpenSSH file
transfer bootrun.sh already depends on for runner staging, so the gate adds no
tool the controller or the bench did not already need. ssh transport integrity
means the bytes hashed are the bytes on the bench, which proves the same
property as hashing on the bench and comparing, while keeping controller
tooling out of a security gate: stock macOS has no sha256sum, third-party
builds vary in output format, and BSD wc left-pads its count, which broke the
string comparison this gate used to make.

The bench-side guard at burn exec time (cimp_burn.py, sha256sum -c, exit 73)
is separate and unchanged.

The three status strings are part of the documented contract (bootrun.sh exit
4, the hunter's stop messages, docs/walkthrough/RECOVERY.md and KNOWN_ISSUES.md
quote them verbatim): keep them byte-identical.
"""
import hashlib
import os
import shlex
import subprocess
import sys
import tempfile

STATUS_LOCAL = "PLAN SHA FAILED (local hash): stop"
STATUS_BENCH = "PLAN SHA FAILED (bench hash): stop"
STATUS_MISMATCH = "PLAN SHA MISMATCH: stop"

# Plan files are KiB-scale (even the 512-row die dump is tens of KiB), so 64 MiB is
# what a bench copy may grow to before the gate rejects it; no real plan file comes
# near it. Checked after the transfer: it bounds what the gate keeps and accepts.
MAX_FETCH_BYTES = 64 << 20


def _unsafe_name(name):
    return (not name or name.startswith("-") or name.startswith("/")
            or ".." in name.split("/"))


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch(scp_bin, host, plan_remote, names, tmpdir, timeout_s):
    """scp each bench copy into tmpdir at its mirrored relative name, mode 0600.

    Returns None when every file arrived, otherwise the first file that could not
    be fetched as (name, reason): "missing or unreadable", "not runnable",
    "timed out" or "too large".
    """
    for n in names:
        dst = os.path.join(tmpdir, n)
        parent = os.path.dirname(dst)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        # The quoting is for the remote login shell legacy scp (OpenSSH < 9.0) runs;
        # SFTP-mode scp takes the path literally, so a hand-crafted name with shell
        # metacharacters fails closed there instead of matching. Names cimp generates
        # are all inside the safe set, so the quote is the identity for them.
        src = "%s:%s" % (host, shlex.quote(os.path.join(plan_remote, n)))
        try:
            p = subprocess.run([scp_bin, "-q", src, dst], capture_output=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return n, "timed out"
        except FileNotFoundError:
            return n, "not runnable"
        except OSError:
            return n, "missing or unreadable"
        if p.returncode != 0 or not os.path.isfile(dst):
            return n, "missing or unreadable"
        if os.path.getsize(dst) > MAX_FETCH_BYTES:
            return n, "too large"
        os.chmod(dst, 0o600)
    return None


def _fetch_problem(name, reason):
    if reason == "not runnable":
        return "scp is not runnable on the controller, so the bench copy of %s was not fetched" % name
    if reason == "timed out":
        return "the fetch of the bench copy of %s timed out" % name
    if reason == "too large":
        return "the bench copy of %s is larger than the %d MiB cap" % (name, MAX_FETCH_BYTES >> 20)
    return "the bench copy of %s is missing or unreadable" % name


def verify_plan_files(plan_local, plan_files, ssh_host, plan_remote, *,
                      scp_bin="scp", timeout_s=120, card="", fetch=None):
    """True when every plan file exists on both sides and the bytes match.

    plan_files is word-split, the semantics the gate's unquoted sha256sum call
    always had. fetch(scp_bin, host, plan_remote, names, tmpdir, timeout_s)
    returns None or (name, reason) for the first unfetchable file; injectable
    for tests. Returns (ok, lines): the caller prints the lines; bootrun.sh
    prints them to its stdout, which the hunter captures into the per-boot
    log (boot-NN.out), not the tee'd run log.
    """
    fetch = fetch or _fetch
    names = plan_files.split()
    for n in names:
        if _unsafe_name(n):
            return False, ["plan sha: refusing unsafe plan file name %r" % n, STATUS_LOCAL]
    if not names:
        return False, ["plan sha: no plan files listed", STATUS_LOCAL]
    local = {}
    for n in names:
        try:
            local[n] = _sha256_file(os.path.join(plan_local, n))
        except OSError:
            return False, ["plan sha: cannot read %s in %s" % (n, plan_local), STATUS_LOCAL]
    with tempfile.TemporaryDirectory(prefix="cimp-plansha-") as tmpdir:
        bad = fetch(scp_bin, ssh_host, plan_remote, names, tmpdir, timeout_s)
        if bad:
            return False, ["plan sha: %s" % _fetch_problem(*bad), STATUS_BENCH]
        remote = {}
        for n in names:
            try:
                remote[n] = _sha256_file(os.path.join(tmpdir, n))
            except OSError:
                return False, ["plan sha: the fetched copy of %s is missing or unreadable" % n,
                               STATUS_BENCH]
    for n in names:
        if local[n] != remote[n]:
            return False, ["plan sha: %s differs from the reviewed plan" % n, STATUS_MISMATCH]
    return True, ["PLAN SHA MATCH (%s)" % card if card else "PLAN SHA MATCH"]


def main(argv):
    if len(argv) < 4:
        print("usage: cimp_plansha.py PLAN_LOCAL PLAN_FILES SSH_HOST PLAN_REMOTE [CARD [SCP_BIN]]",
              file=sys.stderr)
        return 1
    plan_local, plan_files, ssh_host, plan_remote = argv[:4]
    card = argv[4] if len(argv) > 4 else ""
    scp_bin = argv[5] if len(argv) > 5 else "scp"
    ok, lines = verify_plan_files(plan_local, plan_files, ssh_host, plan_remote,
                                  scp_bin=scp_bin, card=card)
    for ln in lines:
        print(ln)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))