"""CiMP safe burner CLI wrapping tools/burn/vfi_burn.py (LOCAL DRAFT, pending live card verification).

  cimp burn check       offline ffcheck + Node cross-check + SHA-256 sums
  cimp burn status      read-only fuse controller status on the bench (window open/closed)
  cimp burn arm-check   full pre-burn checks + volatile arming on the bench (cannot program)
  cimp burn run         interactive TTY burn on the bench via ssh -t (--step default; never --yes)
  cimp burn verify      offline post-burn cold snapshot check + fuseplan no-op verification

Burning happens ONLY through explicit `cimp burn run` with an interactive terminal (TTY) for human
confirmation. `cimp hunt` never burns (NO_ON_HOLD=1). Standard library only (plus Node for cross-check).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import termios
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(TOOLS)
BURN_DIR = os.path.join(TOOLS, "burn")
FUSEPLAN_HTML = os.path.join(TOOLS, "fuseplan", "fuseplan.html")
RC_SHA_GUARD_MISMATCH = 73
RC_PICO_LOCK_OPEN = 74
RC_PICO_LOCK_BUSY = 75

for _d in (HERE, TOOLS, BURN_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import cardlock  # noqa: E402
import cimp_a100 as ca  # noqa: E402
import cimp_plan as cp  # noqa: E402
import ffcheck as fc  # noqa: E402
import vfi_burn as vb  # noqa: E402


def _validate_remote_dir(name: str, path: str) -> str:
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", path or ""):
        raise SystemExit("REFUSED: unsafe %s path %r" % (name, path))
    return path


def _flush_stdin() -> None:
    try:
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (termios.error, OSError, ValueError):
        pass


def _input_exact_no_echo(prompt: str) -> str:
    """Read one line exactly as typed (only the line ending removed); on a TTY the typed text is not echoed."""
    fd = None
    saved = None
    try:
        if sys.stdin.isatty():
            fd = sys.stdin.fileno()
            saved = termios.tcgetattr(fd)
    except (termios.error, OSError, ValueError, io.UnsupportedOperation):
        fd = saved = None
    if saved is None:
        return input(prompt)
    quiet = list(saved)
    quiet[3] = quiet[3] & ~termios.ECHO
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, quiet)
        line = sys.stdin.readline()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        sys.stdout.write("\n")
        sys.stdout.flush()
    if not line:
        raise EOFError
    return line[:-1] if line.endswith("\n") else line


@contextlib.contextmanager
def _preserve_tty_termios():
    """Save stdin termios settings around interactive ssh and restore them on exit (even on error)."""
    fd = None
    saved = None
    try:
        if sys.stdin.isatty():
            fd = sys.stdin.fileno()
            saved = termios.tcgetattr(fd)
    except (termios.error, OSError, ValueError, io.UnsupportedOperation):
        fd = None
        saved = None
    try:
        yield
    finally:
        if fd is not None and saved is not None:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, saved)
            except (termios.error, OSError, ValueError):
                pass


def _resolve_card_files(eff: dict, cards: dict, a):
    """Resolve (card_label, card_cfg, plan_path, snap_path, want_plan_sha, want_snap_sha)."""
    label = getattr(a, "card", None) or eff.get("card") or ""
    if label and not re.fullmatch(r"[A-Za-z0-9_]+", label):
        raise SystemExit("REFUSED: invalid card label %r (letters, digits and _ only)" % label)
    cc = cards.get(label, {}) if label else {}
    plan_local = cc.get("plan_local", "")
    die_dump = cc.get("die_dump", "")
    plan_files = cc.get("plan_files", "").split()

    snap = getattr(a, "snapshot", None) or ""
    if not snap and plan_local and die_dump:
        snap = os.path.join(plan_local, die_dump)

    plan = getattr(a, "plan", None) or ""
    if not plan and plan_local and plan_files:
        others = [f for f in plan_files if f != die_dump]
        if len(others) == 1:
            plan = os.path.join(plan_local, others[0])

    want_psha = (getattr(a, "plan_sha256", None) or cc.get("plan_sha256") or "").strip().lower()
    want_ssha = (getattr(a, "snapshot_sha256", None) or cc.get("snapshot_sha256") or "").strip().lower()
    return label, cc, plan, snap, want_psha, want_ssha


def _py_cmd_prefix(cimp_mod, eff: dict) -> str:
    q = cimp_mod.shell_q
    parts = [q(x) for x in shlex.split(eff.get("bench_taskset") or "")]
    parts.append(q(eff["bench_py"]))
    return " ".join(parts)


def _sha_guard_prefix(cimp_mod, verify_staged: list[tuple[str, str]] | None) -> str:
    """Build inline bench-side sha256sum -c verification prefix exiting RC_SHA_GUARD_MISMATCH (73) on mismatch."""
    if not verify_staged:
        return ""
    q = cimp_mod.shell_q
    check_args = " ".join(q("%s  %s" % (sha, rpath)) for sha, rpath in verify_staged)
    return (
        "{ for _s in %s; do printf '%%s' \"$_s\"; echo; done; } | sha256sum -c --status - || "
        "{ echo 'REFUSED: staged burner tool SHA-256 mismatch on bench before exec' >&2; exit %d; };"
    ) % (check_args, RC_SHA_GUARD_MISMATCH)


def _wrap_pico_lock(cimp_mod, remote_cmd: str, verify_staged: list[tuple[str, str]] | None = None) -> str:
    """Disable SIGQUIT/SIGTSTP on remote pty (keep ISIG for Ctrl-C -> Guard), lock fd 9 non-blocking
    (exit 74 lock-open failure, 75 lock busy), optionally re-verify staged burner file SHA-256 digests
    on the bench (exit 73 on mismatch), then exec vfi_burn directly."""
    q = cimp_mod.shell_q
    lock_path = os.environ.get("VFI_PICO_LOCK") or cardlock.PICO_LOCK_PATH
    prefix = "stty quit undef susp undef 2>/dev/null; exec 9>>%s || exit %d; flock -n -E %d 9 || exit $?;" % (
        q(lock_path), RC_PICO_LOCK_OPEN, RC_PICO_LOCK_BUSY)
    sha_guard = _sha_guard_prefix(cimp_mod, verify_staged)
    if sha_guard:
        return "%s %s exec %s" % (prefix, sha_guard, remote_cmd)
    return "%s exec %s" % (prefix, remote_cmd)


CLEAN_TREE_PATHS = (
    "tools/burn",
    "tools/cardlock.py",
    "tools/fuseplan",
    "tools/cimp",
    "cimp",
    "tools/vfi_snap.py",
    "tools/vfi_common.py",
)

# Pinned SHA-256 digests of the 18 repo-ext burner/planner/snap core files (README.md excluded).
FROZEN_CORE_SHA256: dict[str, str] = {
    "tools/burn/vfi_burn.py": "2accb4312fd3feec1ee8dae07eb70beeeac160357f096fd899711141728b511f",
    "tools/burn/ffcheck.py": "1d7b31da3290875ae9db84eb2f3980974fd4f3f1803b176fc0d589453b480f09",
    "tools/burn/ffmacro.py": "81d9cd7d1689aa5955eeb4d1ec8cee1f9872c637748c8ae985d29bbb9b475451",
    "tools/burn/fuseplan_export.js": "5cf4bbb5474cd46c69ecb92e435e2eb765cee1f99cfa1edee40512ff15321191",
    "tools/burn/media_sweep.py": "e0029e9a858caf42018ece387031be5571503227e09919fec4a0821e2fd0387b",
    "tools/fuseplan/build.py": "0010fe022867f7a1f824cd313ba99ca8919729001047a983cfc9bb60c636e970",
    "tools/fuseplan/fuseplan.html": "f3ff2b3314d43af7281779ab72bb5009fe819059949c59f243ebde38ae96cb32",
    "tools/fuseplan/src/core.js": "b67d376b99992d682bede241fe8b40de2c48296b8bd73709af48b4e0a3672550",
    "tools/fuseplan/src/page.html": "b92ba9ca3d7136370c85b9ec7f72da451705a03f39e8546a577ca5709807ab17",
    "tools/fuseplan/src/ui.js": "23cdee8f51b8d81c4ef32d705722feebaf5bf3962eb7fb7ce3b2ae3e1ebfbbed",
    "tools/fuseplan/tests/make_cases.py": "d1e60f038bd052dc6f4faf444a6548b12e25ea682c465dd3421486e8c9ea3ae2",
    "tools/fuseplan/tests/mutants.js": "6628443042cd8ef0b27de05ff1a9f9a15106fc0b2e54bcfc1c3f5d5c85e790fc",
    "tools/fuseplan/tests/ref_runner.py": "0672c73bd15ca7b2a71ec21538f389cfd804c99640ce057f8c2c2125cfc8d3d1",
    "tools/fuseplan/tests/run_all.sh": "2453d8a37d1485ea00489e7c7196edc884ae7541104f8e4f1b4a6b945ac5333c",
    "tools/fuseplan/tests/run_tests.js": "0e6b208856fb024d9ddec8c57cd7585c184d0c40daca3803dc41766ac244f6a1",
    "tools/cardlock.py": "725a2f03b3bdc64622b2409afd1b451dba5b78ea0b8d4fbdf83a72e1399058cc",
    "tools/vfi_snap.py": "7a5bbb001e1a5ae708f56e79275fd13c7c4a23b74385c21f8fd6b2540f695422",
    "tools/vfi_common.py": "894a0c195216ef34eba31bc0ac7945fdc616eb5b52388b625d0ba12ee3ef964b",
}

CORE_PIN_TAG: str = hashlib.sha256(
    "\n".join("%s=%s" % kv for kv in sorted(FROZEN_CORE_SHA256.items())).encode("ascii")
).hexdigest()[:8]


def _stage_root(bdir: str) -> str:
    """Isolated per-pin staging root <bench_dir>/burn-<CORE_PIN_TAG> so repo/ and repo-ext/ never collide."""
    return os.path.join(bdir, "burn-%s" % CORE_PIN_TAG)


def _staged_burn_items(bdir: str, need_planner: bool = True) -> list[tuple[str, str]]:
    """Return [(repo_rel_path, remote_path), ...] strictly under <bench_dir>/burn-<CORE_PIN_TAG>."""
    root = _stage_root(bdir)
    rel_items = [
        ("tools/burn/vfi_burn.py", os.path.join(root, "burn", "vfi_burn.py")),
        ("tools/burn/ffcheck.py", os.path.join(root, "burn", "ffcheck.py")),
        ("tools/burn/ffmacro.py", os.path.join(root, "burn", "ffmacro.py")),
        ("tools/burn/fuseplan_export.js", os.path.join(root, "burn", "fuseplan_export.js")),
        ("tools/cardlock.py", os.path.join(root, "cardlock.py")),
    ]
    if need_planner:
        rel_items.append(("tools/fuseplan/fuseplan.html", os.path.join(root, "fuseplan", "fuseplan.html")))
    return rel_items


def _staged_verify_pairs(bdir: str, need_planner: bool = True) -> list[tuple[str, str]]:
    """Return [(pinned_sha256, remote_path), ...] for inline bench-side sha256sum -c verification."""
    return [(FROZEN_CORE_SHA256[rel], rpath) for rel, rpath in _staged_burn_items(bdir, need_planner=need_planner)]


def _remote_vfi_burn_path(eff: dict) -> str:
    bdir = _validate_remote_dir("bench_dir", eff["bench_dir"])
    return os.path.join(_stage_root(bdir), "burn", "vfi_burn.py")

def verify_core_pin(repo_root: str = REPO_ROOT, log=print) -> bool:
    """Verify every frozen core file matches its pinned SHA-256; fail closed on mismatch or missing file."""
    bad = []
    for rel, want in FROZEN_CORE_SHA256.items():
        path = os.path.join(repo_root, rel)
        try:
            got = fc.sha256_file(path).lower()
        except OSError:
            bad.append("%s (missing)" % rel)
            continue
        if got != want:
            bad.append(rel)
    if bad:
        log("REFUSED: the burner core differs from the reviewed build; do not edit tools/burn (see AGENTS.md) [%s]"
            % ", ".join(bad))
        return False
    return True


def _git_head(repo_root: str = REPO_ROOT) -> str:
    """Return current git HEAD SHA for journal and verification brief provenance."""
    if not os.path.exists(os.path.join(repo_root, ".git")):
        return "no-git"
    try:
        p = subprocess.run(["git", "-C", repo_root, "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def _map_flock_rc(rc: int, lock_path: str | None = None, log=print) -> int | None:
    """Map pre-exec SHA guard (73) and Pico lock exit codes (74 open failure, 75 busy, sysexits 64..78 or 127) to clear REFUSED messages."""
    lp = lock_path or os.environ.get("VFI_PICO_LOCK") or cardlock.PICO_LOCK_PATH
    if rc == RC_SHA_GUARD_MISMATCH:
        log("REFUSED: staged burner tool SHA-256 mismatch on bench before exec (rc 73)")
        return vb.RC_REFUSED
    if rc == RC_PICO_LOCK_BUSY:
        log("REFUSED: Pico lock busy (%s is held by another Pico tool or watch --live-temp)" % lp)
        return vb.RC_REFUSED
    if rc == RC_PICO_LOCK_OPEN:
        log("REFUSED: bench Pico lock open failed (rc 74 on %s; check /run/lock permissions)" % lp)
        return vb.RC_REFUSED
    if rc in range(64, 79) or rc == 127:
        log("REFUSED: bench Pico lock command failed (flock rc=%d on %s; check flock and /run/lock permissions)" % (rc, lp))
        return vb.RC_REFUSED
    return None


def _check_clean_burn_tree(repo_root: str = REPO_ROOT, log=print) -> bool:
    """Refuse `cimp burn run` when burner/planner/wrapper source files have uncommitted git edits."""
    if not os.path.exists(os.path.join(repo_root, ".git")):
        log("REFUSED: not a git checkout; burning requires a committed tree")
        return False
    try:
        p = subprocess.run(
            ["git", "-C", repo_root, "status", "--porcelain", "--untracked-files=all", "--", *CLEAN_TREE_PATHS],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log("REFUSED: could not check git status of burner tree: %s" % e)
        return False
    if p.returncode != 0:
        log("REFUSED: git status check of burner tree failed: %s" % (p.stderr or p.stdout).strip())
        return False
    dirty = p.stdout.strip()
    if dirty:
        log("REFUSED: uncommitted changes in burner/planner/wrapper tree (commit or revert before burning):\n%s" % dirty)
        return False
    return True


def _parse_sha256sum(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            out[parts[1].lstrip("*")] = parts[0].lower()
    return out


def _stage_burn_tools(cimp_mod, env: dict, batch: list[str], eff: dict, need_planner: bool = True) -> dict[str, str]:
    """Hash-verify tools/burn/, tools/cardlock.py and fuseplan.html on bench; copy only on mismatch."""
    pin_msgs: list[str] = []
    if not verify_core_pin(REPO_ROOT, log=pin_msgs.append):
        raise SystemExit(
            pin_msgs[-1]
            if pin_msgs
            else "REFUSED: the burner core differs from the reviewed build; do not edit tools/burn (see AGENTS.md)"
        )
    q = cimp_mod.shell_q
    bdir = _validate_remote_dir("bench_dir", eff["bench_dir"])
    rel_items = _staged_burn_items(bdir, need_planner=need_planner)
    items = [(rel, os.path.join(REPO_ROOT, rel), rpath) for rel, rpath in rel_items]

    local_shas: dict[str, str] = {}
    pinned_shas: dict[str, str] = {}
    bad_pin: list[str] = []
    for rel, lpath, rpath in items:
        want = FROZEN_CORE_SHA256.get(rel)
        try:
            got = fc.sha256_file(lpath).lower()
        except OSError:
            bad_pin.append("%s (missing)" % rel)
            continue
        if not want or got != want:
            bad_pin.append(rel)
            continue
        local_shas[rpath] = got
        pinned_shas[rpath] = want
    if bad_pin:
        raise SystemExit(
            "REFUSED: the burner core differs from the reviewed build; do not edit tools/burn (see AGENTS.md) [%s]"
            % ", ".join(bad_pin)
        )

    sha_cmd = "sha256sum %s 2>/dev/null || true" % " ".join(q(r) for _, _, r in items)
    p = subprocess.run(["ssh"] + batch + ["cimp-bench", sha_cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise SystemExit("cimp burn: ssh sha256sum on bench failed: %s" % (p.stderr or p.stdout).strip())
    remote_shas = _parse_sha256sum(p.stdout)

    mismatched = [(rel, lpath, rpath) for rel, lpath, rpath in items if remote_shas.get(rpath) != pinned_shas[rpath]]
    if mismatched:
        need_dirs = sorted({os.path.dirname(rpath) for _, _, rpath in mismatched})
        mk = "mkdir -p %s" % " ".join(q(d) for d in need_dirs)
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", mk], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: ssh mkdir on bench failed: %s" % (p.stderr or p.stdout).strip())

        by_dir: dict[str, list[str]] = {}
        for _, lpath, rpath in mismatched:
            by_dir.setdefault(os.path.dirname(rpath), []).append(lpath)
        for rdir, src_list in by_dir.items():
            dst = "cimp-bench:%s/" % rdir
            p = subprocess.run(["scp", "-q"] + src_list + [dst], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
            if p.returncode != 0:
                raise SystemExit("cimp burn: scp to %s failed: %s" % (dst, (p.stderr or p.stdout).strip()))

        p = subprocess.run(["ssh"] + batch + ["cimp-bench", sha_cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: ssh post-copy sha256sum failed: %s" % (p.stderr or p.stdout).strip())
        remote_shas = _parse_sha256sum(p.stdout)
        still_bad = [rpath for _, _, rpath in items if remote_shas.get(rpath) != pinned_shas[rpath]]
        if still_bad:
            raise SystemExit("REFUSED: bench burner tool SHA-256 mismatch after staging: %s" % ", ".join(still_bad))

    head_sha = _git_head(REPO_ROOT)
    print("repo git HEAD: %s" % head_sha)
    print("bench burner tools sha256 verified (%d/%d copied):" % (len(mismatched), len(items)))
    rel_shas = {}
    for rel, _, rpath in items:
        rel_shas[rel] = local_shas[rpath]
        print("  %s  %s" % (local_shas[rpath], rel))
    return rel_shas


def _resolve_bench_bdf(cimp_mod, env: dict, batch: list[str], cc: dict, bdf_flag: str) -> str:
    bdf = (bdf_flag or cc.get("bdf") or "").strip()
    if bdf:
        return vb.bdf_type(bdf)
    cmd = "{ lspci -Dn -d 10de:20c2 2>/dev/null; lspci -Dn -d 10de:20b5 2>/dev/null; } | awk '{print $1}' | sort -u"
    p = subprocess.run(["ssh"] + batch + ["cimp-bench", cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise SystemExit("cimp burn: failed to detect 10de:20c2 or 10de:20b5 on bench: %s" % (p.stderr or p.stdout).strip())
    found = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
    if len(found) != 1:
        raise SystemExit("cimp burn: expected exactly one 10de:20c2 or 10de:20b5 card on bench, found %d (pass --bdf)" % len(found))
    return vb.bdf_type(found[0])


burnstate_path = cp.burnstate_path
burnstate_journal_path = cp.burnstate_journal_path
append_burnstate_journal = cp.append_burnstate_journal
load_burnstate = cp.load_burnstate
burn_rc_requires_verify = cp.burn_rc_requires_verify
mark_boot_armed = cp.mark_boot_armed
clear_pending_verify_on_clean_refusal = cp.clear_pending_verify_on_clean_refusal
record_burn_outcome = cp.record_burn_outcome
record_verify_attempt = cp.record_verify_attempt
get_verify_required = cp.get_verify_required
clear_verify_required = cp.clear_verify_required
check_verify_not_owed = cp.check_verify_not_owed
get_suspect = cp.get_suspect
check_not_suspect = cp.check_not_suspect
get_media_functional_owed = cp.get_media_functional_owed
check_media_functional_not_owed = cp.check_media_functional_not_owed
ack_media_functional = cp.ack_media_functional
get_replan_required = cp.get_replan_required
require_bench_identity = cp.require_bench_identity
BenchIdentityConflictError = cp.BenchIdentityConflictError
bench_locked = cp.bench_locked
canonical_snapshot_sha256 = cp.canonical_snapshot_sha256
snapshot_die_id_sha256 = cp.snapshot_die_id_sha256
record_fresh_cold_capture = cp.record_fresh_cold_capture
load_anchor_cache = cp.load_anchor_cache
record_anchor_cache = cp.record_anchor_cache
read_remote_bench_anchor = cp.read_remote_bench_anchor
read_remote_bench_identity = cp.read_remote_bench_identity
read_remote_bench_id = cp.read_remote_bench_id
enforce_bench_gate = cp.enforce_bench_gate
check_remote_bench_id_gate = cp.check_remote_bench_id_gate
find_unidentified_owed_records = cp.find_unidentified_owed_records
check_unidentified_owed_records = cp.check_unidentified_owed_records
backfill_legacy_retirement_shas = cp.backfill_legacy_retirement_shas
check_no_extended_state = cp.check_no_extended_state
check_identity_edit_lock_free = cp.check_identity_edit_lock_free
inspect_bench_conflicts = cp.inspect_bench_conflicts
rebind_bench_identity = cp.rebind_bench_identity
check_plan_not_abandoned = cp.check_plan_not_abandoned
clear_replan_required_for_new_plan = cp.clear_replan_required_for_new_plan
is_burn_suspect_acked = cp.is_burn_suspect_acked
can_abandon_verify_entry = cp.can_abandon_verify_entry
abandon_verify_required = cp.abandon_verify_required
ack_suspect = cp.ack_suspect
cas_restore_burnstate_after_lock_refusal = cp.cas_restore_burnstate_after_lock_refusal
controller_lock_paths = cp.controller_lock_paths
controller_lock_path = cp.controller_lock_path
clear_burnstate = cp.clear_burnstate
record_cold_cycle = cp.record_cold_cycle
read_bench_boot_id = cp.read_bench_boot_id
check_boot_not_consumed = cp.check_boot_not_consumed


def _restore_burnstate_after_lock_refusal(cimp_mod, profile: str, label: str, prev_bs: dict,
                                          cfg: dict | None = None, write_token: str = "",
                                          live_macs=None) -> bool:
    """CAS-restore burnstate while bench lock is held if remote flock wrapper failed before exec'ing vfi_burn."""
    return cp.cas_restore_burnstate_after_lock_refusal(
        cimp_mod, profile, label, prev_bs, write_token=write_token, cfg=cfg, live_macs=live_macs,
    )


def _check_not_abandoned_paths(cimp_mod, profile: str, plan_path: str, snap_path: str,
                               want_psha: str, want_ssha: str, cfg: dict | None = None,
                               card_label: str = "") -> tuple[bool, str]:
    psha = want_psha
    ssha = want_ssha
    if not psha and plan_path and os.path.isfile(plan_path):
        try:
            psha = fc.sha256_file(plan_path)
        except OSError:
            psha = ""
    if not ssha and snap_path and os.path.isfile(snap_path):
        try:
            ssha = fc.sha256_file(snap_path)
        except OSError:
            ssha = ""
    return cp.check_plan_not_abandoned(
        cimp_mod, profile, plan_sha256=psha, snapshot_sha256=ssha,
        snapshot_path=snap_path, card_label=card_label, cfg=cfg,
    )


def _normalize_allow_groups(raw, extra_red=()) -> tuple[str, ...]:
    """Validate and sort repeatable --allow-group / --allow-red-group values against EXTENDED_GROUPS + RED_GROUPS."""
    ext = tuple(getattr(fc, "EXTENDED_GROUPS", cp.EXTENDED_GROUPS))
    red = tuple(getattr(fc, "RED_GROUPS", cp.RED_GROUPS))
    allowed = ext + red
    allowed_set = set(allowed)
    out = set()
    for g in list(raw or ()) + list(extra_red or ()):
        if g not in allowed_set:
            raise SystemExit("REFUSED: unsupported --allow-group %r (allowed: %s)" % (g, ", ".join(allowed)))
        out.add(g)
    return tuple(sorted(out))


def _ordered_extended_groups(allow) -> list[str]:
    """Return Yellow extended groups in fc.GROUP_ORDER (matching vfi_burn.py ENABLE token ordering)."""
    allow_set = set(allow or ())
    order = tuple(getattr(fc, "GROUP_ORDER", ("compute", "memory", "pcie", "nvdec", "nvjpg_ofa", "sys_pipe")))
    ext = set(getattr(fc, "EXTENDED_GROUPS", cp.EXTENDED_GROUPS))
    return [g for g in order if g in allow_set and g in ext]


def _ordered_red_groups(allow) -> list[str]:
    """Return Red groups in fc.GROUP_ORDER."""
    allow_set = set(allow or ())
    red = tuple(getattr(fc, "RED_GROUPS", cp.RED_GROUPS))
    order = tuple(getattr(fc, "GROUP_ORDER", ())) + red
    seen = set()
    out = []
    for g in order:
        if g in allow_set and g in red and g not in seen:
            seen.add(g)
            out.append(g)
    return out


def _plan_devid_target(plan: dict | None) -> int | None:
    """Return target PCI DEVID (e.g. 0x20B5 or 0x20C2) if plan includes a100_devid, else None."""
    if not isinstance(plan, dict):
        return None
    if "a100_devid" not in (plan.get("groups") or ()):
        return None
    dt = plan.get("devid_target")
    if isinstance(dt, int) and not isinstance(dt, bool):
        return int(dt)
    if isinstance(dt, str) and dt.strip():
        try:
            return int(dt.strip(), 0)
        except ValueError:
            pass
    for r in plan.get("records") or ():
        if r.get("chain") == 2 and r.get("block") == 37:
            return (int(r["new"]) >> 1) & 0x7FFF
    return 0x20B5


def _probe_bench_a100_telemetry(cimp_mod, env: dict, batch: list[str], bdf: str,
                                remote_flasher: str = "") -> dict:
    """Read-only SSH probe collecting bench /proc/iomem, lspci -vv, /proc/modules, PCI class, bound driver, /sys/module/nvidia, and optional flasher --list."""
    q = cimp_mod.shell_q
    sep = "__CIMP_A100_SEP__"
    fl_cmd = ("%s --list 2>&1 || true" % q(remote_flasher)) if remote_flasher else "true"
    script = (
        "cat /proc/iomem 2>/dev/null || true; "
        "printf '\\n%s\\n'; lspci -vv -s %s 2>/dev/null || true; "
        "printf '\\n%s\\n'; cat /proc/modules 2>/dev/null || true; "
        "printf '\\n%s\\n'; cat /sys/bus/pci/devices/%s/class 2>/dev/null || true; "
        "printf '\\n%s\\n'; [ -L /sys/bus/pci/devices/%s/driver ] && basename \"$(readlink -f /sys/bus/pci/devices/%s/driver)\" || true; "
        "printf '\\n%s\\n'; [ -d /sys/module/nvidia ] && echo 1 || echo 0; "
        "printf '\\n%s\\n'; %s"
        % (sep, q(bdf), sep, sep, q(bdf), sep, q(bdf), q(bdf), sep, sep, fl_cmd)
    )
    p = subprocess.run(["ssh"] + batch + ["cimp-bench", script],
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    parts = (p.stdout or "").split("\n" + sep + "\n")
    while len(parts) < 7:
        parts.append("")
    return {
        "ok": p.returncode == 0,
        "returncode": p.returncode,
        "stderr": (p.stderr or "").strip(),
        "iomem_text": parts[0],
        "lspci_vv_text": parts[1],
        "modules_text": parts[2],
        "pci_class_text": parts[3].strip(),
        "bound_driver": parts[4].strip(),
        "sys_module_nvidia": parts[5].strip() == "1",
        "flasher_list_text": parts[6],
    }


def check_a100_preflight_for_burn(
    plan: dict | None,
    *,
    bdf: str = "",
    flasher_path: str = "",
    rom_path: str = "",
    backup_dir: str = "",
    card: str = "",
    expected_die_id_sha256: str = "",
    iomem_text: str | None = None,
    lspci_vv_text: str | None = None,
    modules_text: str | None = None,
    pci_class_text: str | None = None,
    bound_driver: str | None = None,
    sys_module_nvidia: bool | None = None,
    flasher_list_text: str | None = None,
    check_host: bool = True,
) -> dict:
    """Automatic A100 preflight gate before burning a100_devid -> 0x20B5 (rollback -> 0x20C2 is never blocked)."""
    target = _plan_devid_target(plan)
    if target != 0x20B5:
        return {"required": False, "ok": True, "errors": [], "checks": {}}
    if not check_host:
        errors: list[str] = []
        checks: dict = {}
        if not flasher_path:
            ok_fl, msg_fl = False, "no nvflashk/nvflash binary specified (--a100-flasher)"
        else:
            ok_fl, msg_fl = ca.verify_flasher_elf(flasher_path, require_exec=True)
        checks["flasher"] = {"ok": ok_fl, "detail": msg_fl}
        if not ok_fl:
            errors.append("flasher: " + msg_fl)
        if not rom_path:
            rom = {"ok": False, "error": "no target A100 SPI ROM specified (--a100-rom)"}
        else:
            rom = ca.verify_target_rom(flasher_path if ok_fl else "", rom_path)
        checks["rom"] = rom
        if not rom["ok"]:
            errors.append("rom: " + rom["error"])
        if not backup_dir:
            bk = {"ok": False, "error": "no stock backup directory specified (--a100-backup-dir)"}
        else:
            bk = ca.verify_backup_dir(backup_dir, card=card, expected_die_id_sha256=expected_die_id_sha256)
        checks["backup"] = bk
        if not bk["ok"]:
            errors.append("backup: " + bk["error"])
        return {"required": True, "ok": not errors, "errors": errors, "checks": checks}
    res = ca.run_preflight(
        bdf=bdf,
        flasher=flasher_path,
        rom=rom_path,
        backup_dir=backup_dir,
        card=card,
        expected_die_id_sha256=expected_die_id_sha256,
        iomem_text=iomem_text,
        lspci_vv_text=lspci_vv_text,
        modules_text=modules_text,
        sys_module_nvidia=bool(sys_module_nvidia) if sys_module_nvidia is not None else False,
        bound_driver=bound_driver,
        class_hex=pci_class_text,
        list_output=flasher_list_text,
    )
    return {"required": True, "ok": res["ok"], "errors": res["errors"], "checks": res["checks"]}


def _read_plan_meta(plan_path: str) -> tuple[list[str], dict[str, int]]:
    """Best-effort read of (groups, media_keep_off) from a local plan JSON without failing on invalid files."""
    if not plan_path or not os.path.isfile(plan_path):
        return [], {}
    try:
        with open(plan_path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, ValueError):
        return [], {}
    if not isinstance(obj, dict):
        return [], {}
    groups = [g for g in (obj.get("groups") or []) if isinstance(g, str)]
    mko_raw = obj.get("media_keep_off")
    mko: dict[str, int] = {}
    if isinstance(mko_raw, dict):
        for k in ("nvdec", "nvjpg_ofa"):
            v = mko_raw.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                mko[k] = v
    return groups, mko


def _cli_media_keep_off(a) -> dict[str, int]:
    """Read media_keep_off strictly from explicit CLI flags (never auto-filled from plan JSON)."""
    out: dict[str, int] = {}
    cli_nv = getattr(a, "media_keep_off_nvdec", None)
    cli_jo = getattr(a, "media_keep_off_nvjpg_ofa", None)
    if cli_nv is not None:
        out["nvdec"] = cli_nv
    if cli_jo is not None:
        out["nvjpg_ofa"] = cli_jo
    return out


def _require_explicit_cli_media_args(plan_path: str, a) -> tuple[dict[str, int], str] | None:
    """When a plan includes nvdec or nvjpg_ofa, require --media-keep-off-* and --media-sweep
    explicitly on CLI (never silently auto-filling them from plan JSON)."""
    plan_groups, _plan_mko = _read_plan_meta(plan_path)
    media_in_plan = [g for g in cp.MEDIA_GROUPS if g in plan_groups]
    cli_mko = _cli_media_keep_off(a)
    cli_sweep = (getattr(a, "media_sweep", "") or "").strip()
    if media_in_plan:
        missing = []
        if "nvdec" in media_in_plan and "nvdec" not in cli_mko:
            missing.append("--media-keep-off-nvdec <0..31>")
        if "nvjpg_ofa" in media_in_plan and "nvjpg_ofa" not in cli_mko:
            missing.append("--media-keep-off-nvjpg-ofa <0|1>")
        if not cli_sweep:
            missing.append("--media-sweep <file>")
        if missing:
            print(
                "REFUSED: plan includes media group(s) (%s); pass %s explicitly on CLI "
                "(never auto-filled from plan JSON)" % (", ".join(media_in_plan), " and ".join(missing))
            )
            return None
    return cli_mko, cli_sweep


def _expected_enable_token(plan: dict, ext_ordered: list[str]) -> str:
    """Build exact ENABLE confirmation token matching vfi_burn.py (ENABLE <ext> or ENABLE <ext> SWEEP <masks>)."""
    if not ext_ordered:
        return ""
    mko = plan.get("media_keep_off") or {}
    sweep_parts = []
    if "nvdec" in ext_ordered and "nvdec" in mko:
        sweep_parts.append("nvdec=0x%02x" % mko["nvdec"])
    if "nvjpg_ofa" in ext_ordered and "nvjpg_ofa" in mko:
        sweep_parts.append("nvjpg_ofa=%d" % mko["nvjpg_ofa"])
    if sweep_parts:
        return "ENABLE " + "+".join(ext_ordered) + " SWEEP " + ",".join(sweep_parts)
    return "ENABLE " + "+".join(ext_ordered)


def _enable_prompt_format(plan: dict, ext_ordered: list[str]) -> str:
    """Extended groups no longer need a separate ENABLE line (BURN + GO per row cover them): always ''."""
    return ""
    """Former ENABLE confirmation format rule (kept below for reference only; unreachable)."""
    if not ext_ordered:
        return ""
    mko = plan.get("media_keep_off") if isinstance(plan, dict) else None
    has_media = any(g in cp.MEDIA_GROUPS for g in ext_ordered) or (isinstance(mko, dict) and bool(mko))
    if has_media:
        return "ENABLE <sorted+groups> SWEEP <key=val,...>"
    return "ENABLE <group>"


def _media_keep_off_cli_flags(q, mko: dict[str, int] | None) -> str:
    if not mko:
        return ""
    parts = []
    if mko.get("nvdec") is not None:
        parts.append("--media-keep-off-nvdec " + q(str(mko["nvdec"])))
    if mko.get("nvjpg_ofa") is not None:
        parts.append("--media-keep-off-nvjpg-ofa " + q(str(mko["nvjpg_ofa"])))
    return " ".join(parts)


def _local_check_and_hashes(plan_path: str, snap_path: str, want_psha: str, want_ssha: str,
                            allowed_groups=(), media_keep_off=None, media_sweep_path: str | None = None):
    if not plan_path or not snap_path:
        raise SystemExit("cimp burn: pass --plan and --snapshot (or register a card with `cimp plan --register`)")
    allow = _normalize_allow_groups(allowed_groups)
    ms_clean = (media_sweep_path or "").strip() or None
    io_info = {}
    got = vb.load_inputs(plan_path, snap_path, print, io_info, allowed_groups=set(allow),
                         media_keep_off=media_keep_off, media_sweep_path=ms_clean)
    if got is None:
        return None
    plan, _snap, res = got
    if not vb.fuseplan_crosscheck(io_info["snap_raw"], plan, print,
                                  media_keep_off=plan.get("media_keep_off"),
                                  media_sweep_path=ms_clean):
        return None
    psha, ssha = io_info["plan_sha"], io_info["snap_sha"]
    if want_psha and want_psha != psha:
        print("REFUSED: local plan SHA-256 %s does not match expected %s" % (psha, want_psha))
        return None
    if want_ssha and want_ssha != ssha:
        print("REFUSED: local snapshot SHA-256 %s does not match expected %s" % (ssha, want_ssha))
        return None
    return plan, res, psha, ssha


def _stage_extra_remote_file(cimp_mod, env: dict, batch: list[str], rdir: str, local_path: str,
                             label_desc: str, sync_copy: bool, forbid_names: set[str]) -> str:
    """Optionally scp a verified local artifact (media sweep or partial journal) to rdir (0600) and verify sha256sum."""
    q = cimp_mod.shell_q
    l_abs = os.path.abspath(os.path.expanduser(local_path))
    fname = os.path.basename(l_abs)
    if fname in forbid_names:
        raise SystemExit("REFUSED: %s filename (%s) collides with plan or snapshot file in %s" % (label_desc, fname, rdir))
    want_sha = fc.sha256_file(l_abs).lower()
    rpath = os.path.join(rdir, fname)
    if sync_copy:
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", "mkdir -p -m 700 %s" % q(rdir)],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: mkdir %s on bench failed: %s" % (rdir, (p.stderr or p.stdout).strip()))
        p = subprocess.run(["scp", "-q", l_abs, "cimp-bench:%s/" % rdir],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise SystemExit("cimp burn: scp of %s failed: %s" % (label_desc, (p.stderr or p.stdout).strip()))
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", "chmod 600 %s" % q(rpath)],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: chmod 600 on %s failed: %s" % (rpath, (p.stderr or p.stdout).strip()))
    p = subprocess.run(["ssh"] + batch + ["cimp-bench", "sha256sum %s" % q(rpath)],
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise SystemExit("REFUSED: bench %s missing or unreadable in %s (re-run with --sync-plan): %s"
                         % (label_desc, rdir, (p.stderr or p.stdout).strip()))
    got = _parse_sha256sum(p.stdout)
    if got.get(rpath) != want_sha:
        raise SystemExit("REFUSED: bench %s SHA-256 mismatch in %s (re-run with --sync-plan after checking)"
                         % (label_desc, rdir))
    return rpath


def _ensure_remote_plan_files(cimp_mod, env: dict, batch: list[str], eff: dict, label: str, cc: dict,
                              plan_path: str, snap_path: str, psha: str, ssha: str, sync_plan: bool):
    q = cimp_mod.shell_q
    rdir = _validate_remote_dir("plan_remote", cc.get("plan_remote") or os.path.join(eff["bench_dir"], "plans", label or "default"))
    pname = os.path.basename(plan_path)
    sname = os.path.basename(snap_path)
    rplan = os.path.join(rdir, pname)
    rsnap = os.path.join(rdir, sname)

    if sync_plan:
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", "mkdir -p -m 700 %s" % q(rdir)],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: mkdir %s on bench failed: %s" % (rdir, (p.stderr or p.stdout).strip()))
        p = subprocess.run(["scp", "-q", plan_path, snap_path, "cimp-bench:%s/" % rdir],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise SystemExit("cimp burn: scp of plan/snapshot failed: %s" % (p.stderr or p.stdout).strip())
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", "chmod 600 %s %s" % (q(rplan), q(rsnap))],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise SystemExit("cimp burn: chmod 600 on bench failed: %s" % (p.stderr or p.stdout).strip())

    cmd = "cd %s && sha256sum %s %s" % (q(rdir), q(pname), q(sname))
    p = subprocess.run(["ssh"] + batch + ["cimp-bench", cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise SystemExit("REFUSED: bench plan files missing or unreadable in %s (re-run with --sync-plan): %s"
                         % (rdir, (p.stderr or p.stdout).strip()))
    got = _parse_sha256sum(p.stdout)
    if got.get(pname) != psha or got.get(sname) != ssha:
        raise SystemExit("REFUSED: bench plan/snapshot SHA-256 mismatch in %s (re-run with --sync-plan after checking)"
                         % rdir)
    print("bench plan SHA-256 verified in %s" % rdir)
    return rplan, rsnap


def cmd_check(cimp_mod, a) -> int:
    eff, _src, cards = cimp_mod.resolve(a.profile)
    _label, _cc, plan_path, snap_path, want_psha, want_ssha = _resolve_card_files(eff, cards, a)
    if not plan_path or not snap_path:
        print("REFUSED: pass --plan and --snapshot (or register a card with `cimp plan --register`)")
        return vb.RC_REFUSED
    allow = list(_normalize_allow_groups(getattr(a, "allow_group", ()), getattr(a, "allow_red_group", ())))
    mko = _cli_media_keep_off(a)
    ms_path = (getattr(a, "media_sweep", "") or "").strip() or None
    rc = vb.cmd_check(argparse.Namespace(
        plan=plan_path,
        snapshot=snap_path,
        allow_group=allow,
        media_keep_off_nvdec=mko.get("nvdec"),
        media_keep_off_nvjpg_ofa=mko.get("nvjpg_ofa"),
        media_sweep=ms_path,
    ))
    if rc != 0:
        return rc
    if want_psha and fc.sha256_file(plan_path) != want_psha:
        print("REFUSED: plan SHA-256 does not match expected %s" % want_psha)
        return vb.RC_REFUSED
    if want_ssha and fc.sha256_file(snap_path) != want_ssha:
        print("REFUSED: snapshot SHA-256 does not match expected %s" % want_ssha)
        return vb.RC_REFUSED
    return vb.RC_OK


def cmd_status(cimp_mod, a) -> int:
    if not verify_core_pin():
        return vb.RC_REFUSED
    eff, _src, cards = cimp_mod.resolve(a.profile)
    ok_id, id_msg = cp.require_bench_identity(cimp_mod, a.profile, cfg=eff)
    if not ok_id:
        print(id_msg)
        return vb.RC_REFUSED
    ok_unid, unid_msg = cp.check_unidentified_owed_records(cimp_mod, profile=a.profile)
    if not ok_unid:
        print(unid_msg)
        return vb.RC_REFUSED
    label, cc, _plan, _snap, _ps, _ss = _resolve_card_files(eff, cards, a)
    cimp_mod.ensure_session_ssh_password(a.profile, eff)
    try:
        lock_fd = cimp_mod.acquire_controller_lock(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    try:
        _gen, env, batch = cimp_mod.bench_env(a.profile, eff, cards)
        try:
            gate = cp.enforce_bench_gate(
                cimp_mod, a.profile, eff,
                allow_cached=False, require_reach=True, action="status",
                card_label=label, env=env, batch=batch, cards=cards,
                check_owed=False, check_extended=True,
            )
        except cp.BenchIdentityConflictError as e:
            print(str(e))
            return vb.RC_REFUSED
        if not gate["ok"]:
            print(gate["error"])
            return vb.RC_REFUSED
        if gate.get("warning"):
            print(gate["warning"])
        ok_bid, _cur_bid = check_boot_not_consumed(
            cimp_mod, a.profile, label, env, batch, cfg=gate["eff_live"], live_macs=gate["live_macs"],
        )
        if not ok_bid:
            return vb.RC_REFUSED
        _stage_burn_tools(cimp_mod, env, batch, eff, need_planner=False)
        bdf = _resolve_bench_bdf(cimp_mod, env, batch, cc, a.bdf)
        q = cimp_mod.shell_q
        bdir_v = _validate_remote_dir("bench_dir", eff["bench_dir"])
        sha_guard = _sha_guard_prefix(cimp_mod, _staged_verify_pairs(bdir_v, need_planner=False))
        inner_status = "%s -I %s status --bdf %s" % (
            _py_cmd_prefix(cimp_mod, eff),
            q(_remote_vfi_burn_path(eff)),
            q(bdf),
        )
        remote = ("%s exec %s" % (sha_guard, inner_status)) if sha_guard else inner_status
        try:
            p = subprocess.run(["ssh"] + batch + ["cimp-bench", remote], env=env, stdin=subprocess.DEVNULL, timeout=60)
        except subprocess.TimeoutExpired:
            print("TIMEOUT: cimp burn status timed out after 60s; state unknown: check bench ssh and retry cimp burn status")
            return vb.RC_FAULT
        if p.returncode == RC_SHA_GUARD_MISMATCH:
            print("REFUSED: staged burner tool SHA-256 mismatch on bench before exec (rc 73)")
            return vb.RC_REFUSED
        bs_st = cp.load_burnstate(cimp_mod, a.profile, label, cfg=gate["eff_live"], live_macs=gate["live_macs"])
        pp_st = cp._extract_partial_pending_list(bs_st) if (bs_st.get("armed_boot_id") or "").strip() not in ("__corrupt__", "__conflict__", "__unsupported_format__") else []
        if pp_st:
            print(cp.format_partial_pending_warning(pp_st[0]))
        mf_list = cp._extract_media_owed_list(bs_st) if (bs_st.get("armed_boot_id") or "").strip() not in ("__corrupt__", "__conflict__") else []
        if mf_list:
            for mf in mf_list:
                c_lbl = (mf.get("card") or label or "<card>").strip() or "<card>"
                print(
                    "media_functional_owed: card=%s verify_rc=%s after_boot_id=%s -> "
                    "run functional NVDEC / NVJPG / OFA decode tests, then acknowledge via Stage 7 [K] or "
                    "./cimp burnstate ack-media --card %s (type exact 'MEDIA OK %s')"
                    % (c_lbl, mf.get("verify_rc", 7), (mf.get("after_boot_id") or "")[:12] or "unknown", c_lbl, c_lbl)
                )
        return p.returncode
    finally:
        os.close(lock_fd)


def cmd_arm_check(cimp_mod, a) -> int:
    if not verify_core_pin():
        return vb.RC_REFUSED
    eff, _src, cards = cimp_mod.resolve(a.profile)
    ok_id, id_msg = cp.require_bench_identity(cimp_mod, a.profile, cfg=eff)
    if not ok_id:
        print(id_msg)
        return vb.RC_REFUSED
    ok_unid, unid_msg = cp.check_unidentified_owed_records(cimp_mod, profile=a.profile)
    if not ok_unid:
        print(unid_msg)
        return vb.RC_REFUSED
    label, cc, plan_path, snap_path, want_psha, want_ssha = _resolve_card_files(eff, cards, a)
    try:
        ok_ext, ext_msg = cp.check_no_extended_state(cimp_mod, a.profile, label, cfg=eff)
        if not ok_ext:
            print(ext_msg)
            return vb.RC_REFUSED
        pp_pre = cp.get_partial_pending(cimp_mod, a.profile, label, cfg=eff)
        if pp_pre and isinstance(pp_pre[0], dict) and not pp_pre[0].get("corrupt") and not pp_pre[0].get("conflict"):
            print("REFUSED: " + cp.format_partial_pending_warning(pp_pre[0]))
            return vb.RC_REFUSED
        ok_verify, verify_msg = cp.check_verify_not_owed(cimp_mod, a.profile, label, cfg=eff)
        if not ok_verify:
            print(verify_msg)
            return vb.RC_REFUSED
        ok_susp, susp_msg = cp.check_not_suspect(cimp_mod, a.profile, label, cfg=eff)
        if not ok_susp:
            print(susp_msg)
            return vb.RC_REFUSED
        ok_media, media_msg = cp.check_media_functional_not_owed(
            cimp_mod, a.profile, label, cfg=eff, snapshot_path=snap_path,
        )
        if not ok_media:
            print(media_msg)
            return vb.RC_REFUSED
        ok_rp_pre, rp_pre_msg = _check_not_abandoned_paths(
            cimp_mod, a.profile, plan_path, snap_path, want_psha, want_ssha, cfg=eff, card_label=label,
        )
        if not ok_rp_pre:
            print(rp_pre_msg)
            return vb.RC_REFUSED
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    allow = _normalize_allow_groups(getattr(a, "allow_group", ()), getattr(a, "allow_red_group", ()))
    media_req = _require_explicit_cli_media_args(plan_path, a)
    if media_req is None:
        return vb.RC_REFUSED
    mko, ms_path = media_req
    checked = _local_check_and_hashes(plan_path, snap_path, want_psha, want_ssha, allowed_groups=allow,
                                      media_keep_off=mko, media_sweep_path=ms_path or None)
    if checked is None:
        return vb.RC_REFUSED
    _plan, _res, psha, ssha = checked
    try:
        ok_replan, replan_msg = cp.check_plan_not_abandoned(
            cimp_mod, a.profile, plan_sha256=psha, snapshot_sha256=ssha,
            snapshot_path=snap_path, card_label=label, cfg=eff,
        )
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    if not ok_replan:
        print(replan_msg)
        return vb.RC_REFUSED
    cimp_mod.ensure_session_ssh_password(a.profile, eff)
    try:
        lock_fd = cimp_mod.acquire_controller_lock(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    try:
        with cp.bench_locked(cimp_mod, a.profile, cfg=eff, non_blocking=True):
            try:
                _gen, env, batch = cimp_mod.bench_env(a.profile, eff, cards)
                try:
                    gate = cp.enforce_bench_gate(
                        cimp_mod, a.profile, eff,
                        allow_cached=False, require_reach=True, action="arm-check",
                        card_label=label, env=env, batch=batch, cards=cards,
                        check_owed=True, check_extended=True,
                        plan_sha256=psha, snapshot_sha256=ssha, snapshot_path=snap_path,
                    )
                except cp.BenchIdentityConflictError as e:
                    print(str(e))
                    return vb.RC_REFUSED
                if not gate["ok"]:
                    print(gate["error"])
                    return vb.RC_REFUSED
                eff_live = gate["eff_live"]
                live_macs = gate["live_macs"]
                ok_bid, cur_bid = check_boot_not_consumed(
                    cimp_mod, a.profile, label, env, batch, cfg=eff_live, live_macs=live_macs,
                )
                if not ok_bid:
                    return vb.RC_REFUSED
                if not cur_bid:
                    print("REFUSED: could not read bench /proc/sys/kernel/random/boot_id; refusing to arm/burn without boot_id tracking")
                    return vb.RC_REFUSED
                _stage_burn_tools(cimp_mod, env, batch, eff, need_planner=True)
                bdf = _resolve_bench_bdf(cimp_mod, env, batch, cc, a.bdf)
                rplan, rsnap = _ensure_remote_plan_files(cimp_mod, env, batch, eff, label, cc,
                                                         plan_path, snap_path, psha, ssha, a.sync_plan)
                rdir = os.path.dirname(rplan)
                rsweep = ""
                if ms_path:
                    rsweep = _stage_extra_remote_file(
                        cimp_mod, env, batch, rdir, ms_path, "media sweep",
                        sync_copy=bool(a.sync_plan),
                        forbid_names={os.path.basename(rplan), os.path.basename(rsnap)},
                    )
                q = cimp_mod.shell_q
                routdir = _validate_remote_dir("outdir", a.outdir or os.path.join(eff["bench_dir"], "vfi-burns"))
                prev_bs = load_burnstate(cimp_mod, a.profile, label, cfg=eff_live, live_macs=live_macs)
            except (subprocess.TimeoutExpired, OSError, KeyboardInterrupt) as e:
                raise SystemExit("REFUSED: pre-flight error before touching bench (%s); hold unchanged" % (str(e) or type(e).__name__))
            allow_flags = " ".join("--allow-group " + q(g) for g in allow)
            mko_flags = _media_keep_off_cli_flags(q, _plan.get("media_keep_off"))
            ms_flag = ("--media-sweep " + q(rsweep)) if rsweep else ""
            extra_arm = " ".join(x for x in (allow_flags, mko_flags, ms_flag) if x)
            inner = "%s -I %s arm-check --bdf %s --plan %s --snapshot %s --plan-sha256 %s --snapshot-sha256 %s --outdir %s%s" % (
                _py_cmd_prefix(cimp_mod, eff),
                q(_remote_vfi_burn_path(eff)),
                q(bdf), q(rplan), q(rsnap), q(psha), q(ssha), q(routdir),
                (" " + extra_arm) if extra_arm else "",
            )
            remote = _wrap_pico_lock(
                cimp_mod, inner,
                verify_staged=_staged_verify_pairs(_validate_remote_dir("bench_dir", eff["bench_dir"]), need_planner=True),
            )
            w_tok = uuid.uuid4().hex
            mark_boot_armed(
                cimp_mod, a.profile, label, cur_bid, "arm-check",
                plan_sha256=psha, snapshot_sha256=ssha, cfg=eff_live, write_token=w_tok, live_macs=live_macs,
            )
            try:
                with _preserve_tty_termios():
                    p = subprocess.run(["ssh"] + batch + ["cimp-bench", remote], env=env, stdin=subprocess.DEVNULL, timeout=300)
            except subprocess.TimeoutExpired:
                print("TIMEOUT: arm-check timed out; state unknown: cold-cycle via Stage 7 [C] or ./cimp cycle before touching the card again (never delete bench-burnstate.json)")
                return vb.RC_FAULT
            mapped = _map_flock_rc(p.returncode)
            if mapped is not None:
                _restore_burnstate_after_lock_refusal(
                    cimp_mod, a.profile, label, prev_bs, cfg=eff_live, write_token=w_tok, live_macs=live_macs,
                )
                return mapped
            return p.returncode
    finally:
        os.close(lock_fd)


def cmd_run(cimp_mod, a) -> int:
    # Hard safety invariant: interactive TTY required before touching the bench; --yes is never supported.
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("REFUSED: cimp burn run requires an interactive terminal (TTY) for human confirmation; "
              "never run fuse burns non-interactively")
        return vb.RC_REFUSED

    if not _check_clean_burn_tree():
        return vb.RC_REFUSED

    if not verify_core_pin():
        return vb.RC_REFUSED

    eff, _src, cards = cimp_mod.resolve(a.profile)
    ok_id, id_msg = cp.require_bench_identity(cimp_mod, a.profile, cfg=eff)
    if not ok_id:
        print(id_msg)
        return vb.RC_REFUSED
    ok_unid, unid_msg = cp.check_unidentified_owed_records(cimp_mod, profile=a.profile)
    if not ok_unid:
        print(unid_msg)
        return vb.RC_REFUSED
    label, cc, plan_path, snap_path, want_psha, want_ssha = _resolve_card_files(eff, cards, a)
    try:
        ok_ext, ext_msg = cp.check_no_extended_state(cimp_mod, a.profile, label, cfg=eff)
        if not ok_ext:
            print(ext_msg)
            return vb.RC_REFUSED
        pp_pre = cp.get_partial_pending(cimp_mod, a.profile, label, cfg=eff)
        pre_allow_pp = ""
        if getattr(a, "complete_partial", False):
            try:
                pre_allow_pp = (fc.sha256_file(plan_path) if (plan_path and os.path.isfile(plan_path)) else (want_psha or "")).strip().lower()
            except OSError:
                pre_allow_pp = (want_psha or "").strip().lower()
        pp_pre_blk = [
            pe for pe in pp_pre
            if isinstance(pe, dict) and not pe.get("corrupt") and not pe.get("conflict")
            and (not pre_allow_pp or (pe.get("plan_sha256") or "").strip().lower() != pre_allow_pp)
        ]
        if pp_pre_blk:
            print("REFUSED: " + cp.format_partial_pending_warning(pp_pre_blk[0]))
            return vb.RC_REFUSED
        ok_verify, verify_msg = cp.check_verify_not_owed(cimp_mod, a.profile, label, cfg=eff)
        if not ok_verify:
            print(verify_msg)
            return vb.RC_REFUSED
        ok_susp, susp_msg = cp.check_not_suspect(cimp_mod, a.profile, label, cfg=eff)
        if not ok_susp:
            print(susp_msg)
            return vb.RC_REFUSED
        ok_media, media_msg = cp.check_media_functional_not_owed(
            cimp_mod, a.profile, label, cfg=eff, snapshot_path=snap_path,
        )
        if not ok_media:
            print(media_msg)
            return vb.RC_REFUSED
        ok_rp_pre, rp_pre_msg = _check_not_abandoned_paths(
            cimp_mod, a.profile, plan_path, snap_path, want_psha, want_ssha, cfg=eff, card_label=label,
        )
        if not ok_rp_pre:
            print(rp_pre_msg)
            return vb.RC_REFUSED
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    allow = _normalize_allow_groups(getattr(a, "allow_group", ()), getattr(a, "allow_red_group", ()))
    media_req = _require_explicit_cli_media_args(plan_path, a)
    if media_req is None:
        return vb.RC_REFUSED
    mko, ms_path = media_req
    checked = _local_check_and_hashes(plan_path, snap_path, want_psha, want_ssha, allowed_groups=allow,
                                      media_keep_off=mko, media_sweep_path=ms_path or None)
    if checked is None:
        return vb.RC_REFUSED
    _plan, _res, psha, ssha = checked
    try:
        ok_replan, replan_msg = cp.check_plan_not_abandoned(
            cimp_mod, a.profile, plan_sha256=psha, snapshot_sha256=ssha,
            snapshot_path=snap_path, card_label=label, cfg=eff,
        )
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    if not ok_replan:
        print(replan_msg)
        return vb.RC_REFUSED

    plan_ext = [g for g in cp.EXTENDED_GROUPS if g in (_plan.get("groups") or ())]
    plan_red = [g for g in cp.RED_GROUPS if g in (_plan.get("groups") or ())]

    _a100_paths = ca.resolve_a100_paths(
        a.profile, label,
        flasher=getattr(a, "a100_flasher", "") or "",
        rom=getattr(a, "a100_rom", "") or "",
        backup_dir=getattr(a, "a100_backup_dir", "") or "",
        card_cfg=cc, eff=eff,
    )
    a100_flasher = _a100_paths["flasher"]
    a100_rom = _a100_paths["rom"]
    a100_backup_dir = _a100_paths["backup_dir"]
    need_a100_preflight = (_plan_devid_target(_plan) == 0x20B5)
    a100_die_id = ""
    if need_a100_preflight:
        try:
            a100_die_id = ca.die_id_sha256_from_snapshot(snap_path)
        except ValueError as e:
            print("REFUSED: cannot extract die_id_sha256 from snapshot before a100_devid burn: %s" % e)
            return vb.RC_REFUSED
        local_pf = check_a100_preflight_for_burn(
            _plan,
            flasher_path=a100_flasher,
            rom_path=a100_rom,
            backup_dir=a100_backup_dir,
            card=label,
            expected_die_id_sha256=a100_die_id,
            check_host=False,
        )
        if not local_pf["ok"]:
            print("REFUSED: A100 preflight failed before a100_devid (0x20B5) burn:")
            for err in local_pf["errors"]:
                print("  - %s" % err)
            print("Run `cimp a100 preflight --flasher <nvflashk> --rom <20b5.rom> --backup-dir <dir>` and pass --a100-flasher / --a100-rom / --a100-backup-dir (or set them in profile config).")
            return vb.RC_REFUSED

    pj_local = (getattr(a, "partial_journal", "") or "").strip()
    partial_row = None
    if a.complete_partial:
        if not pj_local:
            print("REFUSED: --complete-partial requires --partial-journal <path> proving a failed, interrupted, "
                  "or mid-PROGRAM-crashed PROGRAM of the partial row for this plan")
            return vb.RC_REFUSED
        pj_abs = os.path.abspath(os.path.expanduser(pj_local))
        if not os.path.isfile(pj_abs):
            print("REFUSED: --partial-journal %r does not exist locally (Do NOT cold-boot: a cold boot applies the "
                  "partial record of the partial row; keep the window, copy the prior burn journal from the bench "
                  "(--outdir, default vfi-burns), else stop for an owner decision)" % pj_local)
            return vb.RC_REFUSED
        partial_row, pj_err = vb.verify_partial_journal(pj_abs, psha)
        if pj_err is not None:
            print("REFUSED: --partial-journal %s invalid: %s" % (pj_local, pj_err))
            return vb.RC_REFUSED
        pj_local = pj_abs
    elif pj_local:
        print("REFUSED: --partial-journal was passed without --complete-partial")
        return vb.RC_REFUSED

    ext_ordered = _ordered_extended_groups(allow)
    if ext_ordered:
        plan_ms = _plan.get("media_sweep")
        ms_note = ""
        if isinstance(plan_ms, dict) and plan_ms.get("sha256"):
            ms_mode = str(plan_ms.get("mode") or "unknown")
            ms_utc = str(plan_ms.get("utc") or "")
            ms_extra = (
                " (owner attestation, NOT a parsed probe log; card=%s)" % plan_ms.get("attested_card", "")
                if ms_mode == "owner_attestation"
                else (" (parsed probe log)" if ms_mode == "log" else "")
            )
            ms_note = " media_sweep mode=%s%s sha256=%s utc=%s." % (
                ms_mode, ms_extra, plan_ms["sha256"][:12], ms_utc or "unknown",
            )
        print("WARNING: this burn enables opt-in extended group(s): %s.%s" % (", ".join(ext_ordered), ms_note))
        print("Media engines cannot be tested before burning, and OTP fuse writes are permanent.")
        if a.no_step:
            print("Running in --no-step (BurnAll) mode: single BURN <n> covers these rows continuously with per-row read-back and health checks.")
        else:
            print("The BURN confirmation and GO per row cover these rows (there is no separate ENABLE line).")

    red_ordered = _ordered_red_groups(allow)
    if plan_red or red_ordered:
        red_show = _ordered_red_groups(set(plan_red) | set(red_ordered))
        col_n = len(_plan.get("column_writes") or ())
        print("WARNING: this burn enables RED tier group(s): %s%s." % (
            ", ".join(red_show),
            (" (%d one-shot column write(s))" % col_n) if col_n else "",
        ))
        if a.no_step:
            print("Running in --no-step (BurnAll) mode: single BURN <n> covers all column writes and FF rows continuously with per-row read-back and health checks.")
        else:
            print("The BURN confirmation and GO per row cover these rows (there is no separate ENABLE line).")

    if a.no_step and not getattr(a, "_ui_burn_all_confirmed", False):
        col_n_ns = len(_plan.get("column_writes") or ())
        tier_bits = []
        if any(g in cp.PROVEN_GROUPS for g in (_plan.get("groups") or ())):
            tier_bits.append("Green")
        if plan_ext:
            tier_bits.append("Yellow(%s)" % ",".join(plan_ext))
        if plan_red:
            tier_bits.append("Red(%s)" % ",".join(plan_red))
        tier_str = " + ".join(tier_bits) if tier_bits else "locked plan"
        col_str = (" including %d one-shot column write(s)" % col_n_ns) if col_n_ns else ""
        print("WARNING: --no-step omits per-row GO <row> prompts for %s%s; after BURN <n>, all remaining rows program back-to-back with per-row read-back & health checks." % (tier_str, col_str))
        print("This flag is outside the standard step-by-step burn path; only proceed with explicit owner approval.")
        _flush_stdin()
        try:
            ans = input("Type NO-STEP to confirm (anything else aborts): ")
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != "NO-STEP":
            print("Aborted (--no-step not confirmed); bench untouched and hold unchanged.")
            return vb.RC_ABORTED

    if a.complete_partial:
        print("WARNING: --complete-partial programs remaining 1 bits into a half-programmed fuse row (never done on a card).")
        print("Confirm the partial cold snapshot first and only proceed with explicit owner approval.")
        _flush_stdin()
        try:
            ans = input("Type COMPLETE-PARTIAL to confirm (anything else aborts): ")
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != "COMPLETE-PARTIAL":
            print("Aborted (--complete-partial not confirmed); bench untouched and hold unchanged.")
            return vb.RC_ABORTED

    cimp_mod.ensure_session_ssh_password(a.profile, eff)
    try:
        lock_fd = cimp_mod.acquire_controller_lock(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return vb.RC_REFUSED
    try:
        with cp.bench_locked(cimp_mod, a.profile, cfg=eff, non_blocking=True):
            try:
                _gen, env, batch = cimp_mod.bench_env(a.profile, eff, cards)
                try:
                    allow_pp_sha = psha if getattr(a, "complete_partial", False) else ""
                    gate = cp.enforce_bench_gate(
                        cimp_mod, a.profile, eff,
                        allow_cached=False, require_reach=True, action="burn",
                        card_label=label, env=env, batch=batch, cards=cards,
                        check_owed=True, check_extended=True,
                        plan_sha256=psha, snapshot_sha256=ssha, snapshot_path=snap_path,
                        allow_partial_pending_plan_sha=allow_pp_sha,
                    )
                except cp.BenchIdentityConflictError as e:
                    print(str(e))
                    return vb.RC_REFUSED
                if not gate["ok"]:
                    print(gate["error"])
                    return vb.RC_REFUSED
                eff_live = gate["eff_live"]
                live_macs = gate["live_macs"]
                ok_bid, cur_bid = check_boot_not_consumed(
                    cimp_mod, a.profile, label, env, batch, cfg=eff_live, live_macs=live_macs,
                    allow_partial_pending_plan_sha=allow_pp_sha,
                )
                if not ok_bid:
                    return vb.RC_REFUSED
                if not cur_bid:
                    print("REFUSED: could not read bench /proc/sys/kernel/random/boot_id; refusing to arm/burn without boot_id tracking")
                    return vb.RC_REFUSED
                if not _invalidate_diag_verified_snap_cli(a.profile, label, reason="cli_burn_started"):
                    print("REFUSED: could not invalidate prior verified post-burn diagnostic record before staging/arming burn; bench untouched")
                    return vb.RC_REFUSED
                _stage_burn_tools(cimp_mod, env, batch, eff, need_planner=True)
                bdf = _resolve_bench_bdf(cimp_mod, env, batch, cc, a.bdf)
                if need_a100_preflight:
                    tel = _probe_bench_a100_telemetry(cimp_mod, env, batch, bdf)
                    if not tel.get("ok"):
                        print("REFUSED: bench A100 telemetry probe failed (rc=%s%s)" % (
                            tel.get("returncode"),
                            (": " + tel["stderr"]) if tel.get("stderr") else "",
                        ))
                        return vb.RC_REFUSED
                    host_pf = check_a100_preflight_for_burn(
                        _plan,
                        bdf=bdf,
                        flasher_path=a100_flasher,
                        rom_path=a100_rom,
                        backup_dir=a100_backup_dir,
                        card=label,
                        expected_die_id_sha256=a100_die_id,
                        iomem_text=tel["iomem_text"],
                        lspci_vv_text=tel["lspci_vv_text"],
                        modules_text=tel["modules_text"],
                        pci_class_text=tel["pci_class_text"],
                        bound_driver=tel.get("bound_driver", ""),
                        sys_module_nvidia=bool(tel.get("sys_module_nvidia", False)),
                        flasher_list_text=tel["flasher_list_text"] or None,
                        check_host=True,
                    )
                    if not host_pf["ok"]:
                        print("REFUSED: bench A100 preflight failed before a100_devid (0x20B5) burn:")
                        for err in host_pf["errors"]:
                            print("  - %s" % err)
                        return vb.RC_REFUSED
                rplan, rsnap = _ensure_remote_plan_files(cimp_mod, env, batch, eff, label, cc,
                                                         plan_path, snap_path, psha, ssha, a.sync_plan)
                rdir = os.path.dirname(rplan)
                used_names = {os.path.basename(rplan), os.path.basename(rsnap)}
                rsweep = ""
                if ms_path:
                    rsweep = _stage_extra_remote_file(
                        cimp_mod, env, batch, rdir, ms_path, "media sweep",
                        sync_copy=bool(a.sync_plan), forbid_names=used_names,
                    )
                    used_names.add(os.path.basename(rsweep))
                rpj = ""
                if a.complete_partial and pj_local:
                    rpj = _stage_extra_remote_file(
                        cimp_mod, env, batch, rdir, pj_local, "partial journal",
                        sync_copy=True, forbid_names=used_names,
                    )
                q = cimp_mod.shell_q
                routdir = _validate_remote_dir("outdir", a.outdir or os.path.join(eff["bench_dir"], "vfi-burns"))
                prev_bs = load_burnstate(cimp_mod, a.profile, label, cfg=eff_live, live_macs=live_macs)
            except (subprocess.TimeoutExpired, OSError, KeyboardInterrupt) as e:
                raise SystemExit("REFUSED: pre-flight error before touching bench (%s); hold unchanged" % (str(e) or type(e).__name__))

            flags = []
            if not a.no_step:
                flags.append("--step")
            else:
                flags.append("--no-step")
            if a.test_row_only:
                flags.append("--test-row-only")
            if a.complete_partial:
                flags.append("--complete-partial")
                if rpj:
                    flags.append("--partial-journal " + q(rpj))
            allow_flags = " ".join("--allow-group " + q(g) for g in allow)
            mko_flags = _media_keep_off_cli_flags(q, _plan.get("media_keep_off"))
            ms_flag = ("--media-sweep " + q(rsweep)) if rsweep else ""
            extra = " ".join(x for x in (" ".join(flags), allow_flags, mko_flags, ms_flag) if x)
            inner = ("%s -I %s burn --bdf %s --plan %s --snapshot %s --plan-sha256 %s --snapshot-sha256 %s "
                     "--outdir %s%s") % (
                _py_cmd_prefix(cimp_mod, eff),
                q(_remote_vfi_burn_path(eff)),
                q(bdf), q(rplan), q(rsnap), q(psha), q(ssha), q(routdir),
                (" " + extra) if extra else "",
            )
            remote = _wrap_pico_lock(
                cimp_mod, inner,
                verify_staged=_staged_verify_pairs(_validate_remote_dir("bench_dir", eff["bench_dir"]), need_planner=True),
            )
            rc4_j_out = str(getattr(a, "rc4_journal_out", "") or "").strip()
            pre_rc4_journals = list_remote_burn_journals(cimp_mod, env, batch, routdir) if rc4_j_out else None
            w_tok = uuid.uuid4().hex
            mark_boot_armed(
                cimp_mod, a.profile, label, cur_bid, "burn",
                plan_sha256=psha, snapshot_sha256=ssha,
                plan_path=plan_path, snapshot_path=snap_path,
                cfg=eff_live, write_token=w_tok, wrapper_pid=os.getpid(),
                live_macs=live_macs,
            )
            try:
                print("cimp burn: opening interactive ssh -t session on cimp-bench for %s (%s)" % (
                    bdf, "step-by-step GO <row>" if not a.no_step else "BURN <n> confirmation"))
            except OSError:
                pass
            def _mk_partial_pending(rc_val):
                if not a.complete_partial:
                    return None
                return {
                    "row": partial_row,
                    "plan_sha256": psha,
                    "journal": pj_local,
                    "card": label,
                    "burn_boot_id": cur_bid,
                    "rc": rc_val,
                }

            _flush_stdin()
            try:
                with _preserve_tty_termios():
                    p = subprocess.run(["ssh", "-t"] + batch + ["cimp-bench", remote], env=env)
            except KeyboardInterrupt:
                _flush_stdin()
                pp_rec = _mk_partial_pending(130)
                cp.record_burn_outcome(
                    cimp_mod, a.profile, label, cur_bid, 130,
                    plan_sha256=psha, snapshot_sha256=ssha,
                    plan_path=plan_path, snapshot_path=snap_path,
                    cfg=eff_live, live_macs=live_macs,
                    partial_pending=pp_rec,
                )
                if pp_rec:
                    try:
                        print(cp.format_partial_pending_warning(pp_rec))
                    except OSError:
                        pass
                raise
            except (subprocess.TimeoutExpired, OSError):
                _flush_stdin()
                pp_rec = _mk_partial_pending(255)
                cp.record_burn_outcome(
                    cimp_mod, a.profile, label, cur_bid, 255,
                    plan_sha256=psha, snapshot_sha256=ssha,
                    plan_path=plan_path, snapshot_path=snap_path,
                    cfg=eff_live, live_macs=live_macs,
                    partial_pending=pp_rec,
                )
                if pp_rec:
                    try:
                        print(cp.format_partial_pending_warning(pp_rec))
                    except OSError:
                        pass
                raise
            _flush_stdin()
            mapped = _map_flock_rc(p.returncode)
            if mapped is not None:
                _restore_burnstate_after_lock_refusal(
                    cimp_mod, a.profile, label, prev_bs, cfg=eff_live, write_token=w_tok, live_macs=live_macs,
                )
                return mapped
            if p.returncode in (vb.RC_REFUSED, vb.RC_WINDOW, vb.RC_WRONG_CARD):
                if p.returncode == vb.RC_WINDOW and rc4_j_out and pre_rc4_journals is not None:
                    try:
                        a.rc4_journal_path = fetch_new_rc4_journal(
                            cimp_mod, env, batch, routdir, pre_rc4_journals, rc4_j_out,
                        )
                    except Exception:
                        a.rc4_journal_path = ""
                cp.clear_pending_verify_on_clean_refusal(
                    cimp_mod, a.profile, label, cur_bid, cfg=eff_live, write_token=w_tok, live_macs=live_macs,
                )
                if a.complete_partial:
                    pp_rec = _mk_partial_pending(p.returncode)
                    cp.record_partial_pending(
                        cimp_mod, a.profile, label,
                        row=partial_row, plan_sha256=psha, journal=pj_local,
                        die_id_sha256=cp.snapshot_die_id_sha256(snap_path),
                        burn_boot_id=cur_bid, rc=p.returncode,
                        cfg=eff_live, live_macs=live_macs,
                    )
                    try:
                        print(cp.format_partial_pending_warning(pp_rec))
                    except OSError:
                        pass
                else:
                    try:
                        print(
                            "NOTE: burnstate recorded this boot as armed/consumed (reason=burn-refused, rc=%d; no fuse verify owed). "
                            "Cold-cycle via ./cimp cycle or Stage 7 [C] before reusing this boot."
                            % p.returncode
                        )
                    except OSError:
                        pass
                return p.returncode
            if cp.burn_rc_requires_verify(p.returncode):
                pp_rec = _mk_partial_pending(p.returncode) if (a.complete_partial and p.returncode != vb.RC_OK) else None
                cp.record_burn_outcome(
                    cimp_mod, a.profile, label, cur_bid, p.returncode,
                    plan_sha256=psha, snapshot_sha256=ssha,
                    plan_path=plan_path, snapshot_path=snap_path,
                    cfg=eff_live, live_macs=live_macs,
                    partial_pending=pp_rec,
                    clear_partial_for_plan=(psha if (a.complete_partial and p.returncode == vb.RC_OK) else ""),
                )
                _invalidate_diag_verified_snap_cli(a.profile, label, reason="cli_burn_executed")
                try:
                    if pp_rec:
                        print(cp.format_partial_pending_warning(pp_rec))
                    elif p.returncode == vb.RC_ABORTED:
                        print(
                            "NOTE: burnstate conservatively recorded this boot as armed + cold verify owed (rc=2; "
                            "vfi_burn returns exit 2 for both pre-arm cancel and mid-burn stop). "
                            "Cold-cycle via ./cimp cycle (or Stage 7 [C]) and run ./cimp burn verify --capture (or Stage 7 [V]) to clear."
                        )
                except OSError:
                    pass
            return p.returncode
    finally:
        os.close(lock_fd)


_BURN_JOURNAL_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-burn-[0-9]+\.jsonl$")


def _diag_verified_snap_meta_path_cli(profile: str, card_label: str) -> str:
    import cimp as _cimp_cfg
    cfg_root = _cimp_cfg._config_root()
    safe_prof = re.sub(r"[^A-Za-z0-9._-]+", "_", str(profile or "default")).strip("_") or "default"
    safe_card = re.sub(r"[^A-Za-z0-9._-]+", "_", str(card_label or "")).strip("_")
    if not safe_card:
        return ""
    return os.path.join(cfg_root, "profiles", safe_prof, "verified_postburn_%s.json" % safe_card)


def _atomic_write_diag_meta_cli(meta_p: str, payload: dict) -> bool:
    meta_dir = os.path.dirname(meta_p)
    tmp_p = ""
    try:
        os.makedirs(meta_dir, mode=0o700, exist_ok=True)
        fd, tmp_p = tempfile.mkstemp(prefix=".verified_postburn_", suffix=".tmp", dir=meta_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_p, meta_p)
        return True
    except OSError as exc:
        if tmp_p:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
        print(
            "WARNING: failed to update verified post-burn diagnostic record %s: %s" % (meta_p, exc),
            file=sys.stderr,
        )
        return False


def _invalidate_diag_verified_snap_cli(
    profile: str,
    card_label: str,
    *,
    rejected_path: str = "",
    reason: str = "cli_burn",
) -> bool:
    card_lbl = str(card_label or "").strip()
    if not card_lbl:
        return True
    meta_p = _diag_verified_snap_meta_path_cli(profile, card_lbl)
    if not meta_p:
        return False
    rejected_paths: list[str] = []
    if os.path.isfile(meta_p) and not os.path.islink(meta_p):
        try:
            prev = json.loads(open(meta_p, encoding="utf-8").read())
            if isinstance(prev, dict):
                for rp in prev.get("rejected_paths") or []:
                    if isinstance(rp, str) and rp and rp not in rejected_paths:
                        rejected_paths.append(rp)
        except Exception:
            pass
    if rejected_path:
        ap = os.path.abspath(rejected_path)
        if ap not in rejected_paths:
            rejected_paths.append(ap)
    payload = {
        "status": "invalidated",
        "card_label": card_lbl,
        "reason": str(reason or "cli_burn"),
        "rejected_paths": rejected_paths[-32:],
    }
    return _atomic_write_diag_meta_cli(meta_p, payload)


def _persist_diag_verified_snap_cli(
    profile: str,
    card_label: str,
    after_path: str,
    *,
    burn_boot_id: str = "",
    plan_sha256: str = "",
    after_boot_id: str = "",
    last_verified_at: str = "",
) -> bool:
    card_lbl = str(card_label or "").strip()
    if not card_lbl or not after_path or os.path.islink(after_path) or not os.path.isfile(after_path):
        return False
    meta_p = _diag_verified_snap_meta_path_cli(profile, card_lbl)
    if not meta_p:
        return False
    try:
        raw = open(after_path, "rb").read()
    except OSError as exc:
        print(
            "WARNING: failed to read verified post-burn snapshot %s: %s" % (after_path, exc),
            file=sys.stderr,
        )
        return False
    sha = hashlib.sha256(raw).hexdigest()
    die_sha = cp.snapshot_die_id_sha256(after_path) or ""
    payload = {
        "status": "verified",
        "card_label": card_lbl,
        "path": os.path.abspath(after_path),
        "sha256": sha,
        "die_id_sha256": die_sha,
        "burn_boot_id": str(burn_boot_id or "").strip(),
        "burn_plan_sha256": str(plan_sha256 or "").strip().lower(),
        "after_boot_id": str(after_boot_id or "").strip(),
        "last_verified_at": str(last_verified_at or "").strip(),
    }
    return _atomic_write_diag_meta_cli(meta_p, payload)


def list_remote_burn_journals(cimp_mod, env: dict, batch: list[str], routdir: str) -> set[str] | None:
    """Return existing burn journal filenames in routdir on cimp-bench, or None when inventory cannot be verified."""
    try:
        q = cimp_mod.shell_q
        py_code = (
            "import os, sys\n"
            "d = sys.argv[1]\n"
            "try:\n"
            "    names = os.listdir(d)\n"
            "except FileNotFoundError:\n"
            "    sys.exit(0)\n"
            "except OSError:\n"
            "    sys.exit(2)\n"
            "for n in names:\n"
            "    print(n)\n"
        )
        remote_cmd = "python3 -I -c %s %s" % (q(py_code), q(routdir))
        p = subprocess.run(
            ["ssh"] + batch + ["cimp-bench", remote_cmd],
            env=env, capture_output=True, text=True, timeout=10,
        )
        if p.returncode != 0:
            return None
        return {ln.strip() for ln in p.stdout.splitlines() if _BURN_JOURNAL_RE.match(ln.strip())}
    except (OSError, subprocess.TimeoutExpired):
        return None


def fetch_new_rc4_journal(
    cimp_mod,
    env: dict,
    batch: list[str],
    routdir: str,
    pre_names: set[str] | None,
    dest_path: str,
) -> str:
    """Fetch the single newly created burn journal from routdir to a 0600 local file, or return empty string."""
    if not dest_path or pre_names is None:
        return ""
    post_names = list_remote_burn_journals(cimp_mod, env, batch, routdir)
    if post_names is None:
        return ""
    new_names = sorted(post_names - pre_names)
    if len(new_names) != 1:
        return ""
    rfile = os.path.join(routdir, new_names[0])
    try:
        q = cimp_mod.shell_q
        p = subprocess.run(
            ["ssh"] + batch + ["cimp-bench", "cat -- %s" % q(rfile)],
            env=env, capture_output=True, timeout=15,
        )
        if p.returncode != 0 or not p.stdout or len(p.stdout) > 2 * 1024 * 1024:
            return ""
        parent = os.path.dirname(os.path.abspath(dest_path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = "%s.tmp.%d.%s" % (dest_path, os.getpid(), uuid.uuid4().hex[:8])
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(p.stdout)
            os.replace(tmp, dest_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return ""
        return dest_path
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _read_after_dsov(after_path: str) -> int:
    try:
        after_obj, _asha, _ = fc.load_json_sha(after_path)
        regs = after_obj.get("regs") if isinstance(after_obj, dict) else None
        raw = regs.get("DSOV") if isinstance(regs, dict) else None
        if isinstance(raw, str):
            return int(raw, 0)
        if isinstance(raw, int) and not isinstance(raw, bool):
            return int(raw)
    except (OSError, ValueError):
        pass
    return -1


def _file_matches_sha(path: str, want_sha: str) -> tuple[bool, str]:
    if not path:
        return False, "missing path"
    if not os.path.isfile(path):
        return False, "missing file %s" % path
    if not want_sha:
        return True, ""
    try:
        got = fc.sha256_file(path).lower()
    except OSError as e:
        return False, "unreadable file %s (%s)" % (path, e)
    if got != want_sha:
        return False, "sha256 mismatch on %s (got %s, want %s)" % (path, got, want_sha)
    return True, ""


def cmd_verify(cimp_mod, a) -> int:
    eff, _src, cards = cimp_mod.resolve(a.profile)
    label, cc, plan_path, snap_path, _ps, _ss = _resolve_card_files(eff, cards, a)
    vr = cp.get_verify_required(cimp_mod, a.profile, label, cfg=eff)
    if isinstance(vr, dict) and vr.get("conflict"):
        print(cp._format_conflict_refusal(vr["conflict"], a.profile))
        return vb.RC_REFUSED
    if isinstance(vr, dict) and vr.get("unsupported_format"):
        print(cp._format_unsupported_format_refusal(vr.get("unsupported_format"), vr.get("paths")))
        return vb.RC_REFUSED
    active_vr = isinstance(vr, dict) and bool(vr) and not (vr.get("corrupt") and "rc" not in vr)
    if active_vr:
        if not getattr(a, "plan", "") and vr.get("plan_path"):
            plan_path = vr["plan_path"]
        if not getattr(a, "snapshot", "") and vr.get("snapshot_path"):
            snap_path = vr["snapshot_path"]

    burned_unavail_path = ""
    burned_unavail_err = ""
    if active_vr:
        want_vr_psha = (vr.get("plan_sha256") or "").strip().lower()
        want_vr_ssha = (vr.get("snapshot_sha256") or "").strip().lower()
        orig_plan = vr.get("plan_path") or ""
        orig_snap = vr.get("snapshot_path") or ""

        ok_p, err_p = _file_matches_sha(plan_path, want_vr_psha)
        ok_s, err_s = _file_matches_sha(snap_path, want_vr_ssha)
        if not ok_p or not ok_s:
            # Distinguish wrong explicit CLI flag (while original burned file is still intact on disk)
            # from a genuinely missing or SHA-drifted burned plan/snapshot on disk.
            orig_p_intact = bool(orig_plan and _file_matches_sha(orig_plan, want_vr_psha)[0])
            orig_s_intact = bool(orig_snap and _file_matches_sha(orig_snap, want_vr_ssha)[0])
            explicit_wrong_plan = (not ok_p) and bool(getattr(a, "plan", "")) and orig_p_intact
            explicit_wrong_snap = (not ok_s) and bool(getattr(a, "snapshot", "")) and orig_s_intact
            if explicit_wrong_plan and (ok_s or explicit_wrong_snap):
                print(
                    "REFUSED: --plan %s does not match burned plan required for verify "
                    "(sha256 %s; required file: %s)"
                    % (plan_path, want_vr_psha, orig_plan or "<unknown>")
                )
                return vb.RC_REFUSED
            if explicit_wrong_snap and ok_p:
                print(
                    "REFUSED: --snapshot %s does not match burned snapshot required for verify "
                    "(sha256 %s; required file: %s)"
                    % (snap_path, want_vr_ssha, orig_snap or "<unknown>")
                )
                return vb.RC_REFUSED
            # Burned plan or snapshot is missing or SHA-drifted on disk.
            if not ok_p:
                burned_unavail_path = plan_path or orig_plan or "<burned plan>"
                burned_unavail_err = err_p
            else:
                burned_unavail_path = snap_path or orig_snap or "<burned snapshot>"
                burned_unavail_err = err_s
    elif not plan_path or not snap_path:
        print("REFUSED: pass --plan and --snapshot (or register a card with `cimp plan --register`)")
        return vb.RC_REFUSED

    allow = list(_normalize_allow_groups(getattr(a, "allow_group", ()), getattr(a, "allow_red_group", ())))
    mko = _cli_media_keep_off(a)
    ms_path = (getattr(a, "media_sweep", "") or "").strip() or None
    plan_groups_meta = _read_plan_meta(plan_path)[0] if (not burned_unavail_path and plan_path and os.path.isfile(plan_path)) else []
    ext_set = set(getattr(fc, "EXTENDED_GROUPS", cp.EXTENDED_GROUPS)) | {"nvlink"}
    need_ext = bool(getattr(a, "ext", False) or any(g in ext_set for g in allow) or any(g in ext_set for g in plan_groups_meta))
    after_path = (getattr(a, "after", "") or getattr(a, "out", "") or "").strip()
    capture_boot_id = ""
    if a.capture:
        if not verify_core_pin():
            return vb.RC_REFUSED
        ok_unid, unid_msg = cp.check_unidentified_owed_records(cimp_mod, profile=a.profile)
        if not ok_unid:
            print(unid_msg)
            return vb.RC_REFUSED
        try:
            ok_ext, ext_msg = cp.check_no_extended_state(cimp_mod, a.profile, label, cfg=eff)
        except cp.BenchIdentityConflictError as e:
            print(str(e))
            return vb.RC_REFUSED
        if not ok_ext:
            print(ext_msg)
            return vb.RC_REFUSED
        cimp_mod.ensure_session_ssh_password(a.profile, eff)
        raw_outdir = (getattr(a, "outdir", "") or "").strip()
        if not after_path and not raw_outdir:
            pbase = ""
            if hasattr(cimp_mod, "profile_dir"):
                pbase = cimp_mod.profile_dir(a.profile) or ""
            if not pbase and hasattr(cimp_mod, "work_dir"):
                pbase = cimp_mod.work_dir(a.profile) or ""
            if not pbase:
                pbase = os.path.dirname(cimp_mod.config_path())
            cap_outdir = os.path.join(pbase, "plans")
        else:
            cap_outdir = raw_outdir or "."
        after_path = cp.capture_cold_snapshot(
            cimp_mod, a.profile, eff, cards, card_label=label,
            bdf=a.bdf, label="post-burn", out_path=after_path, outdir=cap_outdir,
            ext=need_ext,
        )
        if cp.get_verify_required(cimp_mod, a.profile, label, cfg=eff):
            _gen, env, batch = cimp_mod.bench_env(a.profile, eff, cards)
            capture_boot_id = read_bench_boot_id(env, batch)
        else:
            _bs_cap = cp.load_burnstate(cimp_mod, a.profile, label, cfg=eff)
            if isinstance(_bs_cap, dict):
                capture_boot_id = str(_bs_cap.get("cycled_boot_id") or "").strip()

    vr_psha_ctx = (vr.get("plan_sha256") or "").strip().lower() if isinstance(vr, dict) else ""
    vr_ssha_ctx = (vr.get("snapshot_sha256") or "").strip().lower() if isinstance(vr, dict) else ""
    vr_bbid_ctx = (vr.get("burn_boot_id") or "").strip() if isinstance(vr, dict) else ""
    if burned_unavail_path:
        bench_dir = eff.get("bench_dir") or "/opt/vfi"
        vr_card = (vr.get("card") or label or "<card>").strip()
        plan_remote_dir = (cc.get("plan_remote") or os.path.join(bench_dir, "plans", vr_card or "default")).strip()
        staged_file = (
            os.path.basename(burned_unavail_path)
            if burned_unavail_path and not str(burned_unavail_path).startswith("<")
            else ""
        )
        hint_loc = os.path.join(plan_remote_dir, staged_file) if staged_file else plan_remote_dir
        print("ERROR: burned verification input unavailable (%s); cannot run full plan verification." % burned_unavail_err)
        print("NOTE: check your bench plan_remote staging copy at %s for a recovery copy." % hint_loc)
        if a.capture and after_path and capture_boot_id:
            _invalidate_diag_verified_snap_cli(
                a.profile, vr_card, rejected_path=after_path, reason="cli_verify_burned_pair_unavailable",
            )
            after_dsov = _read_after_dsov(after_path)
            cp.record_verify_attempt(
                cimp_mod, a.profile, verify_rc=vb.RC_REFUSED, after_boot_id=capture_boot_id,
                dsov=after_dsov, card_label=vr_card,
                detail="burned pair unavailable: %s" % burned_unavail_path, cfg=eff,
                plan_sha256=vr_psha_ctx, snapshot_sha256=vr_ssha_ctx, burn_boot_id=vr_bbid_ctx,
            )
            burn_bid = (vr.get("burn_boot_id") or "").strip()
            if after_dsov == 1 and (not burn_bid or capture_boot_id != burn_bid):
                print(
                    "Cold snapshot captured (DSOV=1, boot %s); owner may resolve via "
                    "./cimp burn resolve --card %s or Stage 7 [A] (type ABANDON %s)."
                    % (capture_boot_id[:12], vr_card, vr_card)
                )
        else:
            print("Run `./cimp burn verify --card %s --capture` on a cold boot to capture the card state before resolving." % vr_card)
        return vb.RC_REFUSED

    if not after_path:
        print("REFUSED: pass --after <cold-after.json> or --capture to read a cold snapshot on the bench")
        return vb.RC_REFUSED

    rc = vb.cmd_verify(argparse.Namespace(
        plan=plan_path,
        snapshot=snap_path,
        after=after_path,
        allow_group=allow,
        media_keep_off_nvdec=mko.get("nvdec"),
        media_keep_off_nvjpg_ofa=mko.get("nvjpg_ofa"),
        media_sweep=ms_path,
    ))
    after_dsov = _read_after_dsov(after_path) if (a.capture and capture_boot_id) else -1
    rc_media_unv = getattr(vb, "RC_MEDIA_UNVERIFIED", 7)
    rc_media_part_unv = getattr(vb, "RC_MEDIA_PARTIAL_UNVERIFIED", 8)
    if rc in (vb.RC_PARTIAL, rc_media_part_unv):
        _invalidate_diag_verified_snap_cli(
            a.profile, label, rejected_path=after_path, reason="cli_verify_rc_%d" % rc,
        )
        if a.capture and capture_boot_id:
            try:
                _plan_obj, psha, _ = fc.load_json_sha(plan_path)
                _snap_obj, ssha, _ = fc.load_json_sha(snap_path)
                after_obj, _asha, _ = fc.load_json_sha(after_path)
                after_snap = fc.load_snapshot(after_obj, require_cold=True)
            except (OSError, ValueError):
                after_snap = None
                psha = ssha = ""
            if after_snap is not None and after_snap["regs"].get("DSOV") == 1:
                cp.clear_verify_required(
                    cimp_mod, a.profile, label, rc,
                    plan_sha256=psha, snapshot_sha256=ssha, after_boot_id=capture_boot_id, cfg=eff,
                    die_id_sha256=cp.snapshot_die_id_sha256(after_path) or cp.snapshot_die_id_sha256(snap_path),
                    snapshot_path=snap_path, after_snapshot_path=after_path,
                )
            else:
                cp.record_verify_attempt(
                    cimp_mod, a.profile, verify_rc=rc, after_boot_id=capture_boot_id,
                    dsov=after_dsov, card_label=label, detail="non-cold snapshot (DSOV!=1)", cfg=eff,
                    plan_sha256=vr_psha_ctx or psha, snapshot_sha256=vr_ssha_ctx or ssha, burn_boot_id=vr_bbid_ctx,
                )
        return rc
    if rc not in (vb.RC_OK, rc_media_unv):
        _invalidate_diag_verified_snap_cli(
            a.profile, label, rejected_path=after_path, reason="cli_verify_rc_%d" % rc,
        )
        if a.capture and capture_boot_id:
            cp.record_verify_attempt(
                cimp_mod, a.profile, verify_rc=rc, after_boot_id=capture_boot_id,
                dsov=after_dsov, card_label=label, detail="verify_rc=%d" % rc, cfg=eff,
                plan_sha256=vr_psha_ctx, snapshot_sha256=vr_ssha_ctx, burn_boot_id=vr_bbid_ctx,
            )
        return rc

    try:
        plan_obj, psha, _ = fc.load_json_sha(plan_path)
        plan = fc.load_plan(plan_obj)
        _snap_obj, ssha, _ = fc.load_json_sha(snap_path)
        after_obj, _asha, after_raw = fc.load_json_sha(after_path)
    except (OSError, ValueError) as e:
        print("MISMATCH: could not re-read files for fuseplan no-op check: %s" % e)
        _invalidate_diag_verified_snap_cli(
            a.profile, label, rejected_path=after_path, reason="cli_verify_reread_error",
        )
        if a.capture and capture_boot_id:
            cp.record_verify_attempt(
                cimp_mod, a.profile, verify_rc=vb.RC_FAULT, after_boot_id=capture_boot_id,
                dsov=after_dsov, card_label=label, detail="fuseplan reread error", cfg=eff,
                plan_sha256=vr_psha_ctx, snapshot_sha256=vr_ssha_ctx, burn_boot_id=vr_bbid_ctx,
            )
        return vb.RC_FAULT
    red_in_plan = [g for g in cp.RED_GROUPS if g in plan["groups"]]
    groups = {g: (g in plan["groups"]) for g in (cp.ALL_SELECTABLE_GROUPS if red_in_plan else cp.ALL_BURNABLE_GROUPS)}
    state, _bytes, detail = cp.run_fuseplan_export(
        after_raw, groups, media_keep_off=plan.get("media_keep_off"),
        media_sweep_path=ms_path,
        allow_postburn_snap_sha=bool(ms_path),
        allow_red_groups=red_in_plan or None,
        devid_target=_plan_devid_target(plan),
        include_devidb=bool(plan.get("include_devidb", True)),
    )
    if state != "noop":
        print("MISMATCH: fuseplan on the after-snapshot did not return noop (state=%s: %s)" % (state, detail))
        _invalidate_diag_verified_snap_cli(
            a.profile, label, rejected_path=after_path, reason="cli_verify_fuseplan_mismatch",
        )
        if a.capture and capture_boot_id:
            cp.record_verify_attempt(
                cimp_mod, a.profile, verify_rc=vb.RC_FAULT, after_boot_id=capture_boot_id,
                dsov=after_dsov, card_label=label, detail="fuseplan no-op mismatch: %s" % detail, cfg=eff,
                plan_sha256=vr_psha_ctx or psha, snapshot_sha256=vr_ssha_ctx or ssha, burn_boot_id=vr_bbid_ctx,
            )
        return vb.RC_FAULT
    print("fuseplan no-op check: OK (after-snapshot plans nothing for groups: %s)" % ", ".join(plan["groups"]))
    if a.capture and capture_boot_id:
        try:
            after_snap = fc.load_snapshot(after_obj, require_cold=True)
        except ValueError:
            after_snap = None
        if after_snap is not None and after_snap["regs"].get("DSOV") == 1:
            cleared = cp.clear_verify_required(
                cimp_mod, a.profile, label, rc,
                plan_sha256=psha, snapshot_sha256=ssha, after_boot_id=capture_boot_id, cfg=eff,
                die_id_sha256=cp.snapshot_die_id_sha256(after_path) or cp.snapshot_die_id_sha256(snap_path),
                snapshot_path=snap_path, after_snapshot_path=after_path,
            )
            if cleared:
                bs_post = {}
                try:
                    _bs_p = cp.load_burnstate(cimp_mod, a.profile, label, cfg=eff)
                    if isinstance(_bs_p, dict):
                        bs_post = _bs_p
                except Exception:
                    bs_post = {}
                _lv_map_p = bs_post.get("last_verified_by_card")
                _card_lv_p = _lv_map_p.get(label) if isinstance(_lv_map_p, dict) and isinstance(_lv_map_p.get(label), dict) else None
                _top_lvc_p = str(bs_post.get("last_verified_card") or "").strip()
                _use_top_p = (_card_lv_p is None) and (_top_lvc_p in ("", label))
                _persist_diag_verified_snap_cli(
                    a.profile, label, after_path,
                    burn_boot_id=str((_card_lv_p.get("burn_boot_id") if _card_lv_p else (bs_post.get("last_verified_burn_boot_id") if _use_top_p else "")) or vr_bbid_ctx or ""),
                    plan_sha256=str((_card_lv_p.get("plan_sha256") if _card_lv_p else (bs_post.get("last_verified_plan_sha256") if _use_top_p else "")) or vr_psha_ctx or psha or ""),
                    after_boot_id=str((_card_lv_p.get("after_boot_id") if _card_lv_p else (bs_post.get("last_verified_after_boot_id") if _use_top_p else "")) or capture_boot_id or ""),
                    last_verified_at=str((_card_lv_p.get("at") if _card_lv_p else (bs_post.get("last_verified_at") if _use_top_p else "")) or ""),
                )
            else:
                _invalidate_diag_verified_snap_cli(
                    a.profile, label, rejected_path=after_path, reason="cli_verify_not_cleared",
                )
        else:
            _invalidate_diag_verified_snap_cli(
                a.profile, label, rejected_path=after_path, reason="cli_verify_dsov_not_1",
            )
            cp.record_verify_attempt(
                cimp_mod, a.profile, verify_rc=rc, after_boot_id=capture_boot_id,
                dsov=after_dsov, card_label=label, detail="non-cold snapshot (DSOV!=1)", cfg=eff,
                plan_sha256=vr_psha_ctx or psha, snapshot_sha256=vr_ssha_ctx or ssha, burn_boot_id=vr_bbid_ctx,
            )
    return rc


def probe_controller_status(cimp_mod, profile: str, card_label: str = "", bdf: str = "") -> dict:
    """Read-only probe of vfi_burn.py status on the bench; returns structured status for the UI."""
    eff, _src, cards = cimp_mod.resolve(profile)
    eff_card = card_label or eff.get("card") or ""
    cc = cards.get(eff_card, {})
    try:
        lock_fd = cimp_mod.acquire_controller_lock(profile)
    except (SystemExit, cp.BenchIdentityConflictError) as e:
        return {"ok": False, "rc": vb.RC_REFUSED, "window_open": False, "bdf": bdf,
                "error": str(e), "output": "", "tool_sha256": {}, "repo_head": _git_head(REPO_ROOT)}
    try:
        return _probe_controller_status_locked(cimp_mod, profile, eff, cards, cc, bdf, card_label=eff_card)
    finally:
        os.close(lock_fd)


def _probe_controller_status_locked(cimp_mod, profile: str, eff: dict, cards: dict, cc: dict, bdf: str, *,
                                    card_label: str = "") -> dict:
    try:
        _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
        gate = cp.enforce_bench_gate(
            cimp_mod, profile, eff,
            allow_cached=False, require_reach=True, action="status",
            card_label=card_label, env=env, batch=batch, cards=cards,
            check_owed=False, check_extended=True,
        )
        if not gate["ok"]:
            return {"ok": False, "rc": vb.RC_REFUSED, "window_open": False, "bdf": bdf,
                    "error": gate["error"], "output": "", "tool_sha256": {}, "repo_head": _git_head(REPO_ROOT)}
        tool_shas = _stage_burn_tools(cimp_mod, env, batch, eff, need_planner=False)
        resolved_bdf = _resolve_bench_bdf(cimp_mod, env, batch, cc, bdf)
    except cp.BenchIdentityConflictError as e:
        return {"ok": False, "rc": vb.RC_REFUSED, "window_open": False, "bdf": bdf,
                "error": str(e), "output": "", "tool_sha256": {}, "repo_head": _git_head(REPO_ROOT)}
    except (SystemExit, subprocess.TimeoutExpired, OSError) as e:
        return {"ok": False, "rc": vb.RC_FAULT, "window_open": False, "bdf": bdf,
                "error": str(e), "output": "", "tool_sha256": {}, "repo_head": _git_head(REPO_ROOT)}
    q = cimp_mod.shell_q
    bdir_v = _validate_remote_dir("bench_dir", eff["bench_dir"])
    sha_guard = _sha_guard_prefix(cimp_mod, _staged_verify_pairs(bdir_v, need_planner=False))
    inner_status = "%s -I %s status --bdf %s" % (
        _py_cmd_prefix(cimp_mod, eff),
        q(_remote_vfi_burn_path(eff)),
        q(resolved_bdf),
    )
    remote = ("%s exec %s" % (sha_guard, inner_status)) if sha_guard else inner_status
    try:
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", remote],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"ok": False, "rc": vb.RC_FAULT, "window_open": False, "bdf": resolved_bdf,
                "error": "vfi_burn status failed: %s" % e, "output": "", "tool_sha256": tool_shas,
                "repo_head": _git_head(REPO_ROOT)}
    out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    if p.returncode == RC_SHA_GUARD_MISMATCH:
        return {
            "ok": False,
            "rc": vb.RC_REFUSED,
            "window_open": False,
            "bdf": resolved_bdf,
            "output": out.strip(),
            "error": "REFUSED: staged burner tool SHA-256 mismatch on bench before exec (rc 73)",
            "tool_sha256": tool_shas,
            "repo_head": _git_head(REPO_ROOT),
        }
    # Match exact vfi_burn.py cmd_status output line: "window: open ..."
    window_open = (p.returncode == vb.RC_OK) and (re.search(r"^window: open\b", p.stdout or "", re.M) is not None)
    return {
        "ok": p.returncode == vb.RC_OK,
        "rc": p.returncode,
        "window_open": window_open,
        "bdf": resolved_bdf,
        "output": out.strip(),
        "error": "" if p.returncode == vb.RC_OK else (
            (p.stderr or p.stdout or "").strip().splitlines()[-1] if out.strip() else "rc=%d" % p.returncode),
        "tool_sha256": tool_shas,
        "repo_head": _git_head(REPO_ROOT),
    }


def build_parser():
    ap = argparse.ArgumentParser(
        prog="cimp burn",
        description="Safe burner CLI wrapping tools/burn/vfi_burn.py (LOCAL DRAFT; interactive TTY required for run).",
    )
    sub = ap.add_subparsers(dest="burn_cmd", required=True)

    ext_choices = list(getattr(fc, "EXTENDED_GROUPS", cp.EXTENDED_GROUPS)) + list(getattr(fc, "RED_GROUPS", cp.RED_GROUPS))
    red_choices = list(getattr(fc, "RED_GROUPS", cp.RED_GROUPS))

    def add_common(sp, need_bench=False, need_plan=False, need_sha=False, need_allow=False):
        sp.add_argument("--card", default=None, help="card label in the CiMP profile (default: profile card)")
        if need_bench:
            sp.add_argument("--bdf", default="", help="PCI address on the bench (default: card profile or auto-detect)")
        if need_plan:
            sp.add_argument("--plan", default="", help="local burn plan JSON (default: card profile)")
            sp.add_argument("--snapshot", default="", help="local cold snapshot JSON (default: card profile)")
        if need_sha:
            sp.add_argument("--plan-sha256", default="", help="expected plan SHA-256 (default: card profile or checked)")
            sp.add_argument("--snapshot-sha256", default="", help="expected snapshot SHA-256 (default: card profile or checked)")
        if need_allow:
            sp.add_argument(
                "--allow-group", action="append", default=[], choices=ext_choices,
                help="explicitly allow an opt-in extended or Red unlock group (repeatable: %s)" % ", ".join(ext_choices),
            )
            sp.add_argument(
                "--allow-red-group", action="append", default=[], choices=red_choices,
                help="explicitly allow an opt-in Red unlock group (repeatable: %s)" % ", ".join(red_choices),
            )
            sp.add_argument(
                "--media-keep-off-nvdec", type=vb.nvdec_keep_off_type, default=None,
                help="5-bit NVDEC keep-off mask (0..31 or 0x00..0x1f; forwarded to vfi_burn.py)",
            )
            sp.add_argument(
                "--media-keep-off-nvjpg-ofa", type=vb.nvjpg_ofa_keep_off_type, default=None,
                help="NVJPG/OFA keep-off bit (0 or 1; forwarded to vfi_burn.py)",
            )
            sp.add_argument(
                "--media-sweep", default="",
                help="path to ga100-media-sweep-v1 JSON sweep artifact (required for nvdec / nvjpg_ofa plans)",
            )

    sp = sub.add_parser("check", help="offline ffcheck + Node cross-check + SHA-256 sums")
    add_common(sp, need_plan=True, need_sha=True, need_allow=True)

    sp = sub.add_parser("status", help="read-only fuse controller status on the bench")
    add_common(sp, need_bench=True)

    sp = sub.add_parser("arm-check", help="full pre-burn checks + volatile arming on the bench (cannot program)")
    add_common(sp, need_bench=True, need_plan=True, need_sha=True, need_allow=True)
    sp.add_argument("--outdir", default="", help="remote journal directory on bench (default: <bench_dir>/vfi-burns)")
    sp.add_argument("--sync-plan", action="store_true", help="copy local plan and snapshot to bench plan_remote first")

    sp = sub.add_parser("run", help="interactive TTY burn on the bench via ssh -t (--step default; never --yes)")
    add_common(sp, need_bench=True, need_plan=True, need_sha=True, need_allow=True)
    sp.add_argument("--outdir", default="", help="remote journal directory on bench (default: <bench_dir>/vfi-burns)")
    sp.add_argument("--test-row-only", action="store_true", help="burn only the next record, then stop")
    sp.add_argument("--complete-partial", action="store_true",
                    help="complete a half-programmed next plan row only (requires --partial-journal)")
    sp.add_argument("--partial-journal", default="",
                    help="local path to prior burn journal proving a failed, interrupted, or mid-PROGRAM-crashed PROGRAM of the partial row")
    step_grp = sp.add_mutually_exclusive_group()
    step_grp.add_argument("--step", action="store_true",
                          help="ask GO <row> before every record (default)")
    step_grp.add_argument("--no-step", action="store_true",
                          help="owner-only: continuous BurnAll after typed NO-STEP and single BURN <n> (Green/Yellow/Red)")
    sp.add_argument("--sync-plan", action="store_true", help="copy local plan and snapshot to bench plan_remote first")
    sp.add_argument("--a100-flasher", default="", help="Linux x86-64 ELF nvflashk/nvflash binary (required for a100_devid -> 0x20B5)")
    sp.add_argument("--a100-rom", default="", help="signed 0x20B5 A100 full SPI VBIOS ROM (required for a100_devid -> 0x20B5)")
    sp.add_argument("--a100-backup-dir", default="", help="backup directory containing SHA-256 manifest + stock .rom/.ifr (required for a100_devid -> 0x20B5)")

    sp = sub.add_parser("verify", help="verify a cold post-burn snapshot against the plan + fuseplan no-op check")
    add_common(sp, need_bench=True, need_plan=True, need_allow=True)
    sp.add_argument("--after", default="", help="local cold post-burn vfi_snap.py --rows JSON")
    sp.add_argument("--out", default="", help="local output path for --capture snapshot")
    sp.add_argument("--capture", action="store_true", help="capture a cold post-burn snapshot from the bench first")
    sp.add_argument("--ext", action="store_true",
                    help="with --capture: pass --ext to vfi_snap.py (auto-enabled when plan includes extended groups)")
    sp.add_argument("--outdir", default="", help="local dir for --capture snapshot (default: <profile_dir>/plans)")

    sp = sub.add_parser(
        "resolve",
        help="owner-only alias for `cimp burnstate clear-verify --card <label>`",
        allow_abbrev=False,
    )
    sp.add_argument("--card", required=True, help="card label (must type exact ABANDON <card>)")
    return ap


def main(cimp_mod, profile: str, argv: list[str]) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    a.profile = profile
    if a.burn_cmd == "check":
        return cmd_check(cimp_mod, a)
    if a.burn_cmd == "status":
        return cmd_status(cimp_mod, a)
    if a.burn_cmd == "arm-check":
        return cmd_arm_check(cimp_mod, a)
    if a.burn_cmd == "run":
        return cmd_run(cimp_mod, a)
    if a.burn_cmd == "resolve":
        return cimp_mod.cmd_burnstate(
            argparse.Namespace(profile=profile),
            ["clear-verify", "--card", a.card],
        )
    return cmd_verify(cimp_mod, a)
