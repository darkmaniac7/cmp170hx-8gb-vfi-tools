#!/usr/bin/env python3
"""CiMP build number reporting and fail-closed repository update checker.

Provides:
- Local app version + monotonic build number (git commit count) + short SHA for
  the top-right TUI header badge and `./cimp --version` / `./cimp version`.
- Non-blocking repo update checks against the configured git remote (or the
  public GitHub repository when no remote is configured), distinguishing
  UP_TO_DATE, AHEAD, BRANCH_DIFF, UPDATE_AVAILABLE, and OFFLINE.
- Fail-closed fast-forward updates (`git fetch` -> pre-pull trusted core-pin
  verification on `FETCH_HEAD` -> `git merge --ff-only <sha>` -> post-merge
  disk pin verification) under continuous exclusive repo, controller, and
  canonical device locks, canonical `cimp_plan` burnstate admission checks,
  and full pre-truncation URL credential redaction.

Pure Python stdlib only. Respects CIMP_NO_UPDATE_CHECK=1 to disable startup checks.
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

APP_VERSION = "2.2.0"
DEFAULT_REMOTE_NAME = "origin"
DEFAULT_BRANCH = "main"
DEFAULT_REMOTE_URL = "https://github.com/darkmaniac7/cmp170hx-8gb-vfi-tools.git"
CANONICAL_PICO_LOCK = "/run/lock/vfi-pico.lock"
CANONICAL_BURN_LOCK = "/run/lock/vfi-burn.lock"
PCI_DEVICES_DIR = "/sys/bus/pci/devices"
DEV_DIR = "/dev"
PROC_VERSION_PATH = "/proc/version"

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_GH_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9_./-]+$")
_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@]+)@")


class UpdateError(RuntimeError):
    """Fail-closed update error that explicitly reports whether checkout state changed or is uncertain."""

    def __init__(self, message: str, *, checkout_changed: bool = False, checkout_uncertain: bool = False):
        super().__init__(redact_text(message))
        self.checkout_changed = bool(checkout_changed)
        self.checkout_uncertain = bool(checkout_uncertain)


def redact_url(url: str) -> str:
    """Strip embedded username/password/token credentials from any URL."""
    s = (url or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            sp = urllib.parse.urlsplit(s)
            if sp.username is not None or sp.password is not None:
                host = sp.hostname or ""
                if ":" in host and not host.startswith("["):
                    host = "[%s]" % host
                netloc = ("%s:%d" % (host, sp.port)) if sp.port is not None else host
                return urllib.parse.urlunsplit((sp.scheme, netloc, sp.path, sp.query, sp.fragment))
        except Exception:
            pass
    return _URL_CRED_RE.sub(r"\1", s)


def redact_text(text: str) -> str:
    """Strip embedded URL credentials from arbitrary diagnostic/error text BEFORE any truncation."""
    if not text:
        return ""
    return _URL_CRED_RE.sub(r"\1", str(text))


def _first_line_redacted(text: str, limit: int = 160) -> str:
    """Redact credentials across the FULL diagnostic text first, then extract and bound the first line."""
    clean = redact_text(text or "").strip()
    if not clean:
        return ""
    return clean.splitlines()[0][:limit]


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C")
    return env


def _run_git(
    repo_dir: str | Path,
    args: list[str],
    *,
    timeout: float = 4.0,
    text: bool = True,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo_dir)] + list(args),
        capture_output=True,
        text=text,
        timeout=timeout,
        env=_git_env(),
    )


def _validate_ref_token(tok: str, label: str) -> str:
    s = (tok or "").strip()
    if not s or s.startswith("-") or ".." in s or not _SAFE_REF_RE.fullmatch(s):
        raise ValueError("invalid %s: %r" % (label, tok))
    return s


def _validate_remote_url(url: str) -> str:
    s = (url or "").strip()
    if not s or s.startswith("-"):
        raise ValueError("invalid remote URL: %r" % (redact_url(url),))
    if not (s.startswith("https://") or s.startswith("git@") or s.startswith("file://") or os.path.isdir(s)):
        raise ValueError(
            "remote URL must use https://, git@, file://, or a local git directory (got %r)" % (redact_url(url),)
        )
    return s


def update_checks_disabled() -> bool:
    return os.environ.get("CIMP_NO_UPDATE_CHECK", "").strip().lower() in ("1", "true", "yes", "on")


def local_build_info(repo_dir: str | Path = REPO) -> dict:
    """Return local CiMP version, git build number (commit count), short SHA, branch, and dirty flag."""
    rdir = Path(repo_dir)
    info = {
        "version": APP_VERSION,
        "build_num": 0,
        "shallow": False,
        "git_sha": "",
        "git_sha_full": "",
        "branch": "",
        "commit_date": "",
        "dirty": False,
        "is_git": False,
        "origin_url": "",
        "display": "v%s" % APP_VERSION,
        "short_display": "v%s" % APP_VERSION,
    }
    try:
        p_sha = _run_git(rdir, ["rev-parse", "HEAD"], timeout=3.0)
        if p_sha.returncode != 0:
            return info
        full_sha = p_sha.stdout.strip().lower()
        if not _SHA40_RE.fullmatch(full_sha):
            return info
        info["is_git"] = True
        info["git_sha_full"] = full_sha
        info["git_sha"] = full_sha[:7]

        p_sh = _run_git(rdir, ["rev-parse", "--is-shallow-repository"], timeout=3.0)
        is_shallow = (p_sh.returncode == 0 and p_sh.stdout.strip().lower() == "true")
        info["shallow"] = is_shallow
        if not is_shallow:
            p_cnt = _run_git(rdir, ["rev-list", "--count", "HEAD"], timeout=3.0)
            if p_cnt.returncode == 0 and p_cnt.stdout.strip().isdigit():
                info["build_num"] = int(p_cnt.stdout.strip())

        p_br = _run_git(rdir, ["rev-parse", "--abbrev-ref", "HEAD"], timeout=3.0)
        if p_br.returncode == 0:
            info["branch"] = p_br.stdout.strip()

        p_dt = _run_git(rdir, ["show", "-s", "--format=%cs", "HEAD"], timeout=3.0)
        if p_dt.returncode == 0:
            info["commit_date"] = p_dt.stdout.strip()

        p_st = _run_git(rdir, ["status", "--porcelain"], timeout=3.0)
        if p_st.returncode == 0:
            info["dirty"] = bool(p_st.stdout.strip())

        p_or = _run_git(rdir, ["remote", "get-url", DEFAULT_REMOTE_NAME], timeout=3.0)
        if p_or.returncode == 0:
            info["origin_url"] = redact_url(p_or.stdout.strip())

        mark = "*" if info["dirty"] else ""
        if info["shallow"]:
            info["display"] = "v%s unknown (shallow clone) (%s%s)" % (APP_VERSION, info["git_sha"], mark)
            info["short_display"] = "unknown (shallow clone) (%s%s)" % (info["git_sha"], mark)
        elif info["build_num"] > 0:
            info["display"] = "v%s b%d (%s%s)" % (APP_VERSION, info["build_num"], info["git_sha"], mark)
            info["short_display"] = "b%d (%s%s)" % (info["build_num"], info["git_sha"], mark)
        else:
            info["display"] = "v%s (%s%s)" % (APP_VERSION, info["git_sha"], mark)
            info["short_display"] = "%s%s" % (info["git_sha"], mark)
    except Exception:
        pass
    return info


def _resolve_remote_target(
    repo_dir: str | Path,
    remote: str = DEFAULT_REMOTE_NAME,
    remote_url: str | None = None,
) -> tuple[str, str, bool]:
    """Return (git_target, redacted_display_url, has_configured_remote)."""
    if remote_url:
        u = _validate_remote_url(remote_url)
        return u, redact_url(u), False
    rem = _validate_ref_token(remote, "remote")
    try:
        p = _run_git(repo_dir, ["remote", "get-url", rem], timeout=3.0)
        if p.returncode == 0 and p.stdout.strip():
            return rem, redact_url(p.stdout.strip()), True
    except Exception:
        pass
    return DEFAULT_REMOTE_URL, DEFAULT_REMOTE_URL, False


def _query_github_api_head(repo_url: str, branch: str, *, timeout: float = 4.0) -> tuple[str, str] | None:
    m = _GH_URL_RE.match(redact_url(repo_url or ""))
    if not m:
        return None
    owner, repo_name = m.group(1), m.group(2)
    api_url = "https://api.github.com/repos/%s/%s/commits/%s" % (owner, repo_name, branch)
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "cimp-update-checker/%s" % APP_VERSION,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    sha = str(data.get("sha") or "").strip().lower()
    if not _SHA40_RE.fullmatch(sha):
        return None
    return sha, "github-api"


def _query_remote_head(
    repo_dir: str | Path,
    target: str,
    display_url: str,
    branch: str,
    *,
    timeout: float = 4.0,
) -> tuple[str, str]:
    """Query remote branch HEAD commit SHA via `git ls-remote`, falling back to GitHub HTTPS API."""
    ref = "refs/heads/%s" % branch
    err_detail = ""
    try:
        p = _run_git(repo_dir, ["ls-remote", "--heads", target, ref], timeout=timeout)
        if p.returncode == 0:
            for ln in p.stdout.splitlines():
                parts = ln.strip().split()
                if len(parts) >= 2 and parts[1] == ref and _SHA40_RE.fullmatch(parts[0].lower()):
                    return parts[0].lower(), "git-ls-remote"
            err_detail = "branch %r not found on %s" % (branch, redact_url(display_url))
        else:
            err_detail = _first_line_redacted(p.stderr or p.stdout or "git ls-remote failed", 160)
    except Exception as e:
        # Redact full exception text BEFORE truncation so long URL credentials spanning the cutoff cannot leak!
        err_detail = _first_line_redacted(str(e), 160)

    try:
        api_res = _query_github_api_head(display_url, branch, timeout=timeout)
        if api_res:
            return api_res
    except Exception as e2:
        if not err_detail:
            err_detail = _first_line_redacted(str(e2), 160)

    raise RuntimeError(redact_text(err_detail or "unable to reach remote repository"))


def check_for_update(
    repo_dir: str | Path = REPO,
    *,
    remote: str = DEFAULT_REMOTE_NAME,
    branch: str = DEFAULT_BRANCH,
    remote_url: str | None = None,
    timeout: float = 4.0,
    force: bool = False,
) -> dict:
    """Compare local CiMP checkout against the repository's remote branch head."""
    br = _validate_ref_token(branch, "branch")
    local = local_build_info(repo_dir)
    target, display_url, has_remote = _resolve_remote_target(repo_dir, remote=remote, remote_url=remote_url)

    out = {
        "status": "OFFLINE",
        "update_available": False,
        "local": local,
        "remote_name": remote if has_remote else "",
        "remote_url": redact_url(display_url),
        "branch": br,
        "remote_sha": "",
        "remote_sha_full": "",
        "source": "",
        "has_configured_remote": has_remote,
        "can_pull": bool(local["is_git"] and (not local["dirty"]) and (has_remote or bool(remote_url))),
        "message": "",
        "error": "",
    }

    if (not force) and update_checks_disabled():
        out["status"] = "DISABLED"
        out["message"] = "Update checks disabled (CIMP_NO_UPDATE_CHECK=1)."
        return out

    try:
        r_sha_full, src = _query_remote_head(repo_dir, target, display_url, br, timeout=timeout)
    except Exception as e:
        err_clean = _first_line_redacted(str(e), 200)
        out["status"] = "OFFLINE"
        out["error"] = err_clean
        out["message"] = "Update check unavailable (%s)." % err_clean
        return out

    out["remote_sha_full"] = r_sha_full
    out["remote_sha"] = r_sha_full[:7]
    out["source"] = src

    if not local["is_git"]:
        out["status"] = "UNKNOWN_LOCAL"
        out["message"] = "Not a git checkout; latest repo %s is %s." % (br, out["remote_sha"])
        return out

    if local["git_sha_full"] == r_sha_full:
        out["status"] = "UP_TO_DATE"
        out["message"] = "CiMP is up to date (%s matches %s %s)." % (local["display"], br, out["remote_sha"])
        return out

    try:
        p_anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", r_sha_full, "HEAD"], timeout=3.0)
        if p_anc.returncode == 0:
            out["status"] = "AHEAD"
            out["message"] = "Local checkout %s is ahead of %s (%s)." % (local["display"], br, out["remote_sha"])
            return out
    except Exception:
        pass

    loc_br = local.get("branch") or ""
    if loc_br and loc_br not in ("HEAD", br):
        out["status"] = "BRANCH_DIFF"
        out["can_pull"] = False
        out["message"] = "On branch %s (%s); remote %s is at %s." % (loc_br, local["display"], br, out["remote_sha"])
        return out

    out["status"] = "UPDATE_AVAILABLE"
    out["update_available"] = True
    out["message"] = "Update available: %s -> %s (%s)." % (local["display"], out["remote_sha"], br)
    return out


# ------------------------------------------------------------------ Trusted Core Pin Verification


def _load_trusted_core_pins(repo_dir: str | Path = REPO) -> tuple[dict[str, str], str]:
    """Load the trusted pre-update FROZEN_CORE_SHA256 dict from the current installation (fail-closed)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_burn as cb  # noqa: E402
    pins = getattr(cb, "FROZEN_CORE_SHA256", None)
    tag = str(getattr(cb, "CORE_PIN_TAG", "") or "pinned")
    if not isinstance(pins, dict) or not pins:
        raise UpdateError("REFUSED: trusted FROZEN_CORE_SHA256 pin table is empty or unavailable")
    return {str(k): str(v).lower() for k, v in pins.items()}, tag


def _verify_commit_core_pin(
    repo_dir: str | Path,
    commit_sha: str,
    trusted_pins: dict[str, str],
) -> tuple[bool, list[str]]:
    """Verify every pinned file in `commit_sha` directly from git objects BEFORE modifying HEAD/worktree."""
    bad: list[str] = []
    for rel, want in sorted(trusted_pins.items()):
        p = _run_git(repo_dir, ["show", "%s:%s" % (commit_sha, rel)], timeout=10.0, text=False)
        if p.returncode != 0:
            bad.append("%s (missing in %s)" % (rel, commit_sha[:7]))
            continue
        got = hashlib.sha256(p.stdout).hexdigest().lower()
        if got != want:
            bad.append("%s (digest mismatch)" % rel)
    return (len(bad) == 0), bad


def _verify_disk_core_pin(
    repo_dir: str | Path,
    trusted_pins: dict[str, str],
) -> tuple[bool, list[str]]:
    """Verify every pinned file on disk under `repo_dir` against the trusted pre-update digests."""
    rdir = Path(repo_dir)
    bad: list[str] = []
    for rel, want in sorted(trusted_pins.items()):
        fp = rdir / rel
        if not fp.is_file():
            bad.append("%s (missing on disk)" % rel)
            continue
        try:
            got = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
        except OSError:
            bad.append("%s (unreadable)" % rel)
            continue
        if got != want:
            bad.append("%s (digest mismatch)" % rel)
    return (len(bad) == 0), bad


# ------------------------------------------------------------------ Canonical Burnstate & Lock Guards


def _cimp_config_root(cimp_mod=None) -> Path:
    if cimp_mod is not None and hasattr(cimp_mod, "_config_root"):
        return Path(os.path.abspath(cimp_mod._config_root()))
    cfg = None
    if cimp_mod is not None and hasattr(cimp_mod, "config_path"):
        cfg = cimp_mod.config_path()
    elif os.environ.get("CIMP_CONFIG"):
        cfg = os.path.expanduser(os.environ["CIMP_CONFIG"])
    if cfg:
        try:
            is_special = (os.path.realpath(cfg) == os.path.realpath(os.devnull)) or (
                os.path.exists(cfg) and not os.path.isfile(cfg)
            )
        except OSError:
            is_special = False
        if is_special:
            env_dir = os.environ.get("CIMP_CONFIG_DIR")
            if env_dir:
                return Path(os.path.abspath(os.path.expanduser(env_dir)))
            xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
            return Path(os.path.abspath(os.path.join(xdg, "cimp")))
        return Path(os.path.dirname(os.path.abspath(cfg)))
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(base) / "cimp"


def _take_nonblocking_lock(path: Path, *, create: bool = True) -> int:
    """Acquire non-blocking exclusive flock on a regular file owned by euid (O_NOFOLLOW)."""
    if create:
        os.makedirs(str(path.parent), mode=0o700, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    else:
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError("%s is not a regular file owned by this user" % path)
        if create:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    return fd


def _check_one_burnstate_dict(bs: dict, label: str, cp_mod) -> None:
    """Fail closed if a canonical load_burnstate() dict reports any armed, owed, or invalid state."""
    if not isinstance(bs, dict) or not bs:
        return
    armed_id = str(bs.get("armed_boot_id") or "").strip()
    if armed_id == "__conflict__" or bs.get("conflict"):
        raise UpdateError(
            "REFUSED: bench identity conflict in %s (%s); resolve before proceeding."
            % (label, bs.get("conflict") or "conflicting profiles")
        )
    if armed_id == "__corrupt__" or bs.get("corrupt"):
        raise UpdateError("REFUSED: corrupt/unreadable bench burnstate in %s; resolve before proceeding." % label)
    if armed_id == "__unsupported__" or bs.get("unsupported"):
        raise UpdateError("REFUSED: unsupported/extended bench burnstate in %s; resolve before proceeding." % label)
    if armed_id:
        raise UpdateError(
            "REFUSED: bench is armed in %s (armed_boot_id=%s, reason=%s); cold-cycle before proceeding."
            % (label, armed_id, bs.get("reason") or "armed")
        )
    if bs.get("armed") or bs.get("burn_in_progress"):
        raise UpdateError("REFUSED: bench is armed/burning in %s; cold-cycle/verify before proceeding." % label)
    if cp_mod._extract_vr_list(bs):
        raise UpdateError("REFUSED: verify_required owed in %s; cold-verify before proceeding." % label)
    if cp_mod._extract_partial_pending_list(bs):
        raise UpdateError("REFUSED: partial_pending owed in %s; finish/resolve before proceeding." % label)
    if cp_mod._extract_susp_list(bs):
        raise UpdateError("REFUSED: unacknowledged suspect card in %s; resolve before proceeding." % label)


def assert_bench_burnstate_idle(
    cimp_mod=None,
    *,
    profile: str = "",
    all_profiles: bool = True,
) -> None:
    """Canonical fail-closed burnstate admission check shared by updater and Pico flash guards.

    Uses `cimp_plan.load_burnstate()`, `cimp_plan.find_unidentified_owed_records()`, and
    a catch-all raw file scan to refuse any `armed_boot_id`, `verify_required`,
    `partial_pending`, `suspect`, conflict, or corrupt burnstate record.
    """
    cfg_root = _cimp_config_root(cimp_mod)
    if not cfg_root.is_dir():
        return

    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    if cimp_mod is None:
        import cimp as cimp_mod  # noqa: E402

    profiles_to_check: list[str] = []
    if not all_profiles and profile:
        profiles_to_check = [profile]
    else:
        seen: set[str] = set()
        try:
            cfg_data = cimp_mod.load_file() if hasattr(cimp_mod, "load_file") else None
        except SystemExit as e:
            raise UpdateError("REFUSED: invalid CiMP config (%s); cannot confirm idle burnstate." % e)
        except Exception as e:
            raise UpdateError("REFUSED: unreadable CiMP config (%s); cannot confirm idle burnstate." % e)
        if isinstance(cfg_data, dict) and isinstance(cfg_data.get("profiles"), dict):
            for pn in sorted(cfg_data["profiles"].keys()):
                if re.fullmatch(r"[A-Za-z0-9._-]+", str(pn)) and str(pn) not in seen:
                    seen.add(str(pn))
                    profiles_to_check.append(str(pn))
        prof_root = cfg_root / "profiles"
        if prof_root.is_dir():
            for child in sorted(prof_root.iterdir()):
                if child.is_dir() and re.fullmatch(r"[A-Za-z0-9._-]+", child.name) and child.name not in seen:
                    seen.add(child.name)
                    profiles_to_check.append(child.name)
        if profile and profile not in seen and re.fullmatch(r"[A-Za-z0-9._-]+", profile):
            profiles_to_check.append(profile)

    for pn in profiles_to_check:
        try:
            bs = cp.load_burnstate(cimp_mod, pn)
        except Exception as e:
            raise UpdateError("REFUSED: burnstate check failed for profile %s (%s)." % (pn, e))
        _check_one_burnstate_dict(bs, "profile %s" % pn, cp)

    # Check unidentified owed / corrupt records across the config tree
    try:
        unid = cp.find_unidentified_owed_records(cimp_mod, profile="" if all_profiles else profile)
    except Exception as e:
        raise UpdateError("REFUSED: unable to scan unidentified burnstate records (%s)." % e)
    if unid:
        paths = ", ".join(str(u.get("path") or "unknown") for u in unid[:3])
        raise UpdateError(
            "REFUSED: unidentified owed or corrupt burnstate record(s) present (%s); resolve before proceeding." % paths
        )

    # Defense-in-depth catch-all scan for any orphan/corrupt burnstate JSON directly on disk
    raw_cands: list[Path] = []
    prof_root = cfg_root / "profiles"
    if prof_root.is_dir():
        raw_cands.extend(sorted(prof_root.glob("*/bench-burnstate.json")))
    bs_dir = cfg_root / "bench-state"
    if bs_dir.is_dir():
        for fp in sorted(bs_dir.glob("*.json")):
            nm = fp.name
            if nm.startswith("retired-") or nm == "burnstate.retired.json" or nm.endswith(".jsonl"):
                continue
            if nm.startswith("id-") or nm.startswith("mac-") or "burnstate" in nm:
                raw_cands.append(fp)
    for fp in raw_cands:
        if not fp.is_file():
            continue
        try:
            raw = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as e:
            raise UpdateError("REFUSED: unreadable/corrupt burnstate %s (%s); resolve before proceeding." % (fp, e))
        if not isinstance(raw, dict):
            raise UpdateError("REFUSED: invalid burnstate format in %s; resolve before proceeding." % fp)
        _check_one_burnstate_dict(raw, str(fp), cp)


def _is_wsl_kernel(proc_version_path: str | Path = PROC_VERSION_PATH) -> bool:
    """Return True if proc_version_path identifies a WSL kernel."""
    try:
        txt = Path(proc_version_path).read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False
    return ("microsoft" in txt) or ("wsl" in txt)


def _assess_nonroot_canonical_lock_skip(
    canonical_paths: list[tuple[str, Path]],
    *,
    pci_devices_dir: str | Path | None = None,
    dev_dir: str | Path | None = None,
    proc_version_path: str | Path | None = None,
) -> tuple[bool, str]:
    """Fail-closed check: allow a non-root controller to skip canonical device locks ONLY when
    neither canonical lock file exists in a readable lock directory and no local NVIDIA GPU is present.
    """
    seen_paths: set[str] = set()
    for lbl, lp in canonical_paths:
        s_lp = str(lp)
        if s_lp in seen_paths:
            continue
        seen_paths.add(s_lp)
        parent = lp.parent
        try:
            st_dir = os.stat(str(parent))
        except OSError as e:
            return False, "cannot access lock directory %s (%s)" % (parent, e)
        if not stat.S_ISDIR(st_dir.st_mode):
            return False, "lock parent %s is not a directory" % parent
        try:
            os.listdir(str(parent))
        except OSError as e:
            return False, "cannot read lock directory %s (%s)" % (parent, e)
        try:
            os.lstat(s_lp)
            return False, "%s lock file already exists at %s" % (lbl, lp)
        except FileNotFoundError:
            pass
        except OSError as e:
            return False, "cannot inspect %s lock %s (%s)" % (lbl, lp, e)

    ddir = str(DEV_DIR if dev_dir is None else dev_dir)
    try:
        dev_entries = os.listdir(ddir)
    except OSError as e:
        return False, "cannot read %s (%s)" % (ddir, e)
    for name in sorted(dev_entries):
        if name.lower().startswith("nvidia"):
            return False, "local NVIDIA device node detected (%s)" % os.path.join(ddir, name)

    pdir = Path(PCI_DEVICES_DIR if pci_devices_dir is None else pci_devices_dir)
    try:
        pci_entries = sorted(os.listdir(str(pdir)))
    except OSError as e:
        return False, "cannot read PCI device list %s (%s)" % (pdir, e)
    if not pci_entries:
        pv = PROC_VERSION_PATH if proc_version_path is None else proc_version_path
        if not _is_wsl_kernel(pv):
            return False, "PCI device list %s is empty on non-WSL host" % pdir
    for dev_name in pci_entries:
        vendor_p = pdir / dev_name / "vendor"
        try:
            raw_vendor = vendor_p.read_text(encoding="utf-8").strip()
            vendor_id = int(raw_vendor, 16)
        except (OSError, ValueError) as e:
            return False, "cannot read PCI vendor for %s (%s)" % (dev_name, e)
        if vendor_id == 0x10DE:
            return False, "local NVIDIA PCI device detected (%s)" % dev_name

    return True, ""


def _format_nonroot_canonical_lock_refusal(label: str, lock_path: Path, reason: str) -> str:
    return (
        "REFUSED: cannot acquire canonical %s lock (%s) as non-root UID %d "
        "(%s; bench tools require root-owned device locks; run the updater as root on a local bench, "
        "or close CiMP and update manually with: git pull --ff-only)"
        % (label, lock_path, os.geteuid(), reason)
    )


@contextlib.contextmanager
def _acquire_update_guards(
    repo_dir: str | Path,
    *,
    check_bench_activity: bool = True,
    precheck_fn=None,
):
    """Hold exclusive repo update lock + all CiMP controller locks + canonical device locks through checkout change."""
    held_fds: list[int] = []
    held_paths: set[str] = set()

    def _lock_one(path: Path, *, create: bool, label: str) -> None:
        ap = os.path.abspath(str(path))
        if ap in held_paths:
            return
        try:
            fd = _take_nonblocking_lock(path, create=create)
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise UpdateError("REFUSED: %s lock busy (%s); wait for active session to finish before updating." % (label, path))
            raise UpdateError("REFUSED: cannot acquire %s lock (%s): %s" % (label, path, e))
        held_fds.append(fd)
        held_paths.add(ap)

    try:
        # 1. Exclusive repo-level update lock inside .git dir (never pollutes worktree!)
        p_gd = _run_git(repo_dir, ["rev-parse", "--git-dir"], timeout=3.0)
        if p_gd.returncode != 0:
            raise UpdateError("REFUSED: cannot determine .git directory for %s" % repo_dir)
        gdir_raw = p_gd.stdout.strip()
        gdir = Path(gdir_raw) if os.path.isabs(gdir_raw) else (Path(repo_dir) / gdir_raw)
        _lock_one(gdir / "cimp-update.lock", create=True, label="repo update")

        if check_bench_activity:
            cfg_root = _cimp_config_root()
            # 2. Hold every existing controller lock + every configured profile bench.lock
            if cfg_root.is_dir():
                for lp in sorted(cfg_root.rglob("*.lock")):
                    if lp.is_file():
                        _lock_one(lp, create=False, label="controller bench")
                cfg_file = Path(os.path.expanduser(os.environ["CIMP_CONFIG"])) if os.environ.get("CIMP_CONFIG") else (cfg_root / "config.json")
                if cfg_file.is_file():
                    try:
                        cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
                    except Exception as e:
                        raise UpdateError("REFUSED: unreadable CiMP config %s (%s); cannot verify bench activity." % (cfg_file, e))
                    profs = (cfg_data.get("profiles") or {}) if isinstance(cfg_data, dict) else {}
                    if isinstance(profs, dict):
                        for pname in sorted(profs.keys()):
                            if re.fullmatch(r"[A-Za-z0-9._-]+", str(pname)):
                                _lock_one(cfg_root / "profiles" / str(pname) / "bench.lock", create=True, label="profile %s bench" % pname)

            # 3. Enforce single ownership contract on BOTH canonical device locks (burn first, pico second):
            #    `tools/cardlock.py` requires root (UID 0) ownership of canonical bench locks. An unprivileged
            #    controller may skip canonical device locks ONLY when it positively proves this host has no
            #    local NVIDIA PCI devices, no /dev/nvidia* nodes, and neither canonical lock file exists in
            #    a readable lock directory. It NEVER creates a non-root file at either canonical lock path.
            canonical_checks: list[tuple[str, Path]] = [
                ("local burn device", Path(CANONICAL_BURN_LOCK)),
                ("local Pico device", Path(CANONICAL_PICO_LOCK)),
            ]
            skipped_canonical_items: list[tuple[str, Path]] = []
            for env_k, def_p, lbl in (
                ("VFI_BURN_LOCK", CANONICAL_BURN_LOCK, "local burn device"),
                ("VFI_PICO_LOCK", CANONICAL_PICO_LOCK, "local Pico device"),
            ):
                raw_env = (os.environ.get(env_k) or "").strip()
                dev_lp = Path(raw_env) if raw_env else Path(def_p)
                eff_real = os.path.realpath(os.path.abspath(str(dev_lp)))
                canon_real = os.path.realpath(os.path.abspath(str(def_p)))
                if eff_real == canon_real and os.geteuid() != 0:
                    check_list = list(canonical_checks)
                    if str(dev_lp) not in {str(p) for _, p in check_list}:
                        check_list.append((lbl, dev_lp))
                    ok_skip, skip_why = _assess_nonroot_canonical_lock_skip(check_list)
                    if not ok_skip:
                        raise UpdateError(_format_nonroot_canonical_lock_refusal(lbl, dev_lp, skip_why))
                    skipped_canonical_items.append((lbl, dev_lp))
                    continue
                _lock_one(dev_lp, create=True, label=lbl)

            # 4. Canonical burnstate check UNDER the held locks (catches armed_boot_id, verify_required, corrupt, etc.)
            assert_bench_burnstate_idle(all_profiles=True)

        # 5. Caller-supplied post-confirmation, post-lock activity check (e.g. TUI live hunt/hold state)
        if precheck_fn is not None:
            why = precheck_fn()
            if why:
                raise UpdateError(str(why))

        def _recheck_nonroot_canonical() -> None:
            if not skipped_canonical_items:
                return
            check_list = [
                ("local burn device", Path(CANONICAL_BURN_LOCK)),
                ("local Pico device", Path(CANONICAL_PICO_LOCK)),
            ]
            for lbl_i, path_i in skipped_canonical_items:
                if str(path_i) not in {str(p) for _, p in check_list}:
                    check_list.append((lbl_i, path_i))
            ok_re, why_re = _assess_nonroot_canonical_lock_skip(check_list)
            if not ok_re:
                lbl0, path0 = skipped_canonical_items[0]
                raise UpdateError(_format_nonroot_canonical_lock_refusal(lbl0, path0, why_re))

        yield _recheck_nonroot_canonical
    finally:
        for fd in reversed(held_fds):
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def apply_update(
    repo_dir: str | Path = REPO,
    *,
    remote: str = DEFAULT_REMOTE_NAME,
    branch: str = DEFAULT_BRANCH,
    remote_url: str | None = None,
    timeout: float = 30.0,
    verify_core_pin: bool = True,
    check_bench_activity: bool = True,
    precheck_fn=None,
    log_fn=print,
) -> dict:
    """Fail-closed fast-forward update with pre-pull trusted core-pin check and continuous mutual exclusion."""
    br = _validate_ref_token(branch, "branch")
    local_before = local_build_info(repo_dir)
    if not local_before["is_git"]:
        raise UpdateError("cannot auto-update: %s is not a git checkout (re-clone from %s)" % (repo_dir, DEFAULT_REMOTE_URL))
    if local_before["dirty"]:
        raise UpdateError(
            "refusing to update: working tree has uncommitted changes in %s (commit or stash them first)" % repo_dir
        )

    target, display_url, has_remote = _resolve_remote_target(repo_dir, remote=remote, remote_url=remote_url)
    if (not has_remote) and (not remote_url):
        raise UpdateError(
            "refusing to pull: no git remote %r is configured in this checkout. "
            "Configure one (`git remote add origin %s`) or pass `--remote-url <url>` explicitly."
            % (remote, DEFAULT_REMOTE_URL)
        )

    trusted_pins: dict[str, str] = {}
    pin_tag = ""
    if verify_core_pin:
        trusted_pins, pin_tag = _load_trusted_core_pins(repo_dir)

    with _acquire_update_guards(repo_dir, check_bench_activity=check_bench_activity, precheck_fn=precheck_fn) as recheck_guards:
        recheck_local = local_build_info(repo_dir)
        if recheck_local["dirty"]:
            raise UpdateError(
                "refusing to update: working tree became dirty in %s before fetch (commit or stash changes first)" % repo_dir
            )

        log_fn("Fetching %s (%s)..." % (redact_url(display_url), br))
        p_fetch = _run_git(repo_dir, ["fetch", "--quiet", target, br], timeout=timeout)
        if p_fetch.returncode != 0:
            err = redact_text((p_fetch.stderr or p_fetch.stdout or "git fetch failed").strip())
            raise UpdateError("git fetch failed: %s" % err)

        p_fsha = _run_git(repo_dir, ["rev-parse", "FETCH_HEAD"], timeout=5.0)
        if p_fsha.returncode != 0 or not _SHA40_RE.fullmatch(p_fsha.stdout.strip().lower()):
            raise UpdateError("git fetch did not produce a valid FETCH_HEAD commit")
        fetched_sha = p_fsha.stdout.strip().lower()

        if fetched_sha == recheck_local["git_sha_full"]:
            pin_msg = "core pin verified (%s)" % pin_tag if verify_core_pin else "core pin check bypassed"
            if verify_core_pin:
                ok_d, bad_d = _verify_disk_core_pin(repo_dir, trusted_pins)
                if not ok_d:
                    raise UpdateError("REFUSED: local checkout failed frozen core pin check (%s)" % "; ".join(bad_d[:4]))
            msg = "Already up to date at %s (%s)." % (recheck_local["display"], pin_msg)
            log_fn(msg)
            return {
                "ok": True,
                "updated": False,
                "old": recheck_local,
                "new": recheck_local,
                "core_pin_ok": True,
                "core_pin_msg": pin_msg,
                "message": msg,
            }

        p_ff = _run_git(repo_dir, ["merge-base", "--is-ancestor", "HEAD", fetched_sha], timeout=5.0)
        if p_ff.returncode != 0:
            raise UpdateError(
                "git merge --ff-only refused (local branch %s diverged from %s; HEAD left unchanged)"
                % (recheck_local["git_sha"], fetched_sha[:7])
            )

        pin_msg = "core pin check bypassed"
        if verify_core_pin:
            ok_pre, bad_pre = _verify_commit_core_pin(repo_dir, fetched_sha, trusted_pins)
            if not ok_pre:
                raise UpdateError(
                    "REFUSED: fetched commit %s failed frozen core pin check (%s); HEAD left unchanged at %s. "
                    "If this is an intentional core-pin release (verify release notes / git diff HEAD..FETCH_HEAD -- tools/burn tools/fuseplan), "
                    "update manually with: git pull --ff-only"
                    % (fetched_sha[:7], "; ".join(bad_pre[:4]), recheck_local["git_sha"])
                )
            pin_msg = "core pin verified (%s)" % pin_tag

        recheck_guards()
        log_fn("Updating via `git merge --ff-only %s`..." % fetched_sha[:7])
        merge_completed = False
        try:
            p_merge = _run_git(repo_dir, ["merge", "--ff-only", fetched_sha], timeout=timeout)
            if p_merge.returncode != 0:
                err = redact_text((p_merge.stderr or p_merge.stdout or "git merge --ff-only failed").strip())
                p_chk = _run_git(repo_dir, ["rev-parse", "HEAD"], timeout=5.0)
                after_sha = p_chk.stdout.strip().lower() if p_chk.returncode == 0 else ""
                if not _SHA40_RE.fullmatch(after_sha):
                    raise UpdateError("git merge --ff-only failed (checkout state uncertain): %s" % err, checkout_uncertain=True)
                changed = after_sha != recheck_local["git_sha_full"]
                raise UpdateError(
                    "git merge --ff-only failed (%s): %s" % ("HEAD changed" if changed else "tree unchanged", err),
                    checkout_changed=changed,
                    checkout_uncertain=True,
                )
            merge_completed = True

            # Past this point, HEAD has advanced on disk - ANY failure here MUST mark checkout_changed=True!
            if verify_core_pin:
                ok_post, bad_post = _verify_disk_core_pin(repo_dir, trusted_pins)
                if not ok_post:
                    raise UpdateError(
                        "ERROR: post-merge disk verification failed frozen core pin check after HEAD advanced to %s (%s)"
                        % (fetched_sha[:7], "; ".join(bad_post[:4])),
                        checkout_changed=True,
                    )

            local_after = local_build_info(repo_dir)
            msg = "Updated CiMP: %s -> %s (%s). Restart `./cimp start` to use the new build." % (
                recheck_local["display"], local_after["display"], pin_msg,
            )
            log_fn(msg)
            return {
                "ok": True,
                "updated": True,
                "old": recheck_local,
                "new": local_after,
                "core_pin_ok": True,
                "core_pin_msg": pin_msg,
                "message": msg,
            }
        except UpdateError:
            raise
        except Exception as e:
            changed = merge_completed
            try:
                p_chk = _run_git(repo_dir, ["rev-parse", "HEAD"], timeout=5.0)
                after_sha = p_chk.stdout.strip().lower() if p_chk.returncode == 0 else ""
                if _SHA40_RE.fullmatch(after_sha) and after_sha != recheck_local["git_sha_full"]:
                    changed = True
            except Exception:
                pass
            raise UpdateError(
                "ERROR: update did not complete cleanly after merge started (%s): %s"
                % ("HEAD changed" if changed else "checkout state uncertain", redact_text(str(e))),
                checkout_changed=changed,
                checkout_uncertain=True,
            )


def format_header_badge(
    local_info: dict | None,
    update_info: dict | None = None,
    *,
    max_len: int = 44,
) -> tuple[str, bool]:
    """Format the compact top-right TUI build badge and whether an update highlight applies."""
    loc = local_info or {"version": APP_VERSION, "display": "v%s" % APP_VERSION, "short_display": "v%s" % APP_VERSION}
    upd_avail = bool(update_info and update_info.get("status") == "UPDATE_AVAILABLE")
    r_sha = (update_info or {}).get("remote_sha") or ""
    if upd_avail:
        cands = [
            "%s [UPD->%s]" % (loc.get("display", ""), r_sha) if r_sha else "%s [UPD]" % loc.get("display", ""),
            "%s [UPD->%s]" % (loc.get("short_display", ""), r_sha) if r_sha else "%s [UPD]" % loc.get("short_display", ""),
            "%s [UPD]" % loc.get("short_display", ""),
            "[UPD]",
        ]
    else:
        cands = [
            loc.get("display") or ("v%s" % APP_VERSION),
            loc.get("short_display") or ("v%s" % APP_VERSION),
            "v%s" % loc.get("version", APP_VERSION),
        ]
    for c in cands:
        if c and len(c) <= max_len:
            return c, upd_avail
    return cands[-1][:max(1, max_len)], upd_avail


def _build_version_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cimp version", description="Show CiMP version, build number, and optional update status.")
    ap.add_argument("--check", action="store_true", help="also check the git repo for a newer commit")
    ap.add_argument("--remote", default=DEFAULT_REMOTE_NAME, help="git remote name (default: origin)")
    ap.add_argument("--branch", default=DEFAULT_BRANCH, help="remote branch to check (default: main)")
    ap.add_argument("--remote-url", default=None, help="explicit remote repository URL")
    ap.add_argument("--json", action="store_true", help="output structured JSON")
    return ap


def _build_update_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="cimp update",
        description="Check if CiMP is on the latest repo build and optionally update via verified fast-forward.",
    )
    ap.add_argument("--check", action="store_true", help="check only; do not ask or pull")
    ap.add_argument("--yes", action="store_true", help="pull immediately when an update is available without prompting")
    ap.add_argument("--remote", default=DEFAULT_REMOTE_NAME, help="git remote name (default: origin)")
    ap.add_argument("--branch", default=DEFAULT_BRANCH, help="remote branch to check/pull (default: main)")
    ap.add_argument("--remote-url", default=None, help="explicit remote repository URL")
    ap.add_argument("--json", action="store_true", help="output structured JSON")
    return ap


def main_version(argv: list[str] | None = None, *, repo_dir: str | Path = REPO) -> int:
    a = _build_version_parser().parse_args(argv)
    loc = local_build_info(repo_dir)
    if a.check:
        chk = check_for_update(repo_dir, remote=a.remote, branch=a.branch, remote_url=a.remote_url, force=True)
        if a.json:
            print(json.dumps(chk, indent=2, sort_keys=True))
        else:
            print("CiMP %s" % loc["display"])
            print("status: %s (%s)" % (chk["status"], chk["message"]))
        return 0 if chk["status"] != "OFFLINE" else 1
    if a.json:
        print(json.dumps(loc, indent=2, sort_keys=True))
    else:
        print("CiMP %s" % loc["display"])
    return 0


def main_update(argv: list[str] | None = None, *, repo_dir: str | Path = REPO) -> int:
    a = _build_update_parser().parse_args(argv)
    chk = check_for_update(repo_dir, remote=a.remote, branch=a.branch, remote_url=a.remote_url, force=True)
    if a.check or chk["status"] != "UPDATE_AVAILABLE":
        if a.json:
            print(json.dumps(chk, indent=2, sort_keys=True))
        else:
            print("CiMP %s" % chk["local"]["display"])
            print("status: %s" % chk["status"])
            print(chk["message"])
        if chk["status"] == "OFFLINE":
            return 1
        return 0

    if not a.yes:
        if a.json or not sys.stdin.isatty():
            if a.json:
                print(json.dumps(chk, indent=2, sort_keys=True))
            else:
                print("CiMP %s -> %s (%s)" % (chk["local"]["display"], chk["remote_sha"], chk["branch"]))
                print("Run `./cimp update --yes` to pull via verified fast-forward.")
            return 0
        print("CiMP update available: %s -> %s (%s on %s)" % (
            chk["local"]["display"], chk["remote_sha"], chk["branch"], redact_url(chk["remote_url"]),
        ))
        try:
            ans = input("Update CiMP now via verified fast-forward (`git merge --ff-only`)? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nUpdate cancelled.")
            return 0
        if ans not in ("y", "yes"):
            print("Update skipped.")
            return 0

    try:
        res = apply_update(
            repo_dir,
            remote=a.remote,
            branch=a.branch,
            remote_url=a.remote_url,
            log_fn=(lambda _m: None) if a.json else print,
        )
    except Exception as e:
        err_clean = redact_text(str(e))
        changed = bool(getattr(e, "checkout_changed", False))
        uncertain = bool(getattr(e, "checkout_uncertain", False))
        if a.json:
            print(json.dumps({
                "ok": False,
                "error": err_clean,
                "checkout_changed": changed,
                "checkout_uncertain": uncertain,
                "check": chk,
            }, indent=2, sort_keys=True))
        else:
            print("ERROR: %s" % err_clean, file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main_update(sys.argv[1:]))
