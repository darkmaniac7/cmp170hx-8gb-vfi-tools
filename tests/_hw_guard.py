"""Shared runtime hardware/sysfs/lock/subprocess/libcuda/Landlock/seccomp guard for CiMP tests."""
from __future__ import annotations

import atexit
import contextlib
import ctypes
import errno
import os
import platform
import re
import shlex
import shutil
import stat
import struct
import sys
import tempfile
import threading

_GUARD_ACTIVE = False
_GUARD_INSTALLED = False
_LANDLOCK_ACTIVE = False
_LANDLOCK_ABI = 0
_SECCOMP_ACTIVE = False
_TOOL_STUB_DIR = ""
_REAL_TOOLS: dict[str, str | None] = {}
_VIOLATIONS: list[tuple[int, str]] = []
_UNITTEST_HOOKED = False
_EXPECT_BLOCK_DEPTH = 0
_TLS = threading.local()

_FORBIDDEN_EXACT = frozenset({
    "/dev/mem",
    "/dev/kmem",
    "/dev/port",
    "/dev/gpcprobe",
    "/run/lock/vfi-burn.lock",
    "/run/lock/vfi-pico.lock",
    "/var/lock/vfi-burn.lock",
    "/var/lock/vfi-pico.lock",
})

_FORBIDDEN_DIR_PREFIXES = (
    "/sys/bus/pci",
    "/proc/bus/pci",
    "/dev/profiles",
    "/dev/bench-state",
    "/var/lib/cimp",
    "/var/lib/cmpctl",
    "/var/lib/cmp-pcie-boot",
)

_FORBIDDEN_CHAR_PREFIXES = (
    "/sys/devices/pci",
    "/dev/nvidia",
    "/dev/ttyACM",
    "/dev/ttyUSB",
)

_BLOCKED_HW_TOOLS = frozenset({
    "setpci",
    "lspci",
    "nvflash",
    "nvflash64",
    "nvflashk",
    "nvflashk-k4",
    "nvflash_linux",
    "insmod",
    "rmmod",
    "modprobe",
    "kmod",
    "dmidecode",
})

_EXEC_WRAPPERS = frozenset({
    "env",
    "sudo",
    "timeout",
    "flock",
    "nice",
    "ionice",
    "nohup",
    "setsid",
    "stdbuf",
    "chrt",
    "taskset",
    "xargs",
    "strace",
    "unshare",
    "busybox",
    "systemd-run",
})

_SHELL_TOOLS_ALT = r"(?:setpci|lspci|nvflash|nvflash64|nvflashk|nvflashk-k4|nvflash_linux|insmod|rmmod|modprobe|kmod|dmidecode)"
_SHELL_HW_PATH_ALT = r"(?:/sys/bus/pci|/sys/devices/pci|/proc/bus/pci|/dev/nvidia|/dev/mem|/dev/gpcprobe|/dev/ttyACM|/dev/ttyUSB|/var/lib/cimp|/var/lib/cmpctl|/var/lib/cmp-pcie-boot|/run/lock/vfi-|/var/lock/vfi-)"

_SHELL_HW_RE = re.compile(
    r"""(?:^|[\s;|&(`$])['"]?(?:/[A-Za-z0-9_./-]+/)?""" + _SHELL_TOOLS_ALT + r"""['"]?(?:[\s;|&)`'"]|$)"""
    r"""|(?:[<>]\s*|\bof=|\btee\s+(?:-[a-zA-Z]+\s+)*)['"]?""" + _SHELL_HW_PATH_ALT
)

_SHELL_ABS_OR_REDIR_RE = re.compile(
    r"""(?:^|[\s;|&(`$])['"]?/[A-Za-z0-9_./-]+/""" + _SHELL_TOOLS_ALT + r"""['"]?(?:[\s;|&)`'"]|$)"""
    r"""|(?:[<>]\s*|\bof=|\btee\s+(?:-[a-zA-Z]+\s+)*)['"]?""" + _SHELL_HW_PATH_ALT
)

_LANDLOCK_DENY_LIB_PREFIXES = (
    "libcuda",
    "libnvidia-",
    "libnvcuvid",
    "libnvoptix",
    "libnvrtc",
    "libegl_nvidia",
    "libglx_nvidia",
    "nvidia",
)


def _allowed_temp_roots() -> tuple[str, ...]:
    roots: list[str] = []
    for cand in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        if cand:
            roots.append(os.path.normpath(os.path.realpath(cand)))
            roots.append(os.path.normpath(cand))
    extra = os.environ.get("CIMP_TEST_GUARD_TMP_ROOTS", "")
    for item in extra.split(os.pathsep):
        item = item.strip()
        if item:
            roots.append(os.path.normpath(os.path.realpath(item)))
            roots.append(os.path.normpath(item))
    seen: list[str] = []
    for r in roots:
        if r and r != "/" and r not in seen:
            seen.append(r)
    return tuple(seen)


def _is_allowed_temp_path(path: str) -> bool:
    if not path:
        return False
    norm = _collapse_norm(path)
    real = _safe_realpath(norm)
    for root in _allowed_temp_roots():
        for cand in (norm, real):
            if cand == root or cand.startswith(root + "/"):
                return True
    return False


def _collapse_norm(p: str) -> str:
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    return os.path.normpath(p)


def _safe_realpath(p: str) -> str:
    try:
        r = os.path.realpath(p)
        if r.startswith("//"):
            r = "/" + r.lstrip("/")
        return r
    except Exception:
        return p


def _resolve_path_arg(raw, dir_fd=None, *, follow_last: bool = True) -> tuple[str, str] | None:
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw >= 0:
            try:
                resolved = os.readlink(f"/proc/self/fd/{raw}")
                norm = _collapse_norm(resolved)
                return norm, _safe_realpath(norm)
            except OSError:
                return None
        return None
    if not isinstance(raw, (str, bytes, os.PathLike)):
        return None
    try:
        p = os.fsdecode(raw)
    except Exception:
        return None
    if not p:
        return None
    if p.startswith("/"):
        norm = _collapse_norm(p)
    else:
        base = ""
        if isinstance(dir_fd, int) and dir_fd >= 0:
            try:
                base = os.readlink(f"/proc/self/fd/{dir_fd}")
            except OSError:
                base = ""
        if not base:
            try:
                base = os.getcwd()
            except OSError:
                return None
        norm = _collapse_norm(os.path.join(base, p))
    if follow_last:
        real = _safe_realpath(norm)
    else:
        parent, leaf = os.path.split(norm)
        real = _collapse_norm(os.path.join(_safe_realpath(parent or "/"), leaf)) if leaf else _safe_realpath(norm)
    return norm, real


def _is_forbidden_path(norm: str, real: str) -> str | None:
    for cand in (norm, real):
        if cand in _FORBIDDEN_EXACT:
            return cand
        for pfx in _FORBIDDEN_DIR_PREFIXES:
            if cand == pfx or cand.startswith(pfx + "/"):
                return cand
        for pfx in _FORBIDDEN_CHAR_PREFIXES:
            if cand.startswith(pfx):
                return cand
    return None


def _record_and_raise(event: str, detail: str) -> None:
    exc = PermissionError(f"TEST GUARD: blocked {detail}")
    if _EXPECT_BLOCK_DEPTH <= 0:
        _VIOLATIONS.append((id(exc), f"{event}: {detail}"))
    raise exc


def _acknowledge_asserted_guard_exc(exc_val) -> None:
    if not isinstance(exc_val, PermissionError):
        return
    eid = id(exc_val)
    for i in range(len(_VIOLATIONS) - 1, -1, -1):
        if _VIOLATIONS[i][0] == eid:
            _VIOLATIONS.pop(i)
            return


def _hook_unittest_assert_raises() -> None:
    """Acknowledge a TEST GUARD PermissionError ONLY when directly asserted via assertRaises(PermissionError)."""
    global _UNITTEST_HOOKED
    if _UNITTEST_HOOKED:
        return
    import unittest.case as _uc
    _orig_exit = _uc._AssertRaisesContext.__exit__

    def _wrapped_exit(self, exc_type, exc_value, tb):
        if exc_value is not None and self.expected is PermissionError and isinstance(exc_value, PermissionError):
            _acknowledge_asserted_guard_exc(exc_value)
        return _orig_exit(self, exc_type, exc_value, tb)

    _uc._AssertRaisesContext.__exit__ = _wrapped_exit
    _UNITTEST_HOOKED = True


def _check_path(event: str, raw, dir_fd=None, *, follow_last: bool = True) -> None:
    res = _resolve_path_arg(raw, dir_fd=dir_fd, follow_last=follow_last)
    if res is None:
        return
    norm, real = res
    hit = _is_forbidden_path(norm, real)
    if hit is not None:
        _record_and_raise(event, f"real host/hardware path ({event}): {hit}")


def _resolve_exec_path(exe: str, cwd, env, *, use_parent_path: bool = False) -> str | None:
    if not exe:
        return None
    if "/" in exe:
        if os.path.isabs(exe):
            return _safe_realpath(_collapse_norm(exe))
        base = ""
        if isinstance(cwd, (str, bytes, os.PathLike)):
            try:
                base = os.fsdecode(cwd)
            except Exception:
                base = ""
        if not base:
            try:
                base = os.getcwd()
            except OSError:
                base = ""
        return _safe_realpath(_collapse_norm(os.path.join(base, exe))) if base else exe
    eff_path = None
    if (not use_parent_path) and isinstance(env, dict):
        for k, v in env.items():
            try:
                ks = os.fsdecode(k) if isinstance(k, (str, bytes)) else str(k)
            except Exception:
                continue
            if ks == "PATH":
                try:
                    eff_path = os.fsdecode(v) if isinstance(v, (str, bytes)) else str(v)
                except Exception:
                    eff_path = None
                break
    if eff_path is None:
        eff_path = os.environ.get("PATH", "")
    found = shutil.which(exe, path=eff_path)
    return _safe_realpath(found) if found else None


def _unwrap_exec_wrapper(bn: str, argv_list: list[str]) -> tuple[str, list[str]] | None:
    """Extract the wrapped command from env/sudo/timeout/flock/nice/taskset/xargs/strace/unshare/busybox/systemd-run."""
    i = 1
    n = len(argv_list)
    if bn == "env":
        while i < n:
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-S", "--split-string"):
                if i + 1 < n:
                    try:
                        parts = shlex.split(argv_list[i + 1])
                    except ValueError:
                        parts = argv_list[i + 1].split()
                    j = 0
                    while j < len(parts) and ("=" in parts[j] and not parts[j].startswith("/")):
                        j += 1
                    rest = parts[j:] + argv_list[i + 2:]
                    return (rest[0], rest) if rest else None
                return None
            if tok.startswith("--split-string="):
                raw_s = tok.split("=", 1)[1]
                try:
                    parts = shlex.split(raw_s)
                except ValueError:
                    parts = raw_s.split()
                j = 0
                while j < len(parts) and ("=" in parts[j] and not parts[j].startswith("/")):
                    j += 1
                rest = parts[j:] + argv_list[i + 1:]
                return (rest[0], rest) if rest else None
            if tok in ("-u", "--unset", "-C", "--chdir"):
                i += 2
                continue
            if tok.startswith("-") or ("=" in tok and not tok.startswith("/")):
                i += 1
                continue
            break
    elif bn == "timeout":
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            i += 2 if tok in ("-k", "-s", "--kill-after", "--signal") else 1
        if i < n:
            i += 1  # skip DURATION
    elif bn == "flock":
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            i += 2 if tok in ("-w", "--timeout", "-E", "--conflict-exit-code") else 1
        if i < n:
            i += 1  # skip LOCKFILE
        if i < n and argv_list[i] == "-c":
            return ("sh", ["sh", "-c", argv_list[i + 1]]) if (i + 1 < n) else None
    elif bn == "nice":
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            i += 2 if tok in ("-n", "--adjustment") else 1
    elif bn == "taskset":
        saw_cpu_list = False
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-c", "--cpu-list"):
                saw_cpu_list = True
                i += 2
                continue
            if tok.startswith("--cpu-list="):
                saw_cpu_list = True
                i += 1
                continue
            if tok in ("-p", "--pid"):
                i += 2
                continue
            i += 1
        if (not saw_cpu_list) and i < n and not argv_list[i].startswith("/"):
            i += 1  # skip positional CPU mask
    elif bn in ("ionice", "chrt", "stdbuf"):
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            i += 2 if tok in ("-n", "-c", "-p", "-i", "-o", "-e") else 1
        if bn == "chrt" and i < n and not argv_list[i].startswith("/"):
            i += 1
    elif bn == "sudo":
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            i += 2 if tok in ("-u", "--user", "-g", "--group", "-C", "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user") else 1
    elif bn in ("xargs", "strace", "unshare", "systemd-run"):
        val_opts = {
            "xargs": ("-I", "-L", "-n", "-P", "-d", "-E", "-s", "-a", "--arg-file", "--delimiter", "--max-args", "--max-procs"),
            "strace": ("-e", "-o", "-p", "-s", "-S", "-u", "-P", "-I", "-E", "--output", "--trace"),
            "unshare": ("-S", "-G", "-R", "-w", "--map-user", "--map-group", "--root", "--wd", "--propagation"),
            "systemd-run": ("-p", "-E", "-G", "-u", "--unit", "--property", "--setenv", "--uid", "--gid", "--slice", "--working-directory"),
        }[bn]
        while i < n and argv_list[i].startswith("-"):
            tok = argv_list[i]
            if tok == "--":
                i += 1
                break
            i += 2 if tok in val_opts else 1
    elif bn == "busybox":
        while i < n and argv_list[i].startswith("-"):
            i += 1
    else:
        while i < n and argv_list[i].startswith("-"):
            i += 1
    if i < n:
        return (argv_list[i], argv_list[i:])
    return None


def _check_exec(event: str, exe_raw, argv, cwd=None, env=None, _depth: int = 0) -> None:
    if _depth > 6:
        return
    cand_raw = exe_raw
    if not cand_raw and isinstance(argv, (list, tuple)) and argv:
        cand_raw = argv[0]
    if not isinstance(cand_raw, (str, bytes, os.PathLike)):
        return
    try:
        exe = os.fsdecode(cand_raw)
    except Exception:
        return
    bn = os.path.basename(exe)
    use_parent_path = event in ("os.posix_spawn", "os.posix_spawnp")
    resolved = _resolve_exec_path(exe, cwd, env, use_parent_path=use_parent_path)
    resolved_bn = os.path.basename(resolved) if resolved else ""
    if bn in _BLOCKED_HW_TOOLS or resolved_bn in _BLOCKED_HW_TOOLS:
        if resolved is None:
            if "/" in exe and not _is_allowed_temp_path(exe):
                _record_and_raise(event, f"host hardware tool exec ({exe})")
            return
        if not _is_allowed_temp_path(resolved):
            _record_and_raise(event, f"host hardware tool exec ({bn} -> {resolved})")
        return
    if bn in _EXEC_WRAPPERS and isinstance(argv, (list, tuple)) and len(argv) >= 2:
        try:
            argv_s = [os.fsdecode(x) if isinstance(x, (str, bytes, os.PathLike)) else "" for x in argv]
        except Exception:
            argv_s = []
        if argv_s:
            unwrapped = _unwrap_exec_wrapper(bn, argv_s)
            if unwrapped is not None:
                _check_exec(event, unwrapped[0], unwrapped[1], cwd=cwd, env=env, _depth=_depth + 1)
                return
    # Also guard inline shell invocations (sh -c / bash -ec / dash -lc / zsh -c) calling hardware tools or touching sysfs/dev.
    if bn in ("sh", "bash", "dash", "zsh") and isinstance(argv, (list, tuple)) and len(argv) >= 3:
        try:
            argv_s = [os.fsdecode(x) if isinstance(x, (str, bytes, os.PathLike)) else "" for x in argv]
        except Exception:
            return
        cmd_str = ""
        for idx in range(1, len(argv_s) - 1):
            tok = argv_s[idx]
            if tok == "--":
                break
            if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
                cmd_str = argv_s[idx + 1]
                break
        if cmd_str and _SHELL_HW_RE.search(cmd_str):
            abs_or_redir = bool(_SHELL_ABS_OR_REDIR_RE.search(cmd_str))
            eff_path = ""
            if isinstance(env, dict):
                for k, v in env.items():
                    try:
                        if (os.fsdecode(k) if isinstance(k, (str, bytes)) else str(k)) == "PATH":
                            eff_path = os.fsdecode(v) if isinstance(v, (str, bytes)) else str(v)
                            break
                    except Exception:
                        pass
            if not eff_path:
                eff_path = os.environ.get("PATH", "")
            # The session tool-stub dir is always first on PATH and never holds hardware tools: skip it.
            first_dir = _path_without_stub_dirs(eff_path)[0].split(os.pathsep)[0] if eff_path else ""
            if abs_or_redir or not _is_allowed_temp_path(first_dir):
                _record_and_raise(event, f"shell hardware tool exec ({bn} -c {cmd_str[:80]!r})")


def _check_dlopen(raw) -> None:
    if not isinstance(raw, (str, bytes)):
        return
    try:
        p = os.fsdecode(raw)
    except Exception:
        return
    bn = os.path.basename(p).lower()
    if not any(bn.startswith(pref) for pref in _LANDLOCK_DENY_LIB_PREFIXES):
        return
    if "/" in p:
        res = _resolve_path_arg(p)
        if res is None or not _is_allowed_temp_path(res[1]):
            _record_and_raise("ctypes.dlopen", f"host GPU library dlopen: {p}")
        return
    # Bare soname (e.g. "libcuda.so.1"): allow ONLY if LD_LIBRARY_PATH resolves it inside an allowed temp dir.
    ld_path = os.environ.get("LD_LIBRARY_PATH", "")
    for d in ld_path.split(os.pathsep):
        d = d.strip()
        if not d:
            continue
        cand = os.path.join(d, p)
        if os.path.exists(cand):
            if _is_allowed_temp_path(cand):
                return
            _record_and_raise("ctypes.dlopen", f"host GPU library soname dlopen ({p} -> {cand})")
    _record_and_raise("ctypes.dlopen", f"host GPU library soname dlopen: {p}")


def _hw_audit_hook(event: str, args) -> None:
    if not _GUARD_ACTIVE or getattr(_TLS, "in_hook", False):
        return
    _TLS.in_hook = True
    try:
        if event == "open":
            if args:
                _check_path(event, args[0])
        elif event in ("os.listdir", "os.scandir", "os.chdir", "os.truncate", "shutil.rmtree", "os.setxattr"):
            if args:
                _check_path(event, args[0])
        elif event in ("os.mkdir", "os.chmod", "os.chown", "os.utime", "os.mkfifo"):
            if args:
                if event in ("os.chown", "os.utime"):
                    dfd = args[3] if len(args) > 3 else None
                else:
                    dfd = args[2] if len(args) > 2 else None
                if not isinstance(dfd, int):
                    dfd = None
                _check_path(event, args[0], dir_fd=dfd)
        elif event == "os.mknod":
            if args:
                mode = args[1] if len(args) > 1 and isinstance(args[1], int) else 0
                if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
                    _record_and_raise(event, f"device node creation (os.mknod mode={oct(mode)}): {args[0]!r}")
                dfd = args[3] if len(args) > 3 and isinstance(args[3], int) else None
                _check_path(event, args[0], dir_fd=dfd)
        elif event in ("os.remove", "os.rmdir"):
            if args:
                dfd = args[1] if len(args) > 1 else None
                _check_path(event, args[0], dir_fd=dfd, follow_last=False)
        elif event in ("os.rename", "os.link"):
            if len(args) >= 2:
                sdfd = args[2] if len(args) > 2 else None
                ddfd = args[3] if len(args) > 3 else None
                _check_path(event, args[0], dir_fd=sdfd)
                _check_path(event, args[1], dir_fd=ddfd)
        elif event == "os.symlink":
            if len(args) >= 2:
                dfd = args[2] if len(args) > 2 else None
                _check_path(event, args[1], dir_fd=dfd, follow_last=False)
        elif event == "subprocess.Popen":
            if len(args) >= 2:
                _check_exec(event, args[0], args[1], cwd=args[2] if len(args) > 2 else None, env=args[3] if len(args) > 3 else None)
        elif event in ("os.exec", "os.posix_spawn", "os.posix_spawnp"):
            if len(args) >= 2:
                _check_exec(event, args[0], args[1], env=args[2] if len(args) > 2 else None)
        elif event == "os.spawn":
            if len(args) >= 3:
                _check_exec(event, args[1], args[2], env=args[3] if len(args) > 3 else None)
        elif event == "os.system":
            if args and isinstance(args[0], (str, bytes)):
                try:
                    cmd_s = os.fsdecode(args[0])
                except Exception:
                    cmd_s = ""
                if cmd_s and _SHELL_HW_RE.search(cmd_s):
                    _record_and_raise(event, f"os.system hardware tool exec: {cmd_s[:80]!r}")
        elif event == "ctypes.dlopen":
            if args:
                _check_dlopen(args[0])
    finally:
        _TLS.in_hook = False


def install() -> None:
    global _GUARD_INSTALLED
    _hook_unittest_assert_raises()
    if not _GUARD_INSTALLED:
        sys.addaudithook(_hw_audit_hook)
        _GUARD_INSTALLED = True


def enable() -> bool:
    global _GUARD_ACTIVE
    install()
    prev = _GUARD_ACTIVE
    _GUARD_ACTIVE = True
    return prev


def set_active(flag: bool) -> bool:
    global _GUARD_ACTIVE
    prev = _GUARD_ACTIVE
    _GUARD_ACTIVE = bool(flag)
    return prev


def is_active() -> bool:
    return bool(_GUARD_ACTIVE)


def landlock_active() -> bool:
    return bool(_LANDLOCK_ACTIVE)


def seccomp_active() -> bool:
    return bool(_SECCOMP_ACTIVE)


def _is_safe_rw_landlock_dir(path: str, *, repo_root: str | None = None) -> bool:
    if not path:
        return False
    rp = os.path.realpath(path)
    eff_repo = os.path.realpath(repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if eff_repo and (rp == eff_repo or rp.startswith(eff_repo + "/")):
        return False
    if not os.path.isdir(rp):
        return False
    unsafe = (
        "/", "/sys", "/proc", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
        "/var", "/var/lib", "/run", "/run/lock", "/var/lock", "/root", "/home",
    )
    if rp in unsafe:
        return False
    for bad in (
        "/sys/", "/proc/", "/dev/profiles", "/dev/bench-state",
        "/var/lib/cimp", "/var/lib/cmpctl", "/var/lib/cmp-pcie-boot", "/run/lock",
    ):
        if rp == bad or rp.startswith(bad + "/"):
            return False
    if rp.endswith("/.config/cimp") or "/.config/cimp/" in rp:
        return False
    return True


def _install_seccomp_hw_filter(libc) -> bool:
    """Install an irreversible seccomp-BPF filter denying module load/unload, mknod, and iopl/ioperm with EPERM.
    Requires PR_SET_NO_NEW_PRIVS=1 (already set before Landlock). Inherited across execve and python3 -I."""
    global _SECCOMP_ACTIVE
    if _SECCOMP_ACTIVE:
        return True
    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        audit_arch = 0xC000003E  # AUDIT_ARCH_X86_64
        uncond_deny = (
            172,  # iopl
            173,  # ioperm
            175,  # init_module
            176,  # delete_module
            313,  # finit_module
        )
        nr_mknod = 133
        nr_mknodat = 259
    elif mach in ("aarch64", "arm64"):
        audit_arch = 0xC00000B7  # AUDIT_ARCH_AARCH64
        uncond_deny = (
            105,  # init_module
            106,  # delete_module
            273,  # finit_module
        )
        nr_mknod = None
        nr_mknodat = 33
    else:
        return False

    BPF_LD_W_ABS = 0x20
    BPF_ALU_AND_K = 0x54
    BPF_JMP_JEQ_K = 0x15
    BPF_RET_K = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO_EPERM = 0x00050000 | (errno.EPERM & 0xFFFF)
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2

    # Build classic BPF program using symbolic labels so jumps are exact:
    # Unconditionally deny module load/unload and iopl/ioperm; for mknod/mknodat deny ONLY S_IFCHR/S_IFBLK
    # (so legitimate os.mkfifo using mknodat(..., S_IFIFO, 0) in temp dirs remains allowed).
    asm: list[tuple] = []
    labels: dict[str, int] = {}

    def _emit(op: int, jt, jf, val: int) -> None:
        asm.append((op, jt, jf, val))

    def _label(name: str) -> None:
        labels[name] = len(asm)

    _emit(BPF_LD_W_ABS, 0, 0, 4)
    _emit(BPF_JMP_JEQ_K, 0, "ALLOW", audit_arch)
    _emit(BPF_LD_W_ABS, 0, 0, 0)
    for nr in uncond_deny:
        _emit(BPF_JMP_JEQ_K, "DENY", 0, nr)
    if nr_mknod is not None:
        _emit(BPF_JMP_JEQ_K, "CHK_MKNOD", 0, nr_mknod)
    _emit(BPF_JMP_JEQ_K, "CHK_MKNODAT", 0, nr_mknodat)
    _emit(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)

    if nr_mknod is not None:
        _label("CHK_MKNOD")
        _emit(BPF_LD_W_ABS, 0, 0, 24)  # args[1] low32 = mode
        _emit(BPF_ALU_AND_K, 0, 0, 0o170000)
        _emit(BPF_JMP_JEQ_K, "DENY", 0, 0o020000)  # S_IFCHR
        _emit(BPF_JMP_JEQ_K, "DENY", 0, 0o060000)  # S_IFBLK
        _emit(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)

    _label("CHK_MKNODAT")
    _emit(BPF_LD_W_ABS, 0, 0, 32)  # args[2] low32 = mode
    _emit(BPF_ALU_AND_K, 0, 0, 0o170000)
    _emit(BPF_JMP_JEQ_K, "DENY", 0, 0o020000)  # S_IFCHR
    _emit(BPF_JMP_JEQ_K, "DENY", 0, 0o060000)  # S_IFBLK

    _label("ALLOW")
    _emit(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)
    _label("DENY")
    _emit(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM)

    insns: list[tuple[int, int, int, int]] = []
    for i, (op, jt, jf, val) in enumerate(asm):
        jt_i = (labels[jt] - (i + 1)) if isinstance(jt, str) else jt
        jf_i = (labels[jf] - (i + 1)) if isinstance(jf, str) else jf
        insns.append((op, jt_i, jf_i, val))

    buf = b"".join(struct.pack("HBBI", code, jt, jf, val) for code, jt, jf, val in insns)
    arr = ctypes.create_string_buffer(buf)

    class _SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    prog = _SockFprog(len=len(insns), filter=ctypes.cast(arr, ctypes.c_void_p))
    ctypes.set_errno(0)
    rc = int(libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0))
    if rc != 0:
        err = ctypes.get_errno()
        raise RuntimeError(f"prctl(PR_SET_SECCOMP) failed (errno={err})")
    _SECCOMP_ACTIVE = True
    return True


def enable_landlock(repo_root: str | None = None, extra_rw: list[str] | None = None) -> bool:
    """Enforce an irreversible Linux Landlock + seccomp hardware sandbox inherited by ALL children (including python3 -I/-E/-S).
    Fails closed (raises RuntimeError) on Linux unless CIMP_ALLOW_NO_LANDLOCK=1 is explicitly set."""
    global _LANDLOCK_ACTIVE, _LANDLOCK_ABI
    if _LANDLOCK_ACTIVE:
        return True
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("CIMP_ALLOW_NO_LANDLOCK") == "1":
        return False

    prev_in_hook = getattr(_TLS, "in_hook", False)
    _TLS.in_hook = True
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        SYS_CREATE = 444
        SYS_ADD_RULE = 445
        SYS_RESTRICT = 446
        PR_SET_NO_NEW_PRIVS = 38
        RULE_PATH_BENEATH = 1
        CREATE_VERSION_FLAG = 1

        ctypes.set_errno(0)
        abi = int(libc.syscall(SYS_CREATE, None, 0, CREATE_VERSION_FLAG))
        if abi < 1:
            err = ctypes.get_errno()
            raise RuntimeError(
                f"TEST GUARD: Landlock ABI unavailable (abi={abi}, errno={err}); "
                "refusing unsandboxed test run (set CIMP_ALLOW_NO_LANDLOCK=1 only in an isolated container)"
            )

        FS_EXECUTE = 1 << 0
        FS_WRITE_FILE = 1 << 1
        FS_READ_FILE = 1 << 2
        FS_READ_DIR = 1 << 3
        FS_REMOVE_DIR = 1 << 4
        FS_REMOVE_FILE = 1 << 5
        FS_MAKE_CHAR = 1 << 6
        FS_MAKE_DIR = 1 << 7
        FS_MAKE_REG = 1 << 8
        FS_MAKE_SOCK = 1 << 9
        FS_MAKE_FIFO = 1 << 10
        FS_MAKE_BLOCK = 1 << 11
        FS_MAKE_SYM = 1 << 12
        FS_REFER = 1 << 13
        FS_TRUNCATE = 1 << 14

        handled = (
            FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_READ_DIR
            | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_CHAR | FS_MAKE_DIR
            | FS_MAKE_REG | FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_BLOCK | FS_MAKE_SYM
        )
        if abi >= 2:
            handled |= FS_REFER
        if abi >= 3:
            handled |= FS_TRUNCATE

        FS_FILE_ONLY = (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | (FS_TRUNCATE if abi >= 3 else 0)) & handled
        FS_RO = (FS_READ_FILE | FS_READ_DIR) & handled
        FS_RO_EXEC = (FS_READ_FILE | FS_READ_DIR | FS_EXECUTE) & handled
        # Never grant MAKE_CHAR or MAKE_BLOCK anywhere (blocks device-node creation even in /tmp).
        FS_RW = handled & ~(FS_MAKE_CHAR | FS_MAKE_BLOCK)

        class _RulesetAttr(ctypes.Structure):
            _fields_ = [("handled_access_fs", ctypes.c_uint64)]

        class _PathBeneathAttr(ctypes.Structure):
            _pack_ = 1
            _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

        attr = _RulesetAttr(handled_access_fs=handled)
        ctypes.set_errno(0)
        rs_fd = int(libc.syscall(SYS_CREATE, ctypes.byref(attr), ctypes.sizeof(attr), 0))
        if rs_fd < 0:
            err = ctypes.get_errno()
            raise RuntimeError(f"TEST GUARD: landlock_create_ruleset failed (errno={err})")

        O_PATH = getattr(os, "O_PATH", 0x200000)

        def _add_path(path_s: str, access: int, *, required: bool = False) -> None:
            try:
                fd = os.open(path_s, O_PATH | os.O_CLOEXEC)
            except OSError as exc:
                if required:
                    raise RuntimeError(f"TEST GUARD: failed to open required Landlock path {path_s}: {exc}") from exc
                return
            try:
                st = os.fstat(fd)
                eff = access if stat.S_ISDIR(st.st_mode) else (access & FS_FILE_ONLY)
                if not eff:
                    return
                pa = _PathBeneathAttr(allowed_access=eff, parent_fd=fd)
                ctypes.set_errno(0)
                rc_add = int(libc.syscall(SYS_ADD_RULE, rs_fd, RULE_PATH_BENEATH, ctypes.byref(pa), 0))
                if rc_add != 0:
                    err = ctypes.get_errno()
                    if required or err == errno.EINVAL:
                        raise RuntimeError(
                            f"TEST GUARD: landlock_add_rule({path_s}, 0x{eff:x}) failed (errno={err})"
                        )
            finally:
                os.close(fd)

        def _is_denied_entry(entry_name: str, entry_path: str, deny_exact: frozenset[str], deny_prefixes: tuple[str, ...]) -> bool:
            name_lo = entry_name.lower()
            if entry_name in deny_exact or any(name_lo.startswith(pref) for pref in deny_prefixes):
                return True
            # Also resolve symlink targets (e.g., /usr/sbin/modprobe -> /usr/bin/kmod, or libcuda aliases).
            try:
                target_bn = os.path.basename(os.path.realpath(entry_path))
                target_lo = target_bn.lower()
                if target_bn in deny_exact or any(target_lo.startswith(pref) for pref in deny_prefixes):
                    return True
            except OSError:
                pass
            return False

        def _add_dir_filtered(dir_s: str, *, deny_exact: frozenset[str] = frozenset(), deny_prefixes: tuple[str, ...] = ()) -> None:
            if not os.path.isdir(dir_s):
                return
            _add_path(dir_s, FS_READ_DIR)
            try:
                it = os.scandir(dir_s)
            except OSError:
                return
            with it:
                for entry in it:
                    if _is_denied_entry(entry.name, entry.path, deny_exact, deny_prefixes):
                        continue
                    _add_path(entry.path, FS_RO_EXEC)

        def _add_lib_tree(lib_dir: str) -> None:
            if not os.path.isdir(lib_dir):
                return
            _add_path(lib_dir, FS_READ_DIR)
            try:
                it = os.scandir(lib_dir)
            except OSError:
                return
            with it:
                for entry in it:
                    if _is_denied_entry(entry.name, entry.path, frozenset(), _LANDLOCK_DENY_LIB_PREFIXES):
                        continue
                    if entry.is_dir(follow_symlinks=False) and (
                        entry.name.endswith("-linux-gnu") or entry.name in ("x86_64-linux-gnu", "aarch64-linux-gnu")
                    ):
                        _add_dir_filtered(entry.path, deny_prefixes=_LANDLOCK_DENY_LIB_PREFIXES)
                    else:
                        _add_path(entry.path, FS_RO_EXEC)

        try:
            # 1. Writable scratch/temp dirs only (never /sys, /dev/nvidia*, /var/lib/cimp, /run/lock, ~/.config/cimp)
            rw_cands: list[str] = ["/tmp", "/var/tmp", "/dev/shm", "/dev/pts", tempfile.gettempdir()]
            for env_k in ("TMPDIR", "PYTEST_TMPDIR"):
                ev = os.environ.get(env_k, "").strip()
                if ev:
                    rw_cands.append(ev)
            if extra_rw:
                rw_cands.extend(str(p) for p in extra_rw if p)
            seen_rw: set[str] = set()
            for cand in rw_cands:
                if _is_safe_rw_landlock_dir(cand, repo_root=repo_root):
                    rp = os.path.realpath(cand)
                    if rp not in seen_rw:
                        seen_rw.add(rp)
                        _add_path(rp, FS_RW, required=(rp == os.path.realpath("/tmp")))

            # 2. Safe char devices (omits /dev/nvidia*, /dev/gpcprobe, /dev/mem, /dev/ttyACM*, /dev/ttyUSB*, /dev/profiles)
            for dev_p in ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/full", "/dev/tty", "/dev/ptmx"):
                if os.path.exists(dev_p):
                    _add_path(dev_p, (FS_READ_FILE | FS_WRITE_FILE) & FS_FILE_ONLY)

            # 3. Read-only system metadata (/etc for ld.so/passwd/machine-id, /proc RO so child /proc/self works while blocking /proc/bus/pci writes)
            _add_path("/etc", FS_RO, required=True)
            _add_path("/proc", FS_RO, required=True)

            # 4. Repository root (read-only + exec), plus external gitdir/commondir RO if repo_root is a git worktree
            eff_repo = repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if eff_repo and os.path.isdir(eff_repo):
                repo_rp = os.path.realpath(eff_repo)
                _add_path(repo_rp, FS_RO_EXEC, required=True)
                dot_git = os.path.join(repo_rp, ".git")
                if os.path.isfile(dot_git):
                    try:
                        with open(dot_git, "r", encoding="utf-8") as gfh:
                            line0 = gfh.readline().strip()
                        if line0.startswith("gitdir:"):
                            gd_raw = line0.split(":", 1)[1].strip()
                            gd_abs = os.path.realpath(gd_raw if os.path.isabs(gd_raw) else os.path.join(repo_rp, gd_raw))
                            if os.path.isdir(gd_abs):
                                _add_path(gd_abs, FS_RO)
                                cd_file = os.path.join(gd_abs, "commondir")
                                if os.path.isfile(cd_file):
                                    with open(cd_file, "r", encoding="utf-8") as cfh:
                                        cd_raw = cfh.readline().strip()
                                    if cd_raw:
                                        cd_abs = os.path.realpath(cd_raw if os.path.isabs(cd_raw) else os.path.join(gd_abs, cd_raw))
                                        if os.path.isdir(cd_abs):
                                            _add_path(cd_abs, FS_RO)
                    except OSError:
                        pass

            # 5. Selective /usr (omitting blocked HW tools including resolved kmod symlinks and host libcuda/libnvidia-ml)
            if os.path.isdir("/usr"):
                _add_path("/usr", FS_READ_DIR, required=True)
                with os.scandir("/usr") as it_u:
                    for entry in it_u:
                        if entry.name in ("bin", "sbin"):
                            _add_dir_filtered(entry.path, deny_exact=_BLOCKED_HW_TOOLS)
                        elif entry.name in ("lib", "lib64", "lib32"):
                            _add_lib_tree(entry.path)
                        elif entry.name == "local" and entry.is_dir(follow_symlinks=False):
                            _add_path(entry.path, FS_READ_DIR)
                            with os.scandir(entry.path) as it_l:
                                for le in it_l:
                                    if le.name.lower().startswith("cuda"):
                                        continue
                                    if le.name in ("bin", "sbin"):
                                        _add_dir_filtered(le.path, deny_exact=_BLOCKED_HW_TOOLS)
                                    elif le.name in ("lib", "lib64"):
                                        _add_lib_tree(le.path)
                                    else:
                                        _add_path(le.path, FS_RO_EXEC)
                        else:
                            _add_path(entry.path, FS_RO_EXEC)

            # Non-merged /bin, /sbin, /lib, /lib64 on older distros (skip symlinks into /usr)
            for top_b in ("/bin", "/sbin"):
                if os.path.isdir(top_b) and not os.path.islink(top_b):
                    _add_dir_filtered(top_b, deny_exact=_BLOCKED_HW_TOOLS)
            for top_l in ("/lib", "/lib64"):
                if os.path.isdir(top_l) and not os.path.islink(top_l):
                    _add_lib_tree(top_l)

            # Python interpreter prefix, site-packages, and optional GA100VFI_HOST outside /usr
            extra_ro_roots: set[str] = set()
            ro_cands = [sys.prefix, sys.base_prefix, sys.exec_prefix, *sys.path]
            ga_host = os.environ.get("GA100VFI_HOST", "").strip()
            if ga_host:
                ro_cands.append(ga_host)
            for cand in ro_cands:
                if not cand:
                    continue
                rp = os.path.realpath(cand)
                if not os.path.isdir(rp):
                    continue
                if rp == "/" or rp.startswith(("/usr/", "/tmp/", "/sys", "/proc", "/dev", "/var/lib", "/run")):
                    continue
                if rp in ("/usr", "/tmp", "/root", "/home"):
                    continue
                if rp.endswith("/.config/cimp") or "/.config/cimp/" in rp:
                    continue
                extra_ro_roots.add(rp)
            for rp in sorted(extra_ro_roots):
                _add_path(rp, FS_RO_EXEC)

            ctypes.set_errno(0)
            if int(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != 0:
                err = ctypes.get_errno()
                raise RuntimeError(f"TEST GUARD: prctl(PR_SET_NO_NEW_PRIVS) failed (errno={err})")
            _install_seccomp_hw_filter(libc)
            ctypes.set_errno(0)
            if int(libc.syscall(SYS_RESTRICT, rs_fd, 0)) != 0:
                err = ctypes.get_errno()
                raise RuntimeError(f"TEST GUARD: landlock_restrict_self failed (errno={err})")
            _LANDLOCK_ACTIVE = True
            _LANDLOCK_ABI = abi
            return True
        finally:
            os.close(rs_fd)
    finally:
        _TLS.in_hook = prev_in_hook


# Host network and GPU tools that tests must never run for real. A stub first on PATH fails the way an unreachable
# bench or a driverless host does, so the code under test keeps exercising its failure handling. A test that needs a
# real offline invocation (for example `ssh -G` to parse a generated ssh_config) asks real_tool_path() for it.
_STUB_PREFIX = "cimp-tool-stubs-"
_STUBBED_TOOLS = {
    "ssh": (255, "ssh: connect to host: Network is unreachable (test stub, no network in tests)"),
    "scp": (1, "scp: test stub, no network in tests"),
    "sftp": (1, "sftp: test stub, no network in tests"),
    "sshpass": (1, "sshpass: test stub, no network in tests"),
    "rsync": (12, "rsync: test stub, no network in tests"),
    "ipmitool": (1, "Error: Unable to establish IPMI v2 / RMCP+ session (test stub, no network in tests)"),
    "nvidia-smi": (9, "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver. (test stub)"),
}


def _path_without_stub_dirs(path_value: str) -> tuple[str, str]:
    entries = [e for e in path_value.split(os.pathsep) if e]
    inherited = ""
    for e in entries:
        if os.path.basename(e.rstrip(os.sep)).startswith(_STUB_PREFIX) and os.path.isfile(os.path.join(e, "ssh")):
            inherited = inherited or e
    clean = os.pathsep.join(e for e in entries if not os.path.basename(e.rstrip(os.sep)).startswith(_STUB_PREFIX))
    return clean or os.defpath, inherited


def install_tool_stubs() -> str:
    """Put failing stubs for host network/GPU tools first on PATH for this process and its children (idempotent)."""
    global _TOOL_STUB_DIR
    if _TOOL_STUB_DIR and os.path.isdir(_TOOL_STUB_DIR):
        return _TOOL_STUB_DIR
    clean_path, inherited = _path_without_stub_dirs(os.environ.get("PATH", ""))
    for name in _STUBBED_TOOLS:
        _REAL_TOOLS[name] = shutil.which(name, path=clean_path)
    if inherited:
        # A child test process (burn_mutants, a direct run started by a test) reuses its parent's stubs.
        _TOOL_STUB_DIR = inherited
        os.environ["PATH"] = inherited + os.pathsep + clean_path
        return inherited
    d = tempfile.mkdtemp(prefix=_STUB_PREFIX)
    os.chmod(d, 0o700)
    log = os.path.join(d, "calls.log")
    for name, (rc, msg) in _STUBBED_TOOLS.items():
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                f"printf '%s %s :: %s\\n' {shlex.quote(name)} \"$*\" \"${{PYTEST_CURRENT_TEST:-direct}}\" "
                f">> {shlex.quote(log)} 2>/dev/null\n"
                f"echo {shlex.quote(msg)} >&2\n"
                f"exit {int(rc)}\n"
            )
        os.chmod(p, 0o700)
    os.environ["PATH"] = d + os.pathsep + clean_path
    _TOOL_STUB_DIR = d
    atexit.register(shutil.rmtree, d, True)
    return d


def tool_stub_dir() -> str:
    return _TOOL_STUB_DIR


def real_tool_path(name: str) -> str | None:
    """Real host path of a stubbed tool (None if absent), only for offline invocations such as `ssh -G`."""
    if name not in _REAL_TOOLS:
        clean_path, _ = _path_without_stub_dirs(os.environ.get("PATH", ""))
        _REAL_TOOLS[name] = shutil.which(name, path=clean_path)
    return _REAL_TOOLS.get(name)


def tool_stub_calls() -> list[str]:
    """Lines logged by the stubs (tool, args, test) since the stub directory was created."""
    if not _TOOL_STUB_DIR:
        return []
    try:
        with open(os.path.join(_TOOL_STUB_DIR, "calls.log"), encoding="utf-8") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def landlock_abi() -> int:
    return int(_LANDLOCK_ABI) if _LANDLOCK_ACTIVE else 0


def landlock_blocks_reparenting() -> bool:
    """True under a Landlock ABI 1 ruleset (kernels 5.13-5.18): the kernel then denies every cross-directory
    rename or link, including git's object writes. ABI 2 added LANDLOCK_ACCESS_FS_REFER."""
    return 0 < landlock_abi() < 2


def bootstrap_test_process(test_file: str | None = None, *, extra_rw: list[str] | None = None) -> None:
    """Fail-closed bootstrap for pytest, burn_mutants, and every directly invoked test file (including python3 -I)."""
    os.environ.setdefault("CIMP_DISABLE_LAN_SWEEP", "1")
    enable()
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(test_file or __file__)))
    install_tool_stubs()
    enable_landlock(repo_root=repo_root, extra_rw=extra_rw)


def clear_violations() -> None:
    _VIOLATIONS.clear()


def drain_violations() -> list[str]:
    out = [msg for _eid, msg in _VIOLATIONS]
    _VIOLATIONS.clear()
    return out


@contextlib.contextmanager
def expect_guard_block():
    """Suppress teardown violation recording for guard self-tests that intentionally trigger PermissionError."""
    global _EXPECT_BLOCK_DEPTH
    _EXPECT_BLOCK_DEPTH += 1
    try:
        yield
    finally:
        _EXPECT_BLOCK_DEPTH = max(0, _EXPECT_BLOCK_DEPTH - 1)


def ensure_child_sitecustomize(dirpath: str) -> str:
    """Write a lightweight sitecustomize.py into dirpath so non--I child Python processes inherit _hw_guard."""
    os.makedirs(dirpath, mode=0o700, exist_ok=True)
    guard_path = os.path.abspath(__file__)
    sc_path = os.path.join(dirpath, "sitecustomize.py")
    lines = [
        "import importlib.util as _iu",
        f"_spec = _iu.spec_from_file_location('_cimp_hw_guard', {guard_path!r})",
        "if _spec is not None and _spec.loader is not None:",
        "    _mod = _iu.module_from_spec(_spec)",
        "    _spec.loader.exec_module(_mod)",
        "    import os as _os",
        "    _os.environ.setdefault('CIMP_DISABLE_LAN_SWEEP', '1')",
        "    _mod.enable()",
        "",
    ]
    if not os.path.isfile(sc_path):
        with open(sc_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    return dirpath


def isolate_unittest_env(test_case, root_dir) -> None:
    """Enable _hw_guard + Landlock/seccomp, scrub operator env vars, isolate HOME/XDG dirs, and fail on swallowed violations."""
    from unittest import mock

    root_s = str(root_dir)
    fake_home = os.path.join(root_s, "_iso_home")
    fake_xdg = os.path.join(root_s, "_iso_xdg")
    fake_cache = os.path.join(root_s, "_iso_cache")
    os.makedirs(fake_home, mode=0o700, exist_ok=True)
    os.makedirs(fake_xdg, mode=0o700, exist_ok=True)
    os.makedirs(fake_cache, mode=0o700, exist_ok=True)
    site_dir = ensure_child_sitecustomize(os.path.join(root_s, "_guard_site"))
    fake_run = tempfile.mkdtemp(prefix="cr-", dir="/tmp")
    os.chmod(fake_run, 0o700)
    enable_landlock(extra_rw=[root_s, fake_run])
    prev_guard = enable()
    clear_violations()

    clean_env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(("CIMP_", "CMPCTL_")) and k not in ("CUDA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER")
    }
    clean_env["HOME"] = fake_home
    clean_env["XDG_CONFIG_HOME"] = fake_xdg
    clean_env["XDG_RUNTIME_DIR"] = fake_run
    clean_env["XDG_CACHE_HOME"] = fake_cache
    prev_roots = clean_env.get("CIMP_TEST_GUARD_TMP_ROOTS", "")
    clean_env["CIMP_TEST_GUARD_TMP_ROOTS"] = root_s if not prev_roots else (root_s + os.pathsep + prev_roots)
    clean_env["CIMP_DISABLE_LAN_SWEEP"] = "1"
    prev_pp = clean_env.get("PYTHONPATH", "")
    clean_env["PYTHONPATH"] = site_dir if not prev_pp else (site_dir + os.pathsep + prev_pp)
    p_env = mock.patch.dict(os.environ, clean_env, clear=True)
    p_env.start()

    def _cleanup() -> None:
        violations = drain_violations()
        p_env.stop()
        set_active(prev_guard)
        shutil.rmtree(fake_run, ignore_errors=True)
        if violations:
            test_case.fail(
                "TEST GUARD caught blocked host/hardware access during test (including swallowed errors):\n  "
                + "\n  ".join(violations[:12])
            )

    test_case.addCleanup(_cleanup)
