#!/usr/bin/env python3
"""SHA-256-pinned memtest_vulkan v0.5.0 runner, headless Vulkan ICD builder, and IFTTT verdict loop.

Supports:
- Offline SHA-256 verification and atomic fetch of pinned memtest_vulkan v0.5.0
- Headless NVIDIA Vulkan ICD auto-generation (libEGL_nvidia.so.0, api_version 1.4.351)
- PTY execution with field-verified process-group termination:
  b"\\x03" to PTY -> 2s grace -> os.killpg(pgid, SIGTERM) -> 3s grace -> os.killpg(pgid, SIGKILL)
- Guarded --temp-driver bench execution acquiring /run/lock/vfi-burn.lock then
  /run/lock/vfi-pico.lock (O_NOFOLLOW | O_CLOEXEC, 0600), DSOV==1/EN_SW==0 gate,
  die-ID verification against --snapshot, missing /dev/nvidia* node creation,
  pre/post nvidia-smi -q + dmesg capture, and trap-guaranteed driver restore
- Automated badblk_plan.run_triage() + extract_runtime_context() + private 0600
  receipt save + IFTTT Next-Step workflow verdict (compute_ifttt_next_step)
"""
from __future__ import annotations

import base64
import codecs
import errno
import fcntl
import glob
import hashlib
import json
import lzma
import os
import pty
import re
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

MEM_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(MEM_DIR)
if MEM_DIR not in sys.path:
    sys.path.insert(0, MEM_DIR)

import badblk_plan as bp  # noqa: E402
import hbm_topo as ht  # noqa: E402

MEMTEST_VULKAN_VERSION = "0.5.0"
MEMTEST_VULKAN_BIN_SHA256 = "eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760"
MEMTEST_VULKAN_BIN_SIZE = 846136
MEMTEST_VULKAN_ARCHIVE_SHA256 = "0e058c28b9d0d6eb04f5edeebce73e8106f88c4ea307d46e98c715da61117d52"
MEMTEST_VULKAN_ARCHIVE_SIZE = 272336
MEMTEST_VULKAN_URL = (
    "https://github.com/GpuZelenograd/memtest_vulkan/releases/download/"
    "v0.5.0/memtest_vulkan-v0.5.0-linux_x64.tar.xz"
)
MEMTEST_VULKAN_FALLBACK_URLS: tuple[str, ...] = (
    "https://github.com/GpuZelenograd/memtest_vulkan/releases/download/"
    "v0.5.0/memtest_vulkan-v0.5.0_DesktopLinux_X86_64.tar.xz",
)

VULKAN_ICD_FORMAT_VERSION = "1.0.1"
VULKAN_API_VERSION = "1.4.351"
DEFAULT_VK_SEARCH_FALLBACK = "/opt/a1-media-test/vk615"
DEFAULT_DURATION_S = 370.0
DEFAULT_BURN_LOCK = "/run/lock/vfi-burn.lock"
DEFAULT_PICO_LOCK = "/run/lock/vfi-pico.lock"

RUN_SENTINEL = "__CIMP_MEM_RUN_JSON__:"
RESTORE_SENTINEL = "__CIMP_MEM_RESTORE_JSON__:"
RIR_UNLOCK_DIDS: tuple[str, ...] = ("0x20f1", "0x2082")
REQUIRED_NVIDIA_MODS: tuple[str, ...] = ("nvidia", "nvidia_uvm")
_MODPROBE_BLOCK_CMDS: frozenset[str] = frozenset({
    "/bin/false", "/usr/bin/false", "false",
    "/bin/true", "/usr/bin/true", "true",
})


def _iter_kernel_cmdline_tokens(cmdline: str) -> list[str]:
    """Split /proc/cmdline matching Linux lib/cmdline.c next_arg() quote rules and stop at '--'."""
    tokens: list[str] = []
    n = len(cmdline)
    i = 0
    while i < n:
        while i < n and cmdline[i].isspace():
            i += 1
        if i >= n:
            break
        in_quote = False
        start = i
        while i < n:
            ch = cmdline[i]
            if ch == '"':
                in_quote = not in_quote
                i += 1
                continue
            if not in_quote and ch.isspace():
                break
            i += 1
        tok = cmdline[start:i]
        if tok == "--":
            break
        tokens.append(tok)
    return tokens


def parse_kernel_module_blacklist(cmdline: str) -> list[str]:
    """Parse kernel module_blacklist= from /proc/cmdline (exact names, last option wins)."""
    active_val: str | None = None
    for tok in _iter_kernel_cmdline_tokens(cmdline or ""):
        if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            tok = tok[1:-1]
        eq = tok.find("=")
        if eq < 0:
            continue
        if tok[:eq].replace("-", "_") != "module_blacklist":
            continue
        val = tok[eq + 1:]
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        active_val = val
    if not active_val:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in active_val.split(","):
        if part and part not in seen:
            seen.add(part)
            out.append(part)
    return out


def kernel_module_blacklist_blocks(
    cmdline: str,
    required: tuple[str, ...] = REQUIRED_NVIDIA_MODS,
) -> list[str]:
    """Return required kernel module names blocked by module_blacklist= (exact kernel memcmp match)."""
    bl = set(parse_kernel_module_blacklist(cmdline))
    return [m for m in required if m in bl]


def read_proc_cmdline(path: str | None = None) -> str:
    p_cmd = path or os.environ.get("CIMP_MEM_PROC_CMDLINE") or os.environ.get("CIMP_PROC_CMDLINE") or "/proc/cmdline"
    try:
        with open(p_cmd, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def format_module_blacklist_error(blocked: list[str], *, temp_driver: bool = True) -> str:
    mods = ", ".join(blocked) if blocked else "nvidia"
    if temp_driver:
        return (
            "REFUSED: kernel command line module_blacklist= blocks %s "
            "(the kernel refuses modprobe, modprobe --ignore-install, and insmod with Operation not permitted until reboot). "
            "Boot an entry that uses modprobe.blacklist= instead (for same-boot testing), or boot the normal NVIDIA driver entry."
            % mods
        )
    return (
        "REFUSED: nvidia kernel module is not loaded in /proc/modules; kernel command line module_blacklist= blocks %s "
        "(manual modprobe/insmod and --temp-driver fail with Operation not permitted until reboot). "
        "Boot an entry that uses modprobe.blacklist= instead, or boot the normal NVIDIA driver entry."
        % mods
    )


def _proc_modules_has_nvidia(path: str | None = None) -> bool | None:
    p_mod = path or os.environ.get("CIMP_MEM_PROC_MODULES") or "/proc/modules"
    try:
        with open(p_mod, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if ln.split(" ", 1)[0] == "nvidia":
                    return True
        return False
    except OSError:
        return None

R_PASS_BANNER = re.compile(r"Standard\s+5-minute\s+test\s+PASSed!", re.I)
R_SAFE_HOST = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._:\[\]-]+$|^[A-Za-z0-9._-]+$")
R_SAFE_PATH = re.compile(r"^[A-Za-z0-9._/@:+~-]+$")
R_MEMTEST_OVERRIDE_PROMPT = re.compile(r"Override\s+index\s+to\s+test\s*:", re.I)
R_MEMTEST_DEVICE_LINE = re.compile(
    r"^\s*(\d+):\s*Bus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b"
    r"(?:.*?DevId=0x([0-9a-fA-F]{4}))?(?:.*?\b(\d+)\s*GB\b)?",
    re.I,
)
R_MEMTEST_STANDARD_TEST_OF = re.compile(
    r"Standard\s+5-minute\s+test\s+of\s+(\d+):\s*Bus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b"
    r"(?:.*?DevId=0x([0-9a-fA-F]{4}))?(?:.*?\b(\d+)\s*GB\b)?",
    re.I,
)
R_DMESG_XID_PCI = re.compile(
    r"\bNVRM:\s*Xid\s*\(\s*PCI:([0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?)\s*\)\s*:\s*(\d+)\b(.*)$",
    re.I,
)
R_DMESG_XID_GENERIC = re.compile(
    r"\bNVRM:\s*Xid(?:\s*\([^)]*\))?\s*:\s*(\d+)\b(.*)$",
    re.I,
)
R_NSMI_BUS_ID = re.compile(r"^\s*Bus\s+Id\s*:\s*([0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])\s*$", re.I)
R_NSMI_TOTAL_MIB = re.compile(r"^\s*Total\s*:\s*(\d+)\s*MiB\s*$", re.I)
R_NSMI_ECC_UNCORR_LINE = re.compile(
    r"^\s*(?:DRAM|SRAM)\s+Uncorrectable(?:\s+[A-Za-z0-9-]+)*\s*:\s*(\d+)\s*$",
    re.I,
)
R_NSMI_ECC_CORR_LINE = re.compile(
    r"^\s*(DRAM|SRAM)\s+Correctable(?:\s+[A-Za-z0-9-]+)*\s*:\s*(\d+)\s*$",
    re.I,
)
R_NSMI_BANK_HIST_LINE = re.compile(
    r"^\s*(Max|High|Partial|Low|None)\s*:\s*(\d+)\s+bank\(s\)\s*$",
    re.I,
)


class LockBusyError(RuntimeError):
    """Raised when one of the canonical bench lock files is currently held."""


def default_cache_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".cache", "cimp", "memtest_vulkan")


def sha256_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest().lower(), total


def validate_host_arg(host: str) -> str:
    s = (host or "").strip()
    if not s or len(s) > 128 or s.startswith("-") or not R_SAFE_HOST.match(s):
        raise ValueError("REFUSED: invalid --host value %r" % (host,))
    return s


def validate_safe_path(path: str, label: str = "path") -> str:
    s = (path or "").strip()
    if not s or len(s) > 512 or s.startswith("-") or "\x00" in s or not R_SAFE_PATH.match(s):
        raise ValueError("REFUSED: invalid %s %r" % (label, path))
    return s


# ------------------------------------------------------------------ pinned binary verification + fetch

def verify_memtest_binary(path: str, *, allow_unpinned: bool = False) -> dict[str, Any]:
    """Verify memtest_vulkan ELF exists and matches pinned v0.5.0 SHA-256 unless allow_unpinned=True."""
    if not path:
        raise ValueError("REFUSED: empty memtest_vulkan binary path")
    p = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(p):
        raise FileNotFoundError("memtest_vulkan binary not found: %s" % p)
    st = os.stat(p)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("REFUSED: memtest_vulkan path is not a regular file: %s" % p)
    digest, size = sha256_file(p)
    pinned_match = (digest == MEMTEST_VULKAN_BIN_SHA256 and size == MEMTEST_VULKAN_BIN_SIZE)
    if not pinned_match and not allow_unpinned:
        raise ValueError(
            "REFUSED: memtest_vulkan SHA-256/size mismatch at %s "
            "(got %s / %d bytes; expected pinned v%s %s / %d bytes; pass --allow-unpinned to override)"
            % (p, digest, size, MEMTEST_VULKAN_VERSION, MEMTEST_VULKAN_BIN_SHA256, MEMTEST_VULKAN_BIN_SIZE)
        )
    return {
        "ok": True,
        "path": p,
        "sha256": digest,
        "size": size,
        "pinned_match": pinned_match,
        "allow_unpinned": bool(allow_unpinned),
        "version": MEMTEST_VULKAN_VERSION if pinned_match else "unpinned",
    }


def _extract_memtest_from_tar_xz(archive_path: str) -> bytes:
    """Safely extract the single memtest_vulkan regular file from a .tar.xz archive (no traversal/symlinks)."""
    with lzma.open(archive_path, "rb") as xzf:
        with tarfile.open(fileobj=xzf, mode="r|") as tf:
            for member in tf:
                raw_parts = Path(member.name).parts
                if ".." in raw_parts or os.path.isabs(member.name) or member.name.startswith("/"):
                    raise ValueError("REFUSED: unsafe path traversal entry in archive: %r" % (member.name,))
                name = member.name.lstrip("./")
                if os.path.basename(name) == "memtest_vulkan":
                    if not member.isfile():
                        raise ValueError("REFUSED: archive entry memtest_vulkan is not a regular file")
                    if member.size <= 0 or member.size > 32 * 1024 * 1024:
                        raise ValueError("REFUSED: unexpected memtest_vulkan size %d in archive" % member.size)
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        raise ValueError("REFUSED: unable to read memtest_vulkan member from archive")
                    return fobj.read()
    raise ValueError("REFUSED: memtest_vulkan binary not found inside tar.xz archive")


def install_memtest_from_archive(
    archive_path: str,
    cache_dir: str | None = None,
    *,
    allow_unpinned: bool = False,
) -> dict[str, Any]:
    """Verify archive/binary SHA-256 and atomically install memtest_vulkan (0755) into cache_dir."""
    cdir = os.path.abspath(os.path.expanduser(cache_dir or default_cache_dir()))
    os.makedirs(cdir, mode=0o700, exist_ok=True)
    os.chmod(cdir, 0o700)

    arch_sha, arch_size = sha256_file(archive_path)
    archive_pinned = (arch_sha == MEMTEST_VULKAN_ARCHIVE_SHA256 and arch_size == MEMTEST_VULKAN_ARCHIVE_SIZE)

    payload = _extract_memtest_from_tar_xz(archive_path)
    bin_sha = hashlib.sha256(payload).hexdigest().lower()
    bin_size = len(payload)
    bin_pinned = (bin_sha == MEMTEST_VULKAN_BIN_SHA256 and bin_size == MEMTEST_VULKAN_BIN_SIZE)

    if not bin_pinned and not allow_unpinned:
        raise ValueError(
            "REFUSED: extracted memtest_vulkan SHA-256 mismatch "
            "(got %s / %d bytes; expected pinned v%s %s / %d bytes)"
            % (bin_sha, bin_size, MEMTEST_VULKAN_VERSION, MEMTEST_VULKAN_BIN_SHA256, MEMTEST_VULKAN_BIN_SIZE)
        )

    final_path = os.path.join(cdir, "memtest_vulkan")
    fd, tmp_path = tempfile.mkstemp(prefix=".memtest_vulkan.", dir=cdir)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, final_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    return {
        "ok": True,
        "path": final_path,
        "sha256": bin_sha,
        "size": bin_size,
        "archive_sha256": arch_sha,
        "archive_size": arch_size,
        "archive_pinned": archive_pinned,
        "pinned_match": bin_pinned,
        "allow_unpinned": bool(allow_unpinned),
        "cached": False,
        "version": MEMTEST_VULKAN_VERSION if bin_pinned else "unpinned",
    }


def fetch_memtest_vulkan(
    cache_dir: str | None = None,
    *,
    urls: tuple[str, ...] | list[str] | None = None,
    allow_unpinned: bool = False,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Download, verify SHA-256, and atomically cache memtest_vulkan v0.5.0 into ~/.cache/cimp/memtest_vulkan/."""
    cdir = os.path.abspath(os.path.expanduser(cache_dir or default_cache_dir()))
    os.makedirs(cdir, mode=0o700, exist_ok=True)
    cached_bin = os.path.join(cdir, "memtest_vulkan")
    if os.path.isfile(cached_bin):
        try:
            info = verify_memtest_binary(cached_bin, allow_unpinned=allow_unpinned)
            info["cached"] = True
            return info
        except ValueError:
            pass

    cand_urls = tuple(urls) if urls is not None else (MEMTEST_VULKAN_URL,) + MEMTEST_VULKAN_FALLBACK_URLS
    last_err: Exception | None = None
    for url in cand_urls:
        fd, tmp_arch = tempfile.mkstemp(prefix=".memtest_arch.", suffix=".tar.xz", dir=cdir)
        os.close(fd)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cimp-mem-runner/2.2"})
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp_arch, "wb") as out_fh:
                shutil.copyfileobj(resp, out_fh)
            res = install_memtest_from_archive(tmp_arch, cache_dir=cdir, allow_unpinned=allow_unpinned)
            res["source_url"] = url
            return res
        except (urllib.error.URLError, OSError, ValueError, tarfile.TarError, lzma.LZMAError) as exc:
            last_err = exc
        finally:
            try:
                os.unlink(tmp_arch)
            except OSError:
                pass
    raise RuntimeError("failed to fetch verified memtest_vulkan v%s (%s)" % (MEMTEST_VULKAN_VERSION, last_err))


# ------------------------------------------------------------------ headless Vulkan ICD auto-builder

def detect_vk_dir(vk_dir: str = "", driver_dir: str = "") -> str:
    """Locate a directory containing libEGL_nvidia.so.0 for headless Vulkan ICD generation."""
    candidates: list[str] = []
    if vk_dir:
        candidates.append(os.path.abspath(os.path.expanduser(vk_dir)))
    else:
        if driver_dir and driver_dir != "system":
            parent = os.path.dirname(os.path.abspath(os.path.expanduser(driver_dir)))
            if os.path.isdir(parent):
                for d in sorted(glob.glob(os.path.join(parent, "vk*")), reverse=True):
                    if os.path.isdir(d):
                        candidates.append(d)
        if os.path.isdir(DEFAULT_VK_SEARCH_FALLBACK):
            candidates.append(DEFAULT_VK_SEARCH_FALLBACK)

    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "libEGL_nvidia.so.0")):
            return cand
    if vk_dir:
        raise FileNotFoundError(
            "REFUSED: --vk-dir %s does not contain libEGL_nvidia.so.0" % vk_dir
        )
    return ""


def build_headless_vulkan_env(
    vk_dir: str,
    icd_dir: str,
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Generate private vk_egl_icd.json + egl_vendor_nvidia.json and return headless Vulkan env overrides."""
    vdir = os.path.abspath(os.path.expanduser(vk_dir))
    lib_path = os.path.join(vdir, "libEGL_nvidia.so.0")
    if not os.path.isfile(lib_path):
        raise FileNotFoundError("libEGL_nvidia.so.0 not found in %s" % vdir)

    os.makedirs(icd_dir, mode=0o700, exist_ok=True)
    os.chmod(icd_dir, 0o700)

    icd_doc = {
        "file_format_version": VULKAN_ICD_FORMAT_VERSION,
        "ICD": {
            "library_path": lib_path,
            "api_version": VULKAN_API_VERSION,
        },
    }
    icd_path = os.path.join(icd_dir, "vk_egl_icd.json")
    fd = os.open(icd_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(icd_doc, fh, indent=2)
        fh.write("\n")

    egl_doc = {
        "file_format_version": "1.0.0",
        "ICD": {
            "library_path": lib_path,
        },
    }
    egl_path = os.path.join(icd_dir, "egl_vendor_nvidia.json")
    fd2 = os.open(egl_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd2, "w", encoding="utf-8") as fh:
        json.dump(egl_doc, fh, indent=2)
        fh.write("\n")

    env = dict(base_env if base_env is not None else os.environ)
    env["VK_DRIVER_FILES"] = icd_path
    env["VK_ICD_FILENAMES"] = icd_path
    env["__EGL_VENDOR_LIBRARY_FILENAMES"] = egl_path
    prev_ld = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = ("%s:%s" % (vdir, prev_ld)) if prev_ld else vdir

    return {
        "vk_dir": vdir,
        "library_path": lib_path,
        "icd_path": icd_path,
        "egl_vendor_path": egl_path,
        "icd_doc": icd_doc,
        "env": env,
    }


# ------------------------------------------------------------------ canonical lock discipline

def _open_and_lock(path: str) -> int:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("REFUSED: lock target %s is not a regular file" % path)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise LockBusyError("REFUSED: %s is busy" % path) from exc
    except Exception:
        os.close(fd)
        raise
    return fd


def acquire_canonical_locks(
    burn_lock: str = DEFAULT_BURN_LOCK,
    pico_lock: str = DEFAULT_PICO_LOCK,
) -> tuple[int, int]:
    """Acquire /run/lock/vfi-burn.lock then /run/lock/vfi-pico.lock in strict canonical order."""
    burn_fd = _open_and_lock(burn_lock)
    try:
        pico_fd = _open_and_lock(pico_lock)
    except Exception:
        try:
            os.close(burn_fd)
        except OSError:
            pass
        raise
    return burn_fd, pico_fd


def release_canonical_locks(fds: tuple[int, int] | list[int]) -> None:
    for fd in reversed(list(fds)):
        try:
            os.close(fd)
        except OSError:
            pass


# ------------------------------------------------------------------ PTY execution + process-group termination

def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _drain_pty_once(master_fd: int, chunks: list[bytes], stream_cb: Callable[[str], None] | None, wait_s: float) -> bool:
    """Read available bytes from master_fd. Returns False on EOF/EIO."""
    try:
        rlist, _, _ = select.select([master_fd], [], [], max(0.0, wait_s))
    except (ValueError, OSError):
        return False
    if not rlist:
        return True
    try:
        data = os.read(master_fd, 4096)
    except OSError as exc:
        if exc.errno in (errno.EIO, errno.EBADF):
            return False
        raise
    if not data:
        return False
    chunks.append(data)
    if stream_cb is not None:
        stream_cb(data.decode("utf-8", errors="replace"))
    return True


def _wait_group_exit(
    proc: subprocess.Popen,
    pgid: int,
    master_fd: int,
    chunks: list[bytes],
    stream_cb: Callable[[str], None] | None,
    grace_s: float,
) -> bool:
    """Wait up to grace_s for BOTH proc and all children in pgid to exit while draining PTY."""
    deadline = time.monotonic() + max(0.0, grace_s)
    pty_open = True
    while time.monotonic() < deadline:
        if pty_open:
            pty_open = _drain_pty_once(master_fd, chunks, stream_cb, min(0.05, max(0.0, deadline - time.monotonic())))
        else:
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        if proc.poll() is not None and not _pgid_alive(pgid):
            return True
    return proc.poll() is not None and not _pgid_alive(pgid)


def _bdf_bus_dev(bdf: str) -> str:
    """Return canonical lowercase 'bb:dd' (bus:device) from a PCI BDF string."""
    norm = bp.parse_bdf(bdf)["canonical"]
    parts = norm.split(":")
    bus = parts[1].lower()
    dev = parts[2].split(".")[0].lower()
    return "%s:%s" % (bus, dev)


def _select_vulkan_prompt_device(text: str, target_bdf: str) -> tuple[int | None, str | None, str]:
    """Resolve the 1-based memtest_vulkan index matching target_bdf from printed device lines.

    Returns (selected_idx, selected_bus_dev, error_msg).
    """
    listed: list[tuple[int, str]] = []
    for raw in (text or "").splitlines():
        m = R_MEMTEST_DEVICE_LINE.match(raw.strip())
        if m:
            listed.append((int(m.group(1)), ("%s:%s" % (m.group(2), m.group(3))).lower()))
    if not listed:
        return None, None, "REFUSED: multi-GPU selection prompt appeared without parsable Vulkan device lines"
    if not target_bdf:
        summary = ", ".join("%d=0x%s" % (i, bd) for i, bd in listed)
        return None, None, "REFUSED: multiple Vulkan GPUs detected (%s); pass --bdf to select the target GPU" % summary
    want_bd = _bdf_bus_dev(target_bdf)
    matches = [i for i, bd in listed if bd == want_bd]
    if len(matches) == 1:
        return matches[0], want_bd, ""
    summary = ", ".join("%d=0x%s" % (i, bd) for i, bd in listed)
    if not matches:
        return None, None, "REFUSED: target BDF %s (Bus=0x%s) not found among Vulkan devices (%s)" % (target_bdf, want_bd, summary)
    return None, None, "REFUSED: target BDF %s (Bus=0x%s) matches multiple Vulkan devices (%s)" % (target_bdf, want_bd, summary)


def run_memtest_pty(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = DEFAULT_DURATION_S,
    stop_on_pass: bool = True,
    target_bdf: str = "",
    stream_cb: Callable[[str], None] | None = None,
    sigint_grace: float = 2.0,
    sigterm_grace: float = 3.0,
) -> dict[str, Any]:
    """Run memtest_vulkan inside a dedicated PTY/process group with multi-GPU target selection and clean teardown.

    If memtest_vulkan prints the multi-GPU `Override index to test:` prompt:
      - Selects the unique 1-based device matching `target_bdf` (by `Bus=0xBB:DD`) via PTY stdin.
      - Cancels cleanly and records `selection_error` if `target_bdf` is absent, missing, or ambiguous.

    On seeing "Standard 5-minute test PASSed!" (when stop_on_pass=True), selection refusal, or timeout:
      1. Writes b"\\x03" to PTY master fd and waits up to sigint_grace (default 2s).
      2. Escalates to os.killpg(os.getpgid(pid), SIGTERM) and waits up to sigterm_grace (default 3s).
      3. Escalates to os.killpg(os.getpgid(pid), SIGKILL) if still alive.
    """
    clean_target_bdf = bp.parse_bdf(target_bdf)["canonical"] if target_bdf else ""
    master_fd, slave_fd = pty.openpty()
    chunks: list[bytes] = []
    start = time.monotonic()
    passed_banner_seen = False
    timed_out = False
    ctrl_c_sent = False
    sigterm_pg_sent = False
    sigkill_pg_sent = False
    termination_stage = "natural"
    prompt_handled = False
    selected_device_index: int | None = None
    selected_bus_dev: str | None = None
    selection_error = ""

    def _attach_ctty():
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            preexec_fn=_attach_ctty,
            close_fds=True,
        )
    except Exception:
        os.close(master_fd)
        os.close(slave_fd)
        raise
    os.close(slave_fd)

    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = proc.pid

    try:
        deadline = start + max(0.1, float(timeout))
        pty_open = True
        stop_requested = False

        while True:
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0:
                timed_out = True
                stop_requested = True
                break
            if pty_open:
                pty_open = _drain_pty_once(master_fd, chunks, stream_cb, min(0.1, rem))
                cur_text = b"".join(chunks).decode("utf-8", errors="replace")
                if not prompt_handled and R_MEMTEST_OVERRIDE_PROMPT.search(cur_text):
                    prompt_handled = True
                    sel_idx, sel_bd, sel_err = _select_vulkan_prompt_device(cur_text, clean_target_bdf)
                    if sel_err:
                        selection_error = sel_err
                        stop_requested = True
                        break
                    selected_device_index = sel_idx
                    selected_bus_dev = sel_bd
                    try:
                        os.write(master_fd, ("%d\n" % sel_idx).encode("ascii"))
                    except OSError:
                        selection_error = "REFUSED: failed to send device index %s to memtest_vulkan prompt" % sel_idx
                        stop_requested = True
                        break
                if stop_on_pass and not passed_banner_seen and R_PASS_BANNER.search(cur_text):
                    passed_banner_seen = True
                    stop_requested = True
                    break
            else:
                if proc.poll() is not None and not _pgid_alive(pgid):
                    break
                time.sleep(min(0.05, rem))

            if proc.poll() is not None and not _pgid_alive(pgid):
                while pty_open:
                    pty_open = _drain_pty_once(master_fd, chunks, stream_cb, 0.02)
                break

        if stop_requested:
            try:
                os.write(master_fd, b"\x03")
                ctrl_c_sent = True
            except OSError:
                pass
            if _wait_group_exit(proc, pgid, master_fd, chunks, stream_cb, sigint_grace):
                termination_stage = "ctrl_c"
            else:
                sigterm_pg_sent = True
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
                if _wait_group_exit(proc, pgid, master_fd, chunks, stream_cb, sigterm_grace):
                    termination_stage = "sigterm_pg"
                else:
                    sigkill_pg_sent = True
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    _wait_group_exit(proc, pgid, master_fd, chunks, stream_cb, 2.0)
                    termination_stage = "sigkill_pg"

        try:
            rc = proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
            rc = proc.wait(timeout=5.0)
            sigkill_pg_sent = True
            termination_stage = "sigkill_pg"

        for _ in range(10):
            if not _drain_pty_once(master_fd, chunks, stream_cb, 0.01):
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    elapsed = round(time.monotonic() - start, 3)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if not passed_banner_seen and R_PASS_BANNER.search(text):
        passed_banner_seen = True

    return {
        "returncode": rc,
        "stdout": text,
        "passed_banner_seen": passed_banner_seen,
        "timed_out": timed_out,
        "elapsed_s": elapsed,
        "pgid": pgid,
        "termination_stage": termination_stage,
        "ctrl_c_sent": ctrl_c_sent,
        "sigterm_pg_sent": sigterm_pg_sent,
        "sigkill_pg_sent": sigkill_pg_sent,
        "selected_device_index": selected_device_index,
        "selected_bus_dev": selected_bus_dev,
        "selection_error": selection_error,
    }


# ------------------------------------------------------------------ GPU identity, telemetry, dmesg delta & HBM_DIAG attribution

def canonical_die_id_from_words(words: list[int] | tuple[int, ...]) -> str:
    """Compute canonical 16-hex die_id_sha256 from fuse rows 8..15 matching cimp_plan.snapshot_die_id_sha256."""
    if not isinstance(words, (list, tuple)) or len(words) != 8:
        raise ValueError("REFUSED: die-ID requires exactly 8 fuse words (rows 8..15)")
    norm = [int(w) & 0xFFFFFFFF for w in words]
    if all(w == 0 for w in norm):
        raise ValueError("REFUSED: die-ID fuse rows 8..15 are all-zero (unreadable card)")
    if any(w == 0xFFFFFFFF for w in norm):
        raise ValueError("REFUSED: die-ID fuse rows 8..15 contain poisoned 0xffffffff word")
    return hashlib.sha256(",".join("%08x" % w for w in norm).encode("utf-8")).hexdigest()[:16]


def _normalize_xid_bdf(raw: str) -> tuple[str, bool]:
    """Normalize PCI string from NVRM Xid/HBM_DIAG log (e.g. '0000:01:00' or '00000000:01:00.0')."""
    s = (raw or "").strip()
    has_func = bool(re.search(r"\.[0-7]$", s))
    if not has_func:
        s = s + ".0"
    return bp.parse_bdf(s)["canonical"], has_func


def compute_dmesg_delta(
    pre_lines: list[str],
    post_lines: list[str],
    *,
    pre_ok: bool = True,
    post_ok: bool = True,
) -> dict[str, Any]:
    """Compute kernel dmesg delta across ring-buffer rotation; mark boundary_lost when overlap disappears."""
    if not pre_ok or not post_ok:
        return {
            "delta_lines": list(post_lines) if post_ok else [],
            "complete": False,
            "rotated": False,
            "boundary_lost": False,
            "dmesg_unavailable": True,
        }
    if not pre_lines:
        return {
            "delta_lines": list(post_lines),
            "complete": True,
            "rotated": False,
            "boundary_lost": False,
            "dmesg_unavailable": False,
        }
    n_pre = len(pre_lines)
    n_post = len(post_lines)
    if n_post >= n_pre and post_lines[:n_pre] == pre_lines:
        return {
            "delta_lines": list(post_lines[n_pre:]),
            "complete": True,
            "rotated": False,
            "boundary_lost": False,
            "dmesg_unavailable": False,
        }
    max_k = min(n_pre, n_post)
    for k in range(max_k, 0, -1):
        if pre_lines[n_pre - k:] == post_lines[:k]:
            return {
                "delta_lines": list(post_lines[k:]),
                "complete": True,
                "rotated": True,
                "boundary_lost": False,
                "dmesg_unavailable": False,
            }
    # Zero overlap: ring buffer rotated past the entire pre-capture window. Return all post_lines so any
    # visible Xids are still caught, while marking complete=False so clearance is withheld.
    return {
        "delta_lines": list(post_lines),
        "complete": False,
        "rotated": True,
        "boundary_lost": True,
        "dmesg_unavailable": False,
    }


def parse_nsmi_gpu_sections(nsmi_text: str) -> list[dict[str, Any]]:
    """Parse `nvidia-smi -q` output into strictly isolated per-GPU records."""
    sections: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    sub = ""
    sub_indent = -1
    sub2 = ""
    sub2_indent = -1

    def _flush() -> None:
        nonlocal cur
        if cur is not None:
            sections.append(cur)
            cur = None

    for raw in (nsmi_text or "").splitlines():
        ln = raw.strip()
        if not ln:
            if cur is not None:
                cur["lines"].append(raw)
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        m_hdr = bp.R_GPU_SECTION_HDR.match(raw)
        if m_hdr:
            _flush()
            line_hdr_bdf, hdr_uuid, _ = bp._line_gpu_identity(ln)
            hdr_bdf = line_hdr_bdf or (bp._parse_inline_bdf_canonical(m_hdr.group(2)) if m_hdr.group(2) else None)
            cur = {
                "bdf": hdr_bdf,
                "uuid": hdr_uuid,
                "fb_total_mib": None,
                "volatile_ecc_uncorrectable": None,
                "volatile_ecc_dram_correctable": None,
                "volatile_ecc_sram_correctable": None,
                "aggregate_ecc_dram_correctable": None,
                "aggregate_ecc_sram_correctable": None,
                "aggregate_ecc_uncorrectable": None,
                "bank_remap_histogram": None,
                "lines": [raw],
            }
            sub = ""
            sub_indent = -1
            sub2 = ""
            sub2_indent = -1
            continue

        if cur is None:
            continue
        if indent == 0:
            _flush()
            sub = ""
            sub_indent = -1
            sub2 = ""
            sub2_indent = -1
            continue

        cur["lines"].append(raw)
        if sub_indent >= 0 and indent <= sub_indent:
            sub = ""
            sub_indent = -1
            sub2 = ""
            sub2_indent = -1
        elif sub2_indent >= 0 and indent <= sub2_indent:
            sub2 = ""
            sub2_indent = -1

        if ":" not in ln:
            low = ln.lower()
            if sub == "":
                sub = low
                sub_indent = indent
            elif indent > sub_indent and sub2 == "":
                sub2 = low
                sub2_indent = indent
            continue

        m_uuid = bp.R_NSMI_UUID_LINE.match(raw)
        if m_uuid:
            cand_u = bp.parse_gpu_uuid(m_uuid.group(1))["canonical"]
            if cur["uuid"] and cur["uuid"] != cand_u:
                raise ValueError("REFUSED: conflicting GPU UUIDs inside one nvidia-smi GPU section (%s vs %s)" % (cur["uuid"], cand_u))
            cur["uuid"] = cand_u
            continue

        m_bus = R_NSMI_BUS_ID.match(raw)
        if m_bus:
            cand_b = bp.parse_bdf(m_bus.group(1))["canonical"]
            if cur["bdf"] and cur["bdf"] != cand_b:
                raise ValueError("REFUSED: conflicting PCI Bus IDs inside one nvidia-smi GPU section (%s vs %s)" % (cur["bdf"], cand_b))
            cur["bdf"] = cand_b
            continue

        if sub == "fb memory usage":
            m_tot = R_NSMI_TOTAL_MIB.match(raw)
            if m_tot:
                cur["fb_total_mib"] = int(m_tot.group(1))
            continue

        if sub == "ecc errors" and sub2 == "volatile":
            m_eu = R_NSMI_ECC_UNCORR_LINE.match(raw)
            if m_eu:
                val = int(m_eu.group(1))
                cur["volatile_ecc_uncorrectable"] = (cur["volatile_ecc_uncorrectable"] or 0) + val
                continue
            m_ec = R_NSMI_ECC_CORR_LINE.match(raw)
            if m_ec:
                kind = m_ec.group(1).lower()
                val = int(m_ec.group(2))
                if kind == "dram":
                    cur["volatile_ecc_dram_correctable"] = (cur["volatile_ecc_dram_correctable"] or 0) + val
                elif kind == "sram":
                    cur["volatile_ecc_sram_correctable"] = (cur["volatile_ecc_sram_correctable"] or 0) + val
            continue

        if sub == "ecc errors" and sub2 == "aggregate":
            m_eu = R_NSMI_ECC_UNCORR_LINE.match(raw)
            if m_eu:
                val = int(m_eu.group(1))
                cur["aggregate_ecc_uncorrectable"] = (cur["aggregate_ecc_uncorrectable"] or 0) + val
                continue
            m_ec = R_NSMI_ECC_CORR_LINE.match(raw)
            if m_ec:
                kind = m_ec.group(1).lower()
                val = int(m_ec.group(2))
                if kind == "dram":
                    cur["aggregate_ecc_dram_correctable"] = (cur["aggregate_ecc_dram_correctable"] or 0) + val
                elif kind == "sram":
                    cur["aggregate_ecc_sram_correctable"] = (cur["aggregate_ecc_sram_correctable"] or 0) + val
            continue

        if sub == "remapped rows" and sub2 == "bank remap availability histogram":
            m_bh = R_NSMI_BANK_HIST_LINE.match(raw)
            if m_bh:
                if cur["bank_remap_histogram"] is None:
                    cur["bank_remap_histogram"] = {}
                cur["bank_remap_histogram"][m_bh.group(1).lower()] = int(m_bh.group(2))
            continue

    _flush()
    return sections


_R_FULL_BDF_INLINE = re.compile(
    r"(?:(?<![0-9a-fA-F:])|(?<=PCI:)|(?<=pci:))[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]\b"
)
_R_EXPLICIT_TARGET_PREFIX = re.compile(
    r"^(?:Target\b|Selected\b|Testing\b|Tested\b)",
    re.I,
)
_R_EXPLICIT_BARE_ID_LINE = re.compile(
    r"^(?:GPU\s+UUID\s*:|PCI\s*:|BDF\s*:)",
    re.I,
)


def _extract_line_full_bdfs_and_uuids(line: str) -> tuple[list[str], list[str]]:
    bdfs: list[str] = []
    uuids: list[str] = []
    for m_fb in _R_FULL_BDF_INLINE.finditer(line or ""):
        try:
            cb = bp.parse_bdf(m_fb.group(0))["canonical"]
            if cb not in bdfs:
                bdfs.append(cb)
        except ValueError:
            pass
    for m_fu in bp.R_INLINE_UUID.finditer(line or ""):
        try:
            cu = bp.parse_gpu_uuid(m_fu.group(0))["canonical"]
            if cu not in uuids:
                uuids.append(cu)
        except ValueError:
            pass
    return bdfs, uuids


def parse_memtest_tested_gpu(mem_text: str) -> dict[str, Any]:
    """Identify which GPU memtest_vulkan actually tested and bind identifiers strictly per adapter index."""
    listed: list[dict[str, Any]] = []
    standard_headers: list[dict[str, Any]] = []
    pass_lines: list[int] = []
    target_record_bdfs: list[str] = []
    target_record_uuids: list[str] = []
    active_owner: dict[str, Any] | None = None
    active_owner_kind: str | None = None

    def _append_owner_ids(owner: dict[str, Any], bdfs: list[str], uuids: list[str]) -> None:
        for cb in bdfs:
            if cb not in owner["full_bdfs"]:
                owner["full_bdfs"].append(cb)
        for cu in uuids:
            if cu not in owner["uuids"]:
                owner["uuids"].append(cu)

    for lineno, raw in enumerate((mem_text or "").splitlines(), 1):
        indent = len(raw) - len(raw.lstrip(" \t"))
        s = raw.strip()
        if not s:
            active_owner = None
            active_owner_kind = None
            continue
        if bp.R_PASS_LINE.search(s) or R_PASS_BANNER.search(s):
            pass_lines.append(lineno)
        line_bdfs, line_uuids = _extract_line_full_bdfs_and_uuids(s)
        m_std = R_MEMTEST_STANDARD_TEST_OF.search(s)
        if m_std:
            gb_val = int(m_std.group(5)) if m_std.group(5) else None
            hdr_obj = {
                "line": lineno,
                "index": int(m_std.group(1)),
                "bus_dev": ("%s:%s" % (m_std.group(2), m_std.group(3))).lower(),
                "dev_id": ("0x%s" % m_std.group(4).lower()) if m_std.group(4) else None,
                "reported_gb": gb_val,
                "header_line": s,
                "full_bdfs": list(line_bdfs),
                "uuids": list(line_uuids),
            }
            standard_headers.append(hdr_obj)
            active_owner = hdr_obj
            active_owner_kind = "standard"
            continue
        m_dev = R_MEMTEST_DEVICE_LINE.match(s)
        if m_dev:
            gb_val = int(m_dev.group(5)) if m_dev.group(5) else None
            dev_obj = {
                "line": lineno,
                "index": int(m_dev.group(1)),
                "bus_dev": ("%s:%s" % (m_dev.group(2), m_dev.group(3))).lower(),
                "dev_id": ("0x%s" % m_dev.group(4).lower()) if m_dev.group(4) else None,
                "reported_gb": gb_val,
                "header_line": s,
                "full_bdfs": list(line_bdfs),
                "uuids": list(line_uuids),
            }
            listed.append(dev_obj)
            active_owner = dev_obj
            active_owner_kind = "listed"
            continue
        # Indented continuation lines ALWAYS attach to the immediately preceding inventory or test-start entry
        if indent > 0 and active_owner is not None:
            _append_owner_ids(active_owner, line_bdfs, line_uuids)
            continue
        # Unindented bare GPU UUID / PCI / BDF lines immediately following an inventory row (before test start)
        # also belong to that inventory row rather than acting as a global tested-target record.
        if active_owner_kind == "listed" and active_owner is not None and _R_EXPLICIT_BARE_ID_LINE.match(s):
            _append_owner_ids(active_owner, line_bdfs, line_uuids)
            continue
        active_owner = None
        active_owner_kind = None
        # Only top-level lines explicitly annotating the tested target (or bare IDs when not inside an inventory list)
        if _R_EXPLICIT_TARGET_PREFIX.match(s) or (_R_EXPLICIT_BARE_ID_LINE.match(s) and (not listed or bool(standard_headers))):
            for cb in line_bdfs:
                if cb not in target_record_bdfs:
                    target_record_bdfs.append(cb)
            for cu in line_uuids:
                if cu not in target_record_uuids:
                    target_record_uuids.append(cu)

    def _dup_listed_for_bd(bd: str | None) -> bool:
        if not bd:
            return False
        idxs = {d["index"] for d in listed if d.get("bus_dev") == bd}
        return len(idxs) > 1

    def _partition_ids_for_index(tested_idx: int | None, extra_bdfs: list[str], extra_uuids: list[str]):
        sel_bdfs: list[str] = []
        sel_uuids: list[str] = []
        other_bdfs: list[str] = []
        other_uuids: list[str] = []
        for b in list(extra_bdfs) + list(target_record_bdfs):
            if b not in sel_bdfs:
                sel_bdfs.append(b)
        for u in list(extra_uuids) + list(target_record_uuids):
            if u not in sel_uuids:
                sel_uuids.append(u)
        for d in listed:
            if tested_idx is not None and d["index"] == tested_idx:
                for b in d.get("full_bdfs") or []:
                    if b not in sel_bdfs:
                        sel_bdfs.append(b)
                for u in d.get("uuids") or []:
                    if u not in sel_uuids:
                        sel_uuids.append(u)
            else:
                for b in d.get("full_bdfs") or []:
                    if b not in other_bdfs:
                        other_bdfs.append(b)
                for u in d.get("uuids") or []:
                    if u not in other_uuids:
                        other_uuids.append(u)
        return sel_bdfs, sel_uuids, other_bdfs, other_uuids

    if standard_headers:
        distinct_tested = sorted({h["bus_dev"] for h in standard_headers})
        distinct_idx_bus = sorted({(h["index"], h["bus_dev"]) for h in standard_headers})
        mixed_gpus = (len(distinct_tested) > 1) or (len(distinct_idx_bus) > 1)
        last_hdr = standard_headers[-1]
        pass_before_header = bool(
            pass_lines
            and (any(pl < last_hdr["line"] for pl in pass_lines) or not any(pl > last_hdr["line"] for pl in pass_lines))
        )
        bd_out = last_hdr["bus_dev"] if not mixed_gpus else None
        idx_out = last_hdr["index"] if not mixed_gpus else None
        sel_bdfs, sel_uuids, other_bdfs, other_uuids = _partition_ids_for_index(
            idx_out, last_hdr.get("full_bdfs") or [], last_hdr.get("uuids") or []
        )
        return {
            "bus_dev": bd_out,
            "index": idx_out,
            "dev_id": last_hdr["dev_id"] if not mixed_gpus else None,
            "reported_gb": last_hdr["reported_gb"] if not mixed_gpus else None,
            "header_line": last_hdr["header_line"],
            "listed_devices": listed,
            "tested_buses": distinct_tested,
            "mixed_gpus": mixed_gpus,
            "pass_before_header": pass_before_header,
            "duplicate_bus_dev_listed": _dup_listed_for_bd(bd_out),
            "explicit_full_bdfs": sel_bdfs,
            "explicit_uuids": sel_uuids,
            "other_index_full_bdfs": other_bdfs,
            "other_index_uuids": other_uuids,
            "ambiguous": False,
            "source": "standard_header",
        }

    distinct_bds = sorted({d["bus_dev"] for d in listed})
    if len(distinct_bds) > 1:
        return {
            "bus_dev": None,
            "index": None,
            "dev_id": None,
            "reported_gb": None,
            "header_line": "",
            "listed_devices": listed,
            "tested_buses": [],
            "mixed_gpus": False,
            "pass_before_header": False,
            "duplicate_bus_dev_listed": False,
            "explicit_full_bdfs": list(target_record_bdfs),
            "explicit_uuids": list(target_record_uuids),
            "other_index_full_bdfs": [],
            "other_index_uuids": [],
            "ambiguous": True,
            "source": "ambiguous_multi_device",
        }
    if len(distinct_bds) == 1:
        d0 = listed[0]
        pass_before_header = bool(
            pass_lines
            and (any(pl < d0["line"] for pl in pass_lines) or not any(pl > d0["line"] for pl in pass_lines))
        )
        dup_listed = _dup_listed_for_bd(d0["bus_dev"])
        sel_bdfs, sel_uuids, other_bdfs, other_uuids = _partition_ids_for_index(
            None if dup_listed else d0["index"], [], []
        )
        return {
            "bus_dev": d0["bus_dev"],
            "index": d0["index"] if not dup_listed else None,
            "dev_id": d0["dev_id"],
            "reported_gb": d0["reported_gb"],
            "header_line": d0["header_line"],
            "listed_devices": listed,
            "tested_buses": [d0["bus_dev"]],
            "mixed_gpus": False,
            "pass_before_header": pass_before_header,
            "duplicate_bus_dev_listed": dup_listed,
            "explicit_full_bdfs": sel_bdfs,
            "explicit_uuids": sel_uuids,
            "other_index_full_bdfs": other_bdfs,
            "other_index_uuids": other_uuids,
            "ambiguous": dup_listed,
            "source": "single_device_list",
        }
    return {
        "bus_dev": None,
        "index": None,
        "dev_id": None,
        "reported_gb": None,
        "header_line": "",
        "listed_devices": [],
        "tested_buses": [],
        "mixed_gpus": False,
        "pass_before_header": False,
        "duplicate_bus_dev_listed": False,
        "explicit_full_bdfs": list(target_record_bdfs),
        "explicit_uuids": list(target_record_uuids),
        "other_index_full_bdfs": [],
        "other_index_uuids": [],
        "ambiguous": False,
        "source": "none",
    }


def _mib_to_nominal_gib(mib: int) -> float:
    if mib >= 72000:
        return 80.0
    if mib >= 56000:
        return 64.0
    return round(mib / 1024.0, 1)


def reconcile_gpu_identity(
    *,
    requested_bdf: str = "",
    mem_text: str = "",
    nsmi_pre: str = "",
    nsmi_post: str = "",
) -> dict[str, Any]:
    """Reconcile requested BDF, memtest_vulkan tested GPU, and nvidia-smi -q sections.

    Refuses conflicting evidence, mixed multi-GPU logs, out-of-order pass banners, or unattributed
    multi-GPU workloads so receipts can never combine identities or credit the wrong GPU.
    """
    clean_req = bp.parse_bdf(requested_bdf)["canonical"] if requested_bdf else ""
    tested = parse_memtest_tested_gpu(mem_text)
    if tested["mixed_gpus"]:
        raise ValueError(
            "REFUSED: memtest_vulkan log mixes multiple tested GPUs (%s); provide a single-GPU workload log"
            % ", ".join("Bus=0x%s" % b for b in tested["tested_buses"])
        )
    if tested["pass_before_header"]:
        raise ValueError(
            "REFUSED: pass banner precedes test-start header for Bus=0x%s; pass evidence is not bound to the started workload"
            % (tested.get("bus_dev") or "?")
        )
    if tested["ambiguous"]:
        raise ValueError("REFUSED: multi-GPU memtest_vulkan log does not identify which GPU was tested")

    if clean_req and tested["bus_dev"]:
        req_bd = _bdf_bus_dev(clean_req)
        if req_bd != tested["bus_dev"]:
            raise ValueError(
                "REFUSED: workload tested GPU Bus=0x%s (%s), which conflicts with requested target BDF %s"
                % (tested["bus_dev"], tested.get("header_line") or "memtest_vulkan", clean_req)
            )

    post_secs = parse_nsmi_gpu_sections(nsmi_post)
    pre_secs = parse_nsmi_gpu_sections(nsmi_pre)
    active_secs = post_secs if post_secs else pre_secs
    all_bdfs = {s["bdf"] for s in (post_secs + pre_secs) if s.get("bdf")}
    all_uuids = {s["uuid"] for s in (post_secs + pre_secs) if s.get("uuid")}
    multi_gpu_present = (len(all_bdfs) > 1) or (len(all_uuids) > 1) or (len(tested.get("listed_devices") or []) > 1)

    # On any multi-GPU capture, require affirmative workload bus attribution proving which adapter ran
    if multi_gpu_present and not tested["bus_dev"]:
        found = ", ".join(sorted(all_bdfs)) or "multiple GPUs"
        raise ValueError(
            "REFUSED: multi-GPU telemetry present (%s), but workload log lacks a Bus=0xBB:DD header proving which GPU was tested"
            % found
        )

    def _pick_section(secs: list[dict[str, Any]], label: str) -> dict[str, Any] | None:
        if not secs:
            return None
        if clean_req:
            matches = [s for s in secs if s.get("bdf") == clean_req]
            if not matches:
                found = ", ".join(str(s.get("bdf") or "?") for s in secs)
                raise ValueError(
                    "REFUSED: requested target BDF %s not found in %s nvidia-smi telemetry (found: %s)"
                    % (clean_req, label, found)
                )
            uuids = {s["uuid"] for s in matches if s.get("uuid")}
            if len(uuids) > 1:
                raise ValueError("REFUSED: conflicting UUIDs for target BDF %s in %s nvidia-smi telemetry" % (clean_req, label))
            return matches[-1]
        if tested["bus_dev"]:
            matches = [s for s in secs if s.get("bdf") and _bdf_bus_dev(s["bdf"]) == tested["bus_dev"]]
            if len(matches) > 1:
                found_bdfs = sorted({str(s.get("bdf")) for s in matches})
                if len(found_bdfs) > 1:
                    raise ValueError(
                        "REFUSED: ambiguous multi-GPU match for workload Bus=0x%s (%s); pass explicit --bdf"
                        % (tested["bus_dev"], ", ".join(found_bdfs))
                    )
            if not matches:
                found = ", ".join(str(s.get("bdf") or "?") for s in secs)
                raise ValueError(
                    "REFUSED: workload GPU Bus=0x%s not found in %s nvidia-smi telemetry (found: %s)"
                    % (tested["bus_dev"], label, found)
                )
            return matches[-1]
        if len(secs) > 1:
            found = ", ".join(str(s.get("bdf") or "?") for s in secs)
            raise ValueError(
                "REFUSED: multi-GPU %s nvidia-smi telemetry (%s) without target --bdf or workload bus header"
                % (label, found)
            )
        return secs[0]

    post_match = _pick_section(post_secs, "post-run")
    pre_match = _pick_section(pre_secs, "pre-run")
    target_sec = post_match if post_match is not None else pre_match

    if pre_match and post_match:
        if pre_match.get("uuid") and post_match.get("uuid") and pre_match["uuid"] != post_match["uuid"]:
            raise ValueError(
                "REFUSED: pre-run GPU UUID %s != post-run GPU UUID %s for target %s"
                % (pre_match["uuid"], post_match["uuid"], clean_req or post_match.get("bdf") or "?")
            )
        if pre_match.get("bdf") and post_match.get("bdf") and pre_match["bdf"] != post_match["bdf"]:
            raise ValueError(
                "REFUSED: pre-run GPU BDF %s != post-run GPU BDF %s"
                % (pre_match["bdf"], post_match["bdf"])
            )

    resolved_bdf = clean_req or (target_sec.get("bdf") if target_sec else "") or ""
    resolved_uuid = (target_sec.get("uuid") if target_sec else None) or (pre_match.get("uuid") if pre_match else None)
    fb_total_mib = target_sec.get("fb_total_mib") if target_sec else None

    # Disambiguate partial PCI addresses (Bus=0xBB:DD omits PCI domain and function):
    # If multiple GPUs in telemetry (or in memtest_vulkan's own device list) share the workload's
    # Bus=0xBB:DD, require affirmative full PCI BDF or GPU UUID evidence inside the workload log.
    all_bdfs_sorted = sorted(all_bdfs)
    wl_full_bdfs = list(tested.get("explicit_full_bdfs") or [])
    wl_uuids = list(tested.get("explicit_uuids") or [])
    other_idx_bdfs = set(tested.get("other_index_full_bdfs") or [])
    other_idx_uuids = set(tested.get("other_index_uuids") or [])
    if resolved_bdf and resolved_bdf in other_idx_bdfs:
        raise ValueError(
            "REFUSED: target PCI BDF %s belongs to an unselected inventory adapter in the workload log (tested index=%s)"
            % (resolved_bdf, tested.get("index"))
        )
    if resolved_uuid and resolved_uuid in other_idx_uuids:
        raise ValueError(
            "REFUSED: target GPU UUID %s belongs to an unselected inventory adapter in the workload log (tested index=%s)"
            % (resolved_uuid, tested.get("index"))
        )
    if resolved_bdf and wl_full_bdfs:
        foreign_wl_bdfs = [b for b in wl_full_bdfs if b != resolved_bdf]
        if foreign_wl_bdfs:
            raise ValueError(
                "REFUSED: workload log references conflicting full PCI BDF(s) %s for target %s"
                % (", ".join(foreign_wl_bdfs), resolved_bdf)
            )
    if resolved_uuid and wl_uuids:
        foreign_wl_uuids = [u for u in wl_uuids if u != resolved_uuid]
        if foreign_wl_uuids:
            raise ValueError(
                "REFUSED: workload log references conflicting GPU UUID(s) %s for target %s"
                % (", ".join(foreign_wl_uuids), resolved_uuid)
            )
    bd_matching_bdfs = (
        [b for b in all_bdfs_sorted if _bdf_bus_dev(b) == tested["bus_dev"]]
        if tested.get("bus_dev")
        else []
    )
    if tested.get("bus_dev") and (len(bd_matching_bdfs) > 1 or tested.get("duplicate_bus_dev_listed")):
        # Check whether explicit full BDF or unique GPU UUID inside the workload log identifies the target GPU
        bdf_disambig = bool(
            len(wl_full_bdfs) == 1
            and resolved_bdf
            and wl_full_bdfs[0] == resolved_bdf
            and (not bd_matching_bdfs or resolved_bdf in bd_matching_bdfs)
        )
        # Ensure target UUID is unique across matching BDFs before accepting UUID disambiguation
        matching_uuid_bdfs = {
            s.get("bdf")
            for s in (post_secs + pre_secs)
            if s.get("bdf") in bd_matching_bdfs and s.get("uuid") == resolved_uuid
        } if resolved_uuid else set()
        uuid_disambig = bool(
            len(wl_uuids) == 1
            and resolved_uuid
            and wl_uuids[0] == resolved_uuid
            and (not bd_matching_bdfs or len(matching_uuid_bdfs) == 1)
        )
        if not (bdf_disambig or uuid_disambig):
            ambig_list = ", ".join(bd_matching_bdfs) if bd_matching_bdfs else ("duplicate Bus=0x%s" % tested["bus_dev"])
            raise ValueError(
                "REFUSED: workload partial PCI address Bus=0x%s ambiguously matches multiple GPUs (%s); "
                "require full PCI BDF or GPU UUID in workload evidence to identify which GPU was tested"
                % (tested["bus_dev"], ambig_list)
            )
    if fb_total_mib is None and pre_match:
        fb_total_mib = pre_match.get("fb_total_mib")

    # Reject capacity mismatch between workload header and matched nvidia-smi GPU
    if tested.get("reported_gb") and fb_total_mib:
        nsmi_gib = _mib_to_nominal_gib(fb_total_mib)
        if abs(nsmi_gib - float(tested["reported_gb"])) > 4.0:
            raise ValueError(
                "REFUSED: workload reported %d GiB (Bus=0x%s) but nvidia-smi for %s reports %d MiB (%.1f GiB)"
                % (tested["reported_gb"], tested["bus_dev"], resolved_bdf or "target", fb_total_mib, nsmi_gib)
            )

    # Strictly separate POST-test health lines from PRE-test fallback lines.
    # Pre-test nvidia-smi can corroborate identity/capacity if needed, but NEVER substitutes for post-test health.
    if post_match is not None:
        target_nsmi_lines = list(post_match["lines"])
        post_nsmi_present = True
    elif not post_secs and nsmi_post.strip():
        target_nsmi_lines = nsmi_post.splitlines()
        post_nsmi_present = True
    else:
        target_nsmi_lines = []
        post_nsmi_present = False

    if not resolved_uuid:
        scan_lines = target_nsmi_lines if target_nsmi_lines else (nsmi_pre.splitlines() if (not pre_secs and nsmi_pre.strip()) else [])
        if scan_lines:
            found_uuids = []
            for cln in scan_lines:
                m_u = bp.R_NSMI_UUID_LINE.match(cln)
                if m_u:
                    found_uuids.append(bp.parse_gpu_uuid(m_u.group(1))["canonical"])
            if len(set(found_uuids)) > 1:
                raise ValueError("REFUSED: multiple GPU UUIDs present without GPU section headers; pass structured nvidia-smi -q")
            if len(set(found_uuids)) == 1:
                resolved_uuid = found_uuids[0]

    pre_only_nsmi_fallback = bool((not post_nsmi_present) and (pre_match is not None or bool(nsmi_pre.strip())))
    vol_uncorr = post_match.get("volatile_ecc_uncorrectable") if post_match else None
    vol_dram_corr = post_match.get("volatile_ecc_dram_correctable") if post_match else None
    vol_dram_pre = pre_match.get("volatile_ecc_dram_correctable") if pre_match else None
    dram_has_pre = bool(isinstance(vol_dram_corr, int) and isinstance(vol_dram_pre, int) and vol_dram_corr >= vol_dram_pre)
    vol_dram_run = (vol_dram_corr - vol_dram_pre) if dram_has_pre else vol_dram_corr

    vol_sram_corr = post_match.get("volatile_ecc_sram_correctable") if post_match else None
    vol_sram_pre = pre_match.get("volatile_ecc_sram_correctable") if pre_match else None
    sram_has_pre = bool(isinstance(vol_sram_corr, int) and isinstance(vol_sram_pre, int) and vol_sram_corr >= vol_sram_pre)
    vol_sram_run = (vol_sram_corr - vol_sram_pre) if sram_has_pre else vol_sram_corr

    agg_dram_corr = post_match.get("aggregate_ecc_dram_correctable") if post_match else None
    agg_sram_corr = post_match.get("aggregate_ecc_sram_correctable") if post_match else None
    agg_uncorr = post_match.get("aggregate_ecc_uncorrectable") if post_match else None
    bank_hist = dict(post_match["bank_remap_histogram"]) if (post_match and isinstance(post_match.get("bank_remap_histogram"), dict)) else None
    return {
        "resolved_bdf": resolved_bdf,
        "resolved_uuid": resolved_uuid,
        "all_bdfs": all_bdfs_sorted,
        "multi_gpu_present": multi_gpu_present,
        "tested_gpu": tested,
        "target_nsmi_section": post_match if post_match is not None else target_sec,
        "target_nsmi_lines": target_nsmi_lines,
        "nsmi_present": post_nsmi_present,
        "post_nsmi_present": post_nsmi_present,
        "pre_only_nsmi_fallback": pre_only_nsmi_fallback,
        "fb_total_mib": fb_total_mib,
        "volatile_ecc_uncorrectable": vol_uncorr,
        "volatile_ecc_dram_correctable": vol_dram_corr,
        "volatile_ecc_dram_correctable_pre": vol_dram_pre,
        "volatile_ecc_dram_correctable_run": vol_dram_run,
        "volatile_ecc_dram_has_pre": dram_has_pre,
        "volatile_ecc_sram_correctable": vol_sram_corr,
        "volatile_ecc_sram_correctable_pre": vol_sram_pre,
        "volatile_ecc_sram_correctable_run": vol_sram_run,
        "volatile_ecc_sram_has_pre": sram_has_pre,
        "aggregate_ecc_dram_correctable": agg_dram_corr,
        "aggregate_ecc_sram_correctable": agg_sram_corr,
        "aggregate_ecc_uncorrectable": agg_uncorr,
        "bank_remap_histogram": bank_hist,
    }


def _extract_diag_line_gpu_identity(
    ln: str,
) -> tuple[str | None, bool, bool, str | None, str | None, str | None]:
    """Extract (canonical_bdf, has_domain, has_func, canonical_uuid, bus_dev, gpu_idx) from an HBM_DIAG line."""
    lbdf, luuid, lidx = bp._line_gpu_identity(ln)
    has_domain = False
    has_func = False
    if lbdf is not None:
        m_ib = bp.R_INLINE_BDF.search(ln)
        raw_b = m_ib.group(0) if m_ib else ""
        has_domain = raw_b.count(":") == 2
        has_func = True
    bus_dev = _bdf_bus_dev(lbdf) if lbdf else None

    if lbdf is None:
        m_pci_nofunc = re.search(
            r"\b(?:PCI:|pci=|bdf=)((?:[0-9a-fA-F]{4,8}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?)\b",
            ln,
            re.I,
        )
        if m_pci_nofunc:
            try:
                raw_p = m_pci_nofunc.group(1)
                lbdf, has_func = _normalize_xid_bdf(raw_p)
                has_domain = raw_p.count(":") == 2
                bus_dev = _bdf_bus_dev(lbdf)
            except ValueError:
                pass
    if bus_dev is None:
        m_bus = re.search(r"\bBus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b", ln, re.I)
        if m_bus:
            bus_dev = ("%s:%s" % (m_bus.group(1), m_bus.group(2))).lower()
    return lbdf, has_domain, has_func, luuid, bus_dev, lidx


def filter_hbm_diag_lines_for_target(
    dmesg_text: str,
    *,
    target_bdf: str | None = None,
    target_bus_dev: str | None = None,
    target_gpu_uuid: str | None = None,
    multi_gpu_present: bool = False,
    host_bdfs: list[str] | set[str] | None = None,
    excluded_bdfs: list[str] | set[str] | None = None,
    excluded_uuids: list[str] | set[str] | None = None,
    ambiguous_bus_dev: bool = False,
) -> dict[str, Any]:
    """Filter HBM_DIAG map/break lines by affirmative GPU ownership (PCI BDF / Bus=0xBB:DD / UUID).

    Rejects maps owned by explicitly unselected adapters (excluded_bdfs / excluded_uuids), compares
    PCI function when both sides supply a full address, and refuses partial addresses that match
    multiple host GPUs. Target-filtered nvidia-smi telemetry is incomplete host inventory, so bare
    `GPU0` indices and unattributed HBM_DIAG lines are withheld.
    """
    want_bdf = bp.parse_bdf(target_bdf)["canonical"] if target_bdf else None
    want_bd = (_bdf_bus_dev(want_bdf) if want_bdf else None) or ((target_bus_dev or "").strip().lower() or None)
    want_uuid = bp.parse_gpu_uuid(target_gpu_uuid)["canonical"] if target_gpu_uuid else None
    excl_bdfs: set[str] = set()
    for eb in (excluded_bdfs or ()):
        try:
            excl_bdfs.add(bp.parse_bdf(eb)["canonical"])
        except ValueError:
            pass
    excl_uuids: set[str] = set()
    for eu in (excluded_uuids or ()):
        try:
            excl_uuids.add(bp.parse_gpu_uuid(eu)["canonical"])
        except ValueError:
            pass
    known_bdfs: set[str] = set(excl_bdfs)
    for hb in (host_bdfs or ()):
        try:
            known_bdfs.add(bp.parse_bdf(hb)["canonical"])
        except ValueError:
            pass
    if want_bdf:
        known_bdfs.add(want_bdf)
    ambig_bd_multi = bool(
        ambiguous_bus_dev or (want_bd and len({b for b in known_bdfs if _bdf_bus_dev(b) == want_bd}) > 1)
    )
    ambig_func_multi = bool(
        want_bdf and len({b for b in known_bdfs if b.rsplit(".", 1)[0] == want_bdf.rsplit(".", 1)[0]}) > 1
    )
    ambig_dom_multi = bool(
        want_bdf and len({b for b in known_bdfs if b.split(":", 1)[1] == want_bdf.split(":", 1)[1]}) > 1
    )

    target_lines: list[str] = []
    foreign_lines: list[str] = []
    unattributed_lines: list[str] = []
    md_status: dict[str, str] = {}
    has_any = False

    def _classify_identity(
        lbdf: str | None,
        has_domain: bool,
        has_func: bool,
        luuid: str | None,
        lbd: str | None,
        lidx: str | None,
    ) -> str:
        # A bare kernel GPU index (e.g. GPU0) without PCI BDF or UUID never proves physical adapter ownership
        has_durable_id = bool(lbdf or luuid or lbd)
        if not has_durable_id:
            return "unattributed"
        # Explicitly unselected adapter IDs from the workload inventory are ALWAYS foreign
        if lbdf and has_domain and has_func and lbdf in excl_bdfs:
            return "foreign"
        if luuid and luuid in excl_uuids:
            return "foreign"
        if want_uuid and luuid and luuid != want_uuid:
            return "foreign"
        if want_bdf and lbdf:
            if has_domain and has_func:
                return "target" if lbdf == want_bdf else "foreign"
            if has_domain and not has_func:
                if lbdf.rsplit(".", 1)[0] != want_bdf.rsplit(".", 1)[0]:
                    return "foreign"
                if ambig_func_multi:
                    if want_uuid and luuid and luuid == want_uuid:
                        return "target"
                    return "unattributed"
                return "target"
            if (not has_domain) and has_func:
                if lbdf.split(":", 1)[1] != want_bdf.split(":", 1)[1]:
                    return "foreign"
                if ambig_dom_multi or not want_bdf.startswith("0000:"):
                    if want_uuid and luuid and luuid == want_uuid:
                        return "target"
                    return "unattributed"
                return "target"
        if want_bd and lbd:
            if lbd != want_bd:
                return "foreign"
            if ambig_bd_multi:
                if want_uuid and luuid and luuid == want_uuid:
                    return "target"
                return "unattributed"
            return "target"
        if want_uuid and luuid:
            return "target" if luuid == want_uuid else "foreign"
        # Line names a GPU, but caller provided no target identity to corroborate against
        return "unattributed"

    for raw in (dmesg_text or "").splitlines():
        m = bp.R_HBM_DIAG.search(raw)
        if not m:
            continue
        has_any = True
        kind = m.group(1).lower()
        kvs = {k.lower(): v for k, v in bp.R_KV_TOKEN.findall(m.group(2))}
        md_key = kvs.get("md", "").strip().lower()
        lbdf, has_dom, has_fn, luuid, lbd, lidx = _extract_diag_line_gpu_identity(raw)
        has_line_id = bool(lbdf or luuid or lbd or lidx)

        if kind == "map":
            cls = _classify_identity(lbdf, has_dom, has_fn, luuid, lbd, lidx)
            if md_key:
                md_status[md_key] = cls
        else:
            if has_line_id:
                cls = _classify_identity(lbdf, has_dom, has_fn, luuid, lbd, lidx)
                if md_key and md_status.get(md_key) in ("foreign", "unattributed"):
                    cls = md_status[md_key]
            elif md_key and md_key in md_status:
                cls = md_status[md_key]
            else:
                cls = "unattributed"

        if cls == "target":
            target_lines.append(raw)
        elif cls == "foreign":
            foreign_lines.append(raw)
        else:
            unattributed_lines.append(raw)

    attribution_blocked = bool(has_any and not target_lines and (foreign_lines or unattributed_lines))
    return {
        "has_any_diag": has_any,
        "target_diag_lines": target_lines,
        "foreign_diag_lines": foreign_lines,
        "unattributed_diag_lines": unattributed_lines,
        "attribution_blocked": attribution_blocked,
    }


def extract_dmesg_xids(
    dmesg_text: str,
    *,
    target_bdf: str | None = None,
    target_bus_dev: str | None = None,
    multi_gpu_present: bool = False,
) -> dict[str, Any]:
    """Parse NVRM Xid events from dmesg and attribute them cleanly to the tested target GPU."""
    want_bdf = bp.parse_bdf(target_bdf)["canonical"] if target_bdf else None
    want_dbd = want_bdf.rsplit(".", 1)[0] if want_bdf else None
    want_bd = (_bdf_bus_dev(want_bdf) if want_bdf else None) or ((target_bus_dev or "").strip().lower() or None)

    target_xids: list[dict[str, Any]] = []
    other_gpu_xids: list[dict[str, Any]] = []
    unattributed_xids: list[dict[str, Any]] = []

    for raw in (dmesg_text or "").splitlines():
        ln = raw.strip()
        if not ln:
            continue
        m_pci = R_DMESG_XID_PCI.search(ln)
        if m_pci:
            try:
                xbdf, has_func = _normalize_xid_bdf(m_pci.group(1))
            except ValueError:
                xbdf, has_func = None, False
            xid_num = int(m_pci.group(2))
            detail = m_pci.group(3).lstrip(", ").strip()
            rec = {"xid": xid_num, "bdf": xbdf, "detail": detail, "line": ln}
            if want_bdf and xbdf:
                same_dev = (xbdf == want_bdf) if has_func else (xbdf.rsplit(".", 1)[0] == want_dbd)
                if same_dev:
                    target_xids.append(rec)
                else:
                    other_gpu_xids.append(rec)
            elif want_bd and xbdf:
                if _bdf_bus_dev(xbdf) == want_bd:
                    target_xids.append(rec)
                else:
                    other_gpu_xids.append(rec)
            elif want_bdf is None and want_bd is None:
                if multi_gpu_present:
                    unattributed_xids.append(rec)
                else:
                    target_xids.append(rec)
            else:
                unattributed_xids.append(rec)
            continue

        m_gen = R_DMESG_XID_GENERIC.search(ln)
        if m_gen:
            xid_num = int(m_gen.group(1))
            detail = m_gen.group(2).lstrip(", ").strip()
            rec = {"xid": xid_num, "bdf": None, "detail": detail, "line": ln}
            if multi_gpu_present:
                unattributed_xids.append(rec)
            else:
                target_xids.append(rec)
            continue

        if "fallen off the bus" in ln.lower():
            lbdf, _, _ = bp._line_gpu_identity(ln)
            rec = {"xid": 79, "bdf": lbdf, "detail": "GPU has fallen off the bus", "line": ln}
            if want_bdf and lbdf:
                if lbdf == want_bdf or lbdf.rsplit(".", 1)[0] == want_dbd:
                    target_xids.append(rec)
                else:
                    other_gpu_xids.append(rec)
            elif multi_gpu_present and lbdf is None:
                unattributed_xids.append(rec)
            else:
                target_xids.append(rec)

    remap_pending_xids = [x for x in target_xids if x["xid"] == 63]
    remap_failure_xids = [x for x in target_xids if x["xid"] == 64]
    fatal_xids = [x for x in target_xids if x["xid"] not in (63, 64)]
    fatal_unattributed = [x for x in unattributed_xids if x["xid"] not in (63,)]
    return {
        "target_xids": target_xids,
        "other_gpu_xids": other_gpu_xids,
        "unattributed_xids": unattributed_xids,
        "remap_pending_xids": remap_pending_xids,
        "remap_failure_xids": remap_failure_xids,
        "fatal_xids": fatal_xids + fatal_unattributed,
    }


def _is_64g_cmp_unlock_eligible(
    geom: float | None,
    *,
    dev_id: str | None = None,
    snapshot_already_at_ceiling: bool | None = None,
    snapshot_unlockable_gib: float | int | None = None,
) -> bool:
    """Return True ONLY when geometry AND affirmative CMP 170HX hardware evidence support 64->80 GiB unlock."""
    if geom is None or not (58.0 <= geom <= 66.0):
        return False
    did = (dev_id or "").strip().lower()
    if did in ("0x2082", "0x20b5"):
        return False
    if snapshot_already_at_ceiling is True:
        return False
    # Require affirmative device support: observed CMP 170HX DevId=0x20c2 OR decoded snapshot showing unlockable FBPs
    has_cmp_devid = (did == "0x20c2")
    has_unlockable_snap = isinstance(snapshot_unlockable_gib, (int, float)) and snapshot_unlockable_gib > 0
    return bool(has_cmp_devid or has_unlockable_snap)


def evaluate_device_health(
    report: dict[str, Any],
    *,
    xid_info: dict[str, Any] | None = None,
    volatile_ecc_uncorrectable: int | None = None,
    volatile_ecc_dram_correctable: int | None = None,
    volatile_ecc_dram_correctable_run: int | None = None,
    volatile_ecc_dram_has_pre: bool = False,
    volatile_ecc_sram_correctable: int | None = None,
    volatile_ecc_sram_correctable_run: int | None = None,
    volatile_ecc_sram_has_pre: bool = False,
    aggregate_ecc_dram_correctable: int | None = None,
    aggregate_ecc_sram_correctable: int | None = None,
    bank_remap_histogram: dict[str, int] | None = None,
    bar0_hw_ecc_confirmed: bool | None = None,
    capacity_verified: bool = True,
    geom_gib: float | None = None,
    nsmi_present: bool = True,
    pre_only_nsmi_fallback: bool = False,
    dmesg_capture_complete: bool | None = None,
    dev_id: str | None = None,
    snapshot_already_at_ceiling: bool | None = None,
    snapshot_unlockable_gib: float | int | None = None,
) -> dict[str, Any]:
    """Evaluate card health independently from memtest_vulkan's application pass banner."""
    verdict = str(report.get("verdict") or "")
    pass_evidence = bool(report.get("pass_evidence", False))
    event_count = int(report.get("event_count", 0) or 0)
    app_passed = bool(verdict == "CLEAN" and pass_evidence and event_count == 0)

    rt = report.get("runtime_context") or {}
    ecc_mode = rt.get("ecc_mode")
    rr = rt.get("hw_remapped_rows") or rt.get("remapped_rows") or {}
    remap_failure = rr.get("failure_occurred") if ("failure_occurred" in rr and rr.get("failure_occurred") is not None) else rr.get("remap_failure")
    remap_pending = rr.get("pending")
    remap_uncorr = rr.get("uncorrectable")
    remap_corr = rr.get("correctable")

    xi = xid_info or {}
    fatal_xids = list(xi.get("fatal_xids") or [])
    remap_fail_xids = list(xi.get("remap_failure_xids") or [])
    remap_pend_xids = list(xi.get("remap_pending_xids") or [])

    blockers: list[str] = []
    has_hard_fault = False
    has_remap_pending = False

    if remap_failure is True or remap_fail_xids:
        has_hard_fault = True
        blockers.append("hardware row-remapper failure occurred (remap_failure=Yes or Xid 64)")

    for fx in fatal_xids:
        has_hard_fault = True
        desc = fx.get("detail") or fx.get("line") or ""
        bdf_tag = (" [%s]" % fx["bdf"]) if fx.get("bdf") else ""
        blockers.append("target kernel Xid %d%s: %s" % (fx["xid"], bdf_tag, desc[:140]))

    if isinstance(volatile_ecc_uncorrectable, int) and volatile_ecc_uncorrectable > 0:
        has_hard_fault = True
        blockers.append("nvidia-smi volatile uncorrectable ECC errors=%d" % volatile_ecc_uncorrectable)

    if remap_pending is True or remap_pend_xids:
        has_remap_pending = True
        if isinstance(remap_uncorr, int) and remap_uncorr > 0:
            blockers.append(
                "unresolved pending uncorrectable hardware row remap (uncorrectable=%d, pending=Yes)" % remap_uncorr
            )
        else:
            corr_txt = ("correctable=%d, " % remap_corr) if isinstance(remap_corr, int) else ""
            blockers.append(
                "unresolved pending hardware row remap (%spending=Yes; GPU reset and post-reset capture required)" % corr_txt
            )

    if event_count > 0:
        has_hard_fault = True
        blockers.append("memtest_vulkan logged %d failing memory event(s) (%s)" % (event_count, verdict or "ERROR"))
    elif not app_passed:
        blockers.append("application test did not produce a verified CLEAN pass (%s)" % (verdict or "INCOMPLETE"))

    if not capacity_verified or geom_gib is None or geom_gib <= 0:
        blockers.append("GPU VRAM capacity is unverified/unknown")

    if dmesg_capture_complete is False:
        blockers.append("kernel dmesg capture boundary was lost or unavailable (ring-buffer rotation or unreadable dmesg)")
    elif dmesg_capture_complete is not True:
        blockers.append("kernel dmesg Xid evidence was not supplied (cannot confirm zero target Xids)")

    did_norm = str(dev_id or "").strip().lower()
    nsmi_telemetry_complete = False
    if nsmi_present:
        if ecc_mode == "OFF":
            nsmi_telemetry_complete = True
        elif did_norm == "0x20c2":
            # Stock CMP 170HX (0x20c2) does not expose A100 Hardware Row Remapper in nvidia-smi -q
            # (Remapped Rows reports N/A); require post-test nvidia-smi volatile ECC counter coverage
            # (or explicit Remapped Rows fields if present, which remain enforced above).
            nsmi_telemetry_complete = (
                (remap_pending is not None and remap_failure is not None)
                or (volatile_ecc_uncorrectable is not None)
            )
            if not nsmi_telemetry_complete:
                blockers.append("post-test nvidia-smi ECC health fields are missing/unknown on CMP 170HX (0x20c2)")
        else:
            nsmi_telemetry_complete = (remap_pending is not None) and (remap_failure is not None)
            if not nsmi_telemetry_complete:
                blockers.append("post-test nvidia-smi Remapped Rows health fields are missing/unknown")
    else:
        if pre_only_nsmi_fallback:
            blockers.append("post-test nvidia-smi telemetry failed (pre-test telemetry cannot prove post-workload health)")
        else:
            blockers.append("post-test nvidia-smi device-health telemetry is unavailable (Remapped Rows and ECC counters unverified)")

    health_evidence_complete = bool(nsmi_telemetry_complete and (dmesg_capture_complete is True))

    if has_hard_fault:
        status = "FAULT"
    elif has_remap_pending:
        status = "REMAP_PENDING_RESET"
    elif not app_passed or not capacity_verified or not health_evidence_complete:
        status = "UNVERIFIED"
    else:
        status = "HEALTHY"

    unlock_eligible = _is_64g_cmp_unlock_eligible(
        geom_gib if capacity_verified else None,
        dev_id=dev_id,
        snapshot_already_at_ceiling=snapshot_already_at_ceiling,
        snapshot_unlockable_gib=snapshot_unlockable_gib,
    )
    cleared = bool(
        status == "HEALTHY"
        and app_passed
        and capacity_verified
        and health_evidence_complete
        and geom_gib is not None
        and geom_gib > 0
        and not unlock_eligible
    )
    is_cmp_did = did_norm in ("0x20c2", "0x2082")
    ecc_sbe_trusted = bool(ecc_mode == "ON" and (not is_cmp_did or bar0_hw_ecc_confirmed is True))
    ecc_sbe_unmeasured_reason: str | None = None
    if ecc_mode == "OFF":
        ecc_sbe_unmeasured_reason = "ECC off, SBEs not measured"
    elif is_cmp_did and bar0_hw_ecc_confirmed is not True:
        ecc_sbe_unmeasured_reason = "CMP ECC not BAR0-confirmed, SBEs not measured"
    elif ecc_mode != "ON":
        ecc_sbe_unmeasured_reason = "ECC mode unknown, SBEs not measured"

    dram_corr_run = volatile_ecc_dram_correctable_run if volatile_ecc_dram_correctable_run is not None else volatile_ecc_dram_correctable
    sram_corr_run = volatile_ecc_sram_correctable_run if volatile_ecc_sram_correctable_run is not None else volatile_ecc_sram_correctable
    dram_scope = "during run" if volatile_ecc_dram_has_pre else "since driver load"
    sram_scope = "during run" if volatile_ecc_sram_has_pre else "since driver load"

    ecc_warnings: list[str] = []
    if isinstance(dram_corr_run, int) and dram_corr_run > 0:
        agg_txt = (", aggregate=%d" % aggregate_ecc_dram_correctable) if isinstance(aggregate_ecc_dram_correctable, int) else ""
        vol_txt = (", total volatile=%d" % volatile_ecc_dram_correctable) if (isinstance(volatile_ecc_dram_correctable, int) and volatile_ecc_dram_correctable != dram_corr_run) else ""
        ecc_warnings.append(
            "HBM DRAM ECC corrected %d volatile single-bit error(s) %s%s%s; not zero-SBE clean (check HBM clock and cooling)"
            % (dram_corr_run, dram_scope, vol_txt, agg_txt)
        )
    if isinstance(sram_corr_run, int) and sram_corr_run > 0:
        s_agg_txt = (", aggregate=%d" % aggregate_ecc_sram_correctable) if isinstance(aggregate_ecc_sram_correctable, int) else ""
        s_vol_txt = (", total volatile=%d" % volatile_ecc_sram_correctable) if (isinstance(volatile_ecc_sram_correctable, int) and volatile_ecc_sram_correctable != sram_corr_run) else ""
        ecc_warnings.append(
            "On-die SRAM ECC corrected %d volatile single-bit error(s) %s%s%s (L2/register file, not HBM)"
            % (sram_corr_run, sram_scope, s_vol_txt, s_agg_txt)
        )
    bank_hist_clean = dict(bank_remap_histogram) if isinstance(bank_remap_histogram, dict) and bank_remap_histogram else None
    bank_degraded: list[str] = []
    if bank_hist_clean:
        for bk in ("low", "none"):
            cnt = int(bank_hist_clean.get(bk) or 0)
            if cnt > 0:
                bank_degraded.append("%s=%d" % (bk, cnt))
        if bank_degraded:
            ecc_warnings.append(
                "Row Remapper bank headroom degraded (%s bank(s)); check HBM clock and cooling"
                % ", ".join(bank_degraded)
            )

    if isinstance(dram_corr_run, int) and dram_corr_run > 0:
        zero_sbe_clean: bool | None = False
    elif bank_degraded:
        zero_sbe_clean = False
    elif ecc_sbe_trusted and dram_corr_run == 0:
        zero_sbe_clean = True
    else:
        zero_sbe_clean = None

    return {
        "status": status,
        "app_passed": app_passed,
        "cleared_for_production": cleared,
        "capacity_verified": bool(capacity_verified),
        "health_evidence_complete": health_evidence_complete,
        "nsmi_present": bool(nsmi_present),
        "pre_only_nsmi_fallback": bool(pre_only_nsmi_fallback),
        "dmesg_capture_complete": dmesg_capture_complete,
        "geom_gib": geom_gib if capacity_verified else None,
        "dev_id": dev_id,
        "snapshot_already_at_ceiling": snapshot_already_at_ceiling,
        "snapshot_unlockable_gib": snapshot_unlockable_gib,
        "blockers": blockers,
        "warnings": ecc_warnings,
        "target_xids": list(xi.get("target_xids") or []),
        "other_gpu_xids": list(xi.get("other_gpu_xids") or []),
        "fatal_xids": fatal_xids,
        "volatile_ecc_uncorrectable": volatile_ecc_uncorrectable,
        "volatile_ecc_dram_correctable": volatile_ecc_dram_correctable,
        "volatile_ecc_dram_correctable_run": dram_corr_run,
        "volatile_ecc_dram_has_pre": bool(volatile_ecc_dram_has_pre),
        "volatile_ecc_sram_correctable": volatile_ecc_sram_correctable,
        "volatile_ecc_sram_correctable_run": sram_corr_run,
        "volatile_ecc_sram_has_pre": bool(volatile_ecc_sram_has_pre),
        "aggregate_ecc_dram_correctable": aggregate_ecc_dram_correctable,
        "aggregate_ecc_sram_correctable": aggregate_ecc_sram_correctable,
        "ecc_sbe_trusted": ecc_sbe_trusted,
        "ecc_sbe_unmeasured_reason": ecc_sbe_unmeasured_reason,
        "bank_remap_histogram": bank_hist_clean,
        "zero_sbe_clean": zero_sbe_clean,
    }


# ------------------------------------------------------------------ IFTTT Next-Step workflow verdict

def compute_ifttt_next_step(
    report: dict[str, Any],
    card_geom_gib: float | None = None,
    *,
    capacity_verified: bool | None = None,
    device_health: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute the structured IFTTT Next-Step workflow verdict separating app pass from device health."""
    # 0. Preserve failed operational disposition across every save/reopen round trip
    if report.get("operation_ok") is False:
        saved_ifttt = report.get("ifttt")
        if (
            isinstance(saved_ifttt, dict)
            and saved_ifttt.get("code") in ("RESTORE_FAILED", "WORKER_FAILED", "OPERATION_FAILED")
        ):
            out = dict(saved_ifttt)
            out["severity"] = "red"
            return out
        op_err = str(report.get("operation_error") or "operation failed; preserved as diagnostic evidence only")
        code = "RESTORE_FAILED" if "restore" in op_err.lower() else ("WORKER_FAILED" if "worker" in op_err.lower() else "OPERATION_FAILED")
        stage = "restore_failed" if code == "RESTORE_FAILED" else ("worker_failed" if code == "WORKER_FAILED" else "operation_failed")
        return {
            "stage": stage,
            "code": code,
            "severity": "red",
            "geom_gib": report.get("vram_gib_inferred") if "vram_gib_inferred" in report else card_geom_gib,
            "headline": "OPERATION FAILED: %s" % op_err,
            "steps": [
                "This saved record comes from a failed operation (operation_ok=false) and is NOT production clearance.",
                "Resolve the underlying operational error and capture a fresh completed run.",
            ],
        }

    verdict = str(report.get("verdict") or "")
    aspace = str(report.get("address_space") or "")
    pass_evidence = bool(report.get("pass_evidence", False))
    event_count = int(report.get("event_count", 0) or 0)
    g64 = (report.get("granularities") or {}).get("64k") or {}
    p64 = int(g64.get("unique_pages", 0) or 0)
    diag_blocked = bool(report.get("diag_attribution_blocked", False))

    rt = report.get("runtime_context") or {}
    rr = rt.get("hw_remapped_rows") or rt.get("remapped_rows") or {}
    remap_failure = rr.get("failure_occurred") if ("failure_occurred" in rr and rr.get("failure_occurred") is not None) else rr.get("remap_failure")
    remap_pending = rr.get("pending")
    remap_uncorr = rr.get("uncorrectable")
    remap_corr = rr.get("correctable")

    dh = device_health if isinstance(device_health, dict) else (report.get("device_health") if isinstance(report.get("device_health"), dict) else {})
    fatal_xids = list(dh.get("fatal_xids") or [])
    target_xids = list(dh.get("target_xids") or [])
    xid64 = any(int(x.get("xid", -1)) == 64 for x in target_xids)
    xid63 = any(int(x.get("xid", -1)) == 63 for x in target_xids)
    vol_uncorr = dh.get("volatile_ecc_uncorrectable")
    dram_corr_run = dh.get("volatile_ecc_dram_correctable_run")
    if dram_corr_run is None:
        dram_corr_run = dh.get("volatile_ecc_dram_correctable")
    dram_has_pre = bool(dh.get("volatile_ecc_dram_has_pre"))
    dram_scope = "during run" if dram_has_pre else "since driver load"
    sram_corr_run = dh.get("volatile_ecc_sram_correctable_run")
    if sram_corr_run is None:
        sram_corr_run = dh.get("volatile_ecc_sram_correctable")
    sram_has_pre = bool(dh.get("volatile_ecc_sram_has_pre"))
    sram_scope = "during run" if sram_has_pre else "since driver load"
    ecc_sbe_trusted = bool(dh.get("ecc_sbe_trusted"))
    ecc_sbe_unmeasured_reason = dh.get("ecc_sbe_unmeasured_reason")
    bank_hist = dh.get("bank_remap_histogram") if isinstance(dh.get("bank_remap_histogram"), dict) else None
    bank_degraded = bool(bank_hist and (int(bank_hist.get("low") or 0) > 0 or int(bank_hist.get("none") or 0) > 0))
    has_hbm_sbe_caution = (isinstance(dram_corr_run, int) and dram_corr_run > 0) or bank_degraded
    has_sram_sbe_caution = isinstance(sram_corr_run, int) and sram_corr_run > 0
    dmesg_complete = dh.get("dmesg_capture_complete")
    health_complete = dh.get("health_evidence_complete")
    dev_id = dh.get("dev_id")
    snap_at_ceiling = dh.get("snapshot_already_at_ceiling")
    snap_unlockable_gib = dh.get("snapshot_unlockable_gib")

    if capacity_verified is None:
        if "capacity_verified" in report:
            cap_ok = bool(report.get("capacity_verified"))
        else:
            cap_ok = (card_geom_gib is not None and float(card_geom_gib) > 0) or (
                report.get("vram_gib") is not None and float(report.get("vram_gib") or 0.0) > 0
            )
    else:
        cap_ok = bool(capacity_verified)

    if not cap_ok:
        geom: float | None = None
    elif card_geom_gib is not None:
        geom = float(card_geom_gib) if float(card_geom_gib) > 0 else None
    else:
        raw_g = report.get("vram_gib_inferred") if "vram_gib_inferred" in report else report.get("vram_gib")
        geom = float(raw_g) if (raw_g is not None and float(raw_g) > 0) else None
    if geom is None:
        cap_ok = False
    geom_label = ("%.0f GiB" % geom) if (geom is not None and geom > 0) else "unknown GiB"

    # 1. Hard stop: remap bank failure, Xid 64, >512 pages (32 MiB GA100 limit), or scattered/widespread faults
    if (
        remap_failure is True
        or xid64
        or (event_count > 0 and (p64 > bp.GA100_DRIVER_MAX_BLACKLIST_PAGES or verdict == "WIDESPREAD_OR_SCATTERED"))
    ):
        reasons = []
        if remap_failure is True or xid64:
            reasons.append("hardware row-remapper reported remap_failure=Yes / Xid 64 (spare rows exhausted)")
        if p64 > bp.GA100_DRIVER_MAX_BLACKLIST_PAGES:
            reasons.append("%d x 64 KiB pages exceeds GA100 %d-page (32 MiB) retirement limit" % (p64, bp.GA100_DRIVER_MAX_BLACKLIST_PAGES))
        if verdict == "WIDESPREAD_OR_SCATTERED":
            reasons.append("errors are scattered across HBM (not fenceable by page retirement)")
        return {
            "stage": "topology_review",
            "code": "FBP_FUSE_LAST_RESORT",
            "severity": "red",
            "geom_gib": geom,
            "headline": "Fault exceeds 512-page retirement cap or HW remap failed (%s); inspect HBM stack topology before FBP fuse." % "; ".join(reasons),
            "steps": [
                "Run `cimp mem topo <snapshot.json>` to inspect GA100 physical HBM2e stacks (Site 0..5) and active vs defective FBPs.",
                "Verify HBM thermal (<75 C), power delivery (HBMVDD), and stock clocks before blaming silicon.",
                "Only consider a last-resort FBP-disable fuse plan after confirming the fault is confined to one FBP pair and even/odd balance holds.",
            ],
        }

    # 2. Fatal device health fault during run (non-63 target Xids like Xid 79 / 48 / 94 / 95, or volatile uncorrectable ECC > 0)
    if fatal_xids or (isinstance(vol_uncorr, int) and vol_uncorr > 0):
        fault_notes = []
        for fx in fatal_xids:
            detail = fx.get("detail") or ""
            fault_notes.append("Xid %d%s" % (fx["xid"], (": " + detail[:80]) if detail else ""))
        if isinstance(vol_uncorr, int) and vol_uncorr > 0:
            fault_notes.append("volatile uncorrectable ECC=%d" % vol_uncorr)
        return {
            "stage": "device_health_fault",
            "code": "DEVICE_HEALTH_FAULT",
            "severity": "red",
            "geom_gib": geom,
            "headline": "CARD NOT CLEARED: serious GPU device fault recorded during run (%s), even if application output passed." % "; ".join(fault_notes),
            "steps": [
                "Do NOT clear this card for production or advance fuse state based on this run.",
                "Inspect kernel dmesg Xids, PCIe link/power stability, thermals, and `nvidia-smi -q` ECC/Remapped Rows counters.",
                "Cold-boot/reset the card and capture a clean, fault-free 5-minute run with zero fatal Xids and zero uncorrectable ECC errors.",
            ],
        }

    # 3. Incomplete capture, unparsed errors, failed HBM_DIAG mapping, or foreign-GPU HBM_DIAG map rejected
    if (
        verdict in ("NO_ADDRESSES_PARSED", "INSUFFICIENT_EVIDENCE")
        or aspace == "mapping_failed"
        or (verdict == "CLEAN" and not pass_evidence)
        or (event_count > 0 and diag_blocked)
    ):
        if event_count > 0 and diag_blocked:
            return {
                "stage": "capture",
                "code": "ITERATE_CAPTURE",
                "severity": "red",
                "geom_gib": geom,
                "headline": "LOGICAL FAILURE OBSERVED, PHYSICAL MAP WITHHELD: HBM_DIAG map(s) belonged to a different or unattributed GPU; retirement advice withheld.",
                "steps": [
                    "Logical memory error(s) were preserved in this report without assigning a foreign GPU's physical HBM page.",
                    "Capture same-run `HBM_DIAG` kernel trace lines attributed to the tested GPU's BDF and re-run triage before exporting any page retirement kit.",
                ],
            }
        return {
            "stage": "capture",
            "code": "ITERATE_CAPTURE",
            "severity": "cyan" if verdict == "INSUFFICIENT_EVIDENCE" else "red",
            "geom_gib": geom,
            "headline": ("%s: capture is incomplete or unmapped (%s / %s); run a full 5-minute memtest_vulkan pass or attach HBM_DIAG." % ("INSUFFICIENT EVIDENCE" if verdict == "INSUFFICIENT_EVIDENCE" else "INCOMPLETE CAPTURE", verdict or "unknown", aspace or "unknown")),
            "steps": [
                "Run a full 5-minute `cimp mem run` pass until `Standard 5-minute test PASSed!` or failing offsets are logged.",
                "If mapping failed, capture `memtest_vulkan` output and `dmesg | grep HBM_DIAG` from the exact same run and pass `--diag-log`.",
                "Do not advance to 80 GiB unlock or page retirement on an incomplete capture.",
            ],
        }

    # 4. Clean application pass (0 errors + pass_evidence=True)
    if verdict == "CLEAN" and pass_evidence and event_count == 0:
        # 4a. ANY unresolved pending HW row remap (correctable OR uncorrectable, or Xid 63) prevents clearance
        if remap_pending is True or xid63:
            has_uncorr = isinstance(remap_uncorr, int) and remap_uncorr > 0
            if has_uncorr:
                return {
                    "stage": "hw_remap_reset",
                    "code": "RESET_TO_ACTIVATE_HW_REMAP",
                    "severity": "red",
                    "geom_gib": geom,
                    "uncorrectable_pending": True,
                    "headline": "CARD NOT CLEARED: GA100 Hardware Row Remap Pending with %d uncorrectable remapped row(s); cold-boot/reset GPU and re-verify before clearance." % remap_uncorr,
                    "steps": [
                        "An uncorrectable row remap is pending activation in InfoROM RRL (Uncorrectable: %d, Pending: Yes)." % remap_uncorr,
                        "Cold-boot or reset the GPU once so the hardware swaps in an on-die spare row.",
                        "Re-run a full 5-minute `cimp mem run` after the reset and verify Pending: No, Failure: No, 0 fatal Xids, and 0 volatile uncorrectable ECC errors.",
                    ],
                }
            corr_note = (" (%d correctable remapped row(s) queued)" % remap_corr) if isinstance(remap_corr, int) and remap_corr > 0 else ""
            return {
                "stage": "hw_remap_reset",
                "code": "RESET_TO_ACTIVATE_HW_REMAP",
                "severity": "yellow",
                "geom_gib": geom,
                "uncorrectable_pending": False,
                "headline": "Memtest PASSed with GA100 Hardware Row Remap Pending%s; reset or cold-boot GPU once to activate physical spare row." % corr_note,
                "steps": [
                    "GA100 Hardware Row Remapper logged weak row(s) into the InfoROM RRL table (Pending: Yes, Failure: No, Uncorrectable: 0).",
                    "Cold-boot or reset the GPU once so the hardware swaps in on-die spare rows (up to 8 per bank across 640 banks) with zero driver patches and full 80 GiB intact.",
                    "Re-run `cimp mem run` after the reset to confirm Pending: No and a clean pass.",
                ],
            }

        # 4b. Broken kernel dmesg capture boundary (ring-buffer wrap or unreadable dmesg) withholds ALL clearance/unlock advice
        if dmesg_complete is False:
            return {
                "stage": "verify_health",
                "code": "HEALTH_EVIDENCE_INCOMPLETE",
                "severity": "yellow",
                "geom_gib": geom,
                "headline": "Application test PASSed (0 errors), but kernel dmesg capture boundary was lost or unavailable; clearance withheld.",
                "steps": [
                    "The kernel log rotated past the pre-run boundary (or dmesg could not be read), so Xid coverage for the run interval is incomplete.",
                    "Re-run `cimp mem run` with readable dmesg and full pre/post `nvidia-smi -q` telemetry before clearing the card.",
                ],
            }

        # 4c. Unverified / unknown VRAM capacity -> withhold hardware-change and clearance recommendations
        if not cap_ok or geom is None or geom <= 0:
            return {
                "stage": "verify_capacity",
                "code": "CAPACITY_UNVERIFIED",
                "severity": "yellow",
                "geom_gib": None,
                "headline": "Application test PASSed (0 errors), but GPU VRAM capacity is unverified; hardware-change and clearance recommendations withheld.",
                "steps": [
                    "Provide verified capacity via `nvidia-smi -q`, a full `memtest_vulkan` header log, a matching `--snapshot`, or explicit `--vram-gib`.",
                    "Do not advance to an 80 GiB unlock or mark the card production-cleared until active VRAM geometry is confirmed.",
                ],
            }

        # 4d. BOTH hardware-change recommendations AND production clearance REQUIRE affirmative verified health evidence
        if health_complete is not True:
            return {
                "stage": "verify_health",
                "code": "HEALTH_EVIDENCE_INCOMPLETE",
                "severity": "yellow",
                "geom_gib": geom,
                "headline": "Application test PASSed on %s (0 errors), but post-test device-health telemetry (nvidia-smi + confirmed kernel dmesg Xid coverage) is unavailable or incomplete; clearance and hardware-change advice withheld." % geom_label,
                "steps": [
                    "Supply post-test `nvidia-smi -q` telemetry confirming Remapped Rows Pending: No and Failure: No AND confirmed kernel `dmesg` Xid coverage.",
                    "The application pass is preserved, but verified health evidence is required before clearing a card or recommending a fuse unlock.",
                ],
            }

        # 4e. Clean verified 64 GiB unlock-eligible CMP 170HX baseline -> unlock to 80 GiB / native A100 and re-test
        if _is_64g_cmp_unlock_eligible(
            geom,
            dev_id=dev_id,
            snapshot_already_at_ceiling=snap_at_ceiling,
            snapshot_unlockable_gib=snap_unlockable_gib,
        ):
            if has_hbm_sbe_caution or has_sram_sbe_caution:
                notes_64 = []
                if isinstance(dram_corr_run, int) and dram_corr_run > 0:
                    notes_64.append("%d volatile HBM DRAM ECC SBE(s) %s" % (dram_corr_run, dram_scope))
                if bank_degraded and bank_hist:
                    notes_64.append("bank headroom low=%d/none=%d" % (int(bank_hist.get("low") or 0), int(bank_hist.get("none") or 0)))
                if has_sram_sbe_caution:
                    notes_64.append("%d on-die SRAM ECC SBE(s) %s" % (sram_corr_run, sram_scope))
                return {
                    "stage": "unlock_80gb",
                    "code": "UNLOCK_READY_RETEST_80GB",
                    "severity": "yellow",
                    "geom_gib": geom,
                    "headline": "%s baseline passed with %s (0 DBEs); check HBM clock and cooling before or after 80 GiB / native A100 unlock and re-test." % (geom_label, " and ".join(notes_64)),
                    "steps": [
                        "Keep this card-bound private (0600) receipt (including volatile ECC SBE counts) as your pre-unlock 64 GiB baseline.",
                        "Proceed to the 80 GiB FBP unlock (or full native A100 conversion with col_ecc + col_row_remap + InfoROM EEN/ECC/RRL).",
                        "After cold-booting on 80 GiB geometry, re-run `cimp mem run` and verify volatile DRAM SBEs settle to 0.",
                    ],
                }
            return {
                "stage": "unlock_80gb",
                "code": "UNLOCK_READY_RETEST_80GB",
                "severity": "green",
                "geom_gib": geom,
                "headline": "Clean %s HBM baseline verified (0 errors, confirmed CMP 170HX device + healthy telemetry); proceed to 80 GiB / native A100 unlock, then re-run cimp mem run on 80 GiB." % geom_label,
                "steps": [
                    "Keep this card-bound private (0600) receipt as your pre-unlock 64 GiB baseline.",
                    "Proceed to the 80 GiB FBP unlock (or full native A100 conversion with col_ecc + col_row_remap + InfoROM EEN/ECC/RRL).",
                    "After cold-booting on 80 GiB geometry, re-run `cimp mem run` and compare against this baseline receipt.",
                ],
            }

        # 4f/4g. Clean verified 80 GiB+ or other verified ceiling geometry.
        # HBM verdict uses DRAM correctable SBEs only; on-die SRAM SBEs are reported separately.
        # Only claim "0 volatile DRAM ECC SBEs" when ECC is ON and (on CMP DIDs) BAR0-confirmed.
        clean_code = "VERIFIED_CLEAN_80GB" if geom >= 76.0 else "VERIFIED_CLEAN"
        if has_hbm_sbe_caution:
            caution_parts = []
            if isinstance(dram_corr_run, int) and dram_corr_run > 0:
                caution_parts.append("%d volatile HBM DRAM ECC corrected SBE(s) %s" % (dram_corr_run, dram_scope))
            if bank_degraded and bank_hist:
                caution_parts.append(
                    "bank headroom low=%d/none=%d" % (int(bank_hist.get("low") or 0), int(bank_hist.get("none") or 0))
                )
            if has_sram_sbe_caution:
                caution_parts.append("%d on-die SRAM ECC SBE(s) %s" % (sram_corr_run, sram_scope))
            return {
                "stage": "complete",
                "code": clean_code,
                "severity": "yellow",
                "geom_gib": geom,
                "headline": "Memtest passed on %s with %s (0 DBEs, Pending: No); not zero-SBE clean, check HBM clock and cooling or re-test before calling spotless."
                % (geom_label, " and ".join(caution_parts)),
                "steps": [
                    "Run `nvidia-smi -q -d ECC,ROW_REMAPPER,TEMPERATURE,CLOCK` to inspect HBM DRAM SBE counts, HBM clock, bank remap histogram, and thermals.",
                    "Re-run a 5-minute `cimp mem run` at stock HBM clocks to confirm volatile DRAM SBEs settle to 0 before HBM overclocking or production sign-off.",
                    "Archive the card-bound private (0600) receipt with the ECC SBE count for provenance.",
                ],
            }
        if has_sram_sbe_caution:
            dram_note = "0 DRAM SBEs, " if (ecc_sbe_trusted and dram_corr_run == 0) else ""
            return {
                "stage": "complete",
                "code": clean_code,
                "severity": "yellow",
                "geom_gib": geom,
                "headline": "Memtest passed on %s HBM (%s0 DBEs, Pending: No), but on-die SRAM ECC corrected %d volatile SBE(s) %s (L2/register file, not HBM); check GPU core clock/voltage and cooling."
                % (geom_label, dram_note, sram_corr_run, sram_scope),
                "steps": [
                    "On-die SRAM SBEs reflect L2 cache or register-file ECC corrections rather than HBM memory.",
                    "Inspect GPU core clock/voltage offset and GPU core thermals, then re-run `cimp mem run`.",
                    "Archive the card-bound private (0600) receipt for provenance.",
                ],
            }
        if ecc_sbe_trusted and dram_corr_run == 0:
            sbe_note = ", 0 volatile DRAM ECC SBEs"
        elif ecc_sbe_unmeasured_reason and (rt.get("ecc_mode") is not None or did_norm in ("0x20c2", "0x2082")):
            sbe_note = ", %s" % ecc_sbe_unmeasured_reason
        else:
            sbe_note = ""
        if geom >= 76.0:
            return {
                "stage": "complete",
                "code": "VERIFIED_CLEAN_80GB",
                "severity": "green",
                "geom_gib": geom,
                "headline": "Verified CLEAN on %s HBM geometry (0 failing addresses%s, pass banner confirmed, healthy device telemetry); card cleared for production." % (geom_label, sbe_note),
                "steps": [
                    "Archive the card-bound private (0600) receipt for provenance.",
                    "No software page retirement or FBP fuse work is needed.",
                ],
            }

        return {
            "stage": "complete",
            "code": "VERIFIED_CLEAN",
            "severity": "green",
            "geom_gib": geom,
            "headline": "Verified CLEAN on %s HBM geometry (0 failing addresses%s, pass banner confirmed, healthy device telemetry); card cleared for production (64->80 GiB CMP unlock does not apply)." % (geom_label, sbe_note),
            "steps": [
                "Archive the card-bound private (0600) receipt for provenance.",
                "No software page retirement or FBP fuse work is needed.",
            ],
        }

    # 5. Localized retireable faults (<= 512 x 64 KiB pages)
    if p64 <= bp.GA100_DRIVER_MAX_BLACKLIST_PAGES and (
        verdict in ("FIXED_SINGLE_BIT", "LOCALIZED_MULTI_BIT", "LOCALIZED_CLUSTER") or event_count > 0
    ):
        need_diag = (aspace == "vulkan_buffer_offset")
        steps = []
        if need_diag:
            steps.append("Attach same-run `HBM_DIAG` dmesg mapping (`cimp mem --diag-log ...`) to convert Vulkan buffer offsets into physical 64 KiB HBM pages.")
        steps.extend([
            "For cards staying on CMP 170HX (0x20C2, where HW ECC and Row Remapper are fused off): export the 64 KiB retirement kit (`cimp mem --export-kit`), rebuild/load the patched driver, and re-run `cimp mem run` comparing against baseline until CLEAN.",
            "For cards converting to native A100 (0x20B5 + col_ecc + col_row_remap + InfoROM EEN/ECC/RRL): HW SEC-DED ECC + Row Remapper can self-heal isolated weak rows via memtest_vulkan soak + 1 GPU reset (up to 8 spare rows/bank, zero driver patches, full 80 GiB intact).",
        ])
        return {
            "stage": "retire_pages",
            "code": "RETIRE_64K_PAGES",
            "severity": "yellow",
            "geom_gib": geom,
            "headline": "Localized HBM fault (%s: %d x 64 KiB page(s) <= %d cap); retire 64 KiB pages or self-heal via native A100 HW row remapper."
            % (verdict, p64, bp.GA100_DRIVER_MAX_BLACKLIST_PAGES),
            "steps": steps,
        }

    return {
        "stage": "capture",
        "code": "ITERATE_CAPTURE",
        "severity": "cyan",
        "geom_gib": geom,
        "headline": "Re-run `cimp mem run` with a complete 5-minute pass to confirm HBM state.",
        "steps": [
            "Run `cimp mem run` and verify pre/post nvidia-smi -q telemetry and pass banner.",
        ],
    }


def format_ifttt_lines(ifttt: dict[str, Any]) -> list[str]:
    lines = [
        "IFTTT Next Step [%s | stage=%s]: %s"
        % (ifttt.get("code", "?"), ifttt.get("stage", "?"), ifttt.get("headline", "")),
    ]
    for idx, step in enumerate(ifttt.get("steps") or [], 1):
        lines.append("  %d. %s" % (idx, step))
    return lines


# ------------------------------------------------------------------ remote PTY, ordinary SSH, and guarded temp-driver wrappers

REMOTE_PTY_EXEC_PY = r'''
import errno, fcntl, json, os, pty, re, select, signal, subprocess, sys, termios, time

bin_path = sys.argv[1]
timeout_s = float(sys.argv[2])
out_log = sys.argv[3]
meta_path = sys.argv[4]
target_bdf = sys.argv[5].strip().lower() if len(sys.argv) > 5 else ""
pass_re = re.compile(r"Standard\s+5-minute\s+test\s+PASSed!", re.I)
prompt_re = re.compile(r"Override\s+index\s+to\s+test\s*:", re.I)
dev_re = re.compile(r"^\s*(\d+):\s*Bus=0x([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\b", re.I)

def target_bus_dev(bdf):
    if not bdf:
        return ""
    parts = bdf.split(":")
    if len(parts) == 3:
        return "%s:%s" % (parts[1].lower(), parts[2].split(".")[0].lower())
    if len(parts) == 2:
        return "%s:%s" % (parts[0].lower(), parts[1].split(".")[0].lower())
    return ""

want_bd = target_bus_dev(target_bdf)

def pgid_alive(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

master_fd, slave_fd = pty.openpty()
chunks = []
start = time.monotonic()
passed = False
timed_out = False
term_stage = "natural"
prompt_handled = False
sel_idx = None
sel_bd = None
sel_err = ""

def _attach_ctty():
    os.setsid()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
    except OSError:
        pass

proc = subprocess.Popen(
    [bin_path],
    stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
    preexec_fn=_attach_ctty, close_fds=True,
)
os.close(slave_fd)
try:
    pgid = os.getpgid(proc.pid)
except ProcessLookupError:
    pgid = proc.pid

def drain_once(wait_s):
    try:
        r, _, _ = select.select([master_fd], [], [], max(0.0, wait_s))
    except (ValueError, OSError):
        return False
    if not r:
        return True
    try:
        d = os.read(master_fd, 4096)
    except OSError as e:
        if e.errno in (errno.EIO, errno.EBADF):
            return False
        raise
    if not d:
        return False
    chunks.append(d)
    txt_d = d.decode("utf-8", errors="replace")
    sys.stdout.write(txt_d)
    sys.stdout.flush()
    if os.environ.get("CIMP_MEM_STREAM_STDERR") == "1":
        try:
            sys.stderr.write(txt_d)
            sys.stderr.flush()
        except Exception:
            pass
    return True

def wait_grp(grace):
    dl = time.monotonic() + grace
    ok_fd = True
    while time.monotonic() < dl:
        if ok_fd:
            ok_fd = drain_once(min(0.05, max(0.0, dl - time.monotonic())))
        else:
            time.sleep(0.05)
        if proc.poll() is not None and not pgid_alive(pgid):
            return True
    return proc.poll() is not None and not pgid_alive(pgid)

cancelled = False
def _on_cancel(_signum, _frame):
    global cancelled
    cancelled = True
signal.signal(signal.SIGTERM, _on_cancel)
signal.signal(signal.SIGINT, _on_cancel)

try:
    dl = start + max(0.5, timeout_s)
    pty_open = True
    stop = False
    while True:
        if cancelled:
            stop = True
            break
        rem = dl - time.monotonic()
        if rem <= 0:
            timed_out = True
            stop = True
            break
        if pty_open:
            pty_open = drain_once(min(0.1, rem))
            cur_text = b"".join(chunks).decode("utf-8", errors="replace")
            if not prompt_handled and prompt_re.search(cur_text):
                prompt_handled = True
                listed = []
                for ln in cur_text.splitlines():
                    m = dev_re.match(ln.strip())
                    if m:
                        listed.append((int(m.group(1)), ("%s:%s" % (m.group(2), m.group(3))).lower()))
                if not listed:
                    sel_err = "REFUSED: multi-GPU prompt without parsable Vulkan devices"
                    stop = True
                    break
                if not want_bd:
                    sel_err = "REFUSED: multiple Vulkan GPUs detected (%s); pass --bdf to select target GPU" % ", ".join("%d=0x%s" % (i, b) for i, b in listed)
                    stop = True
                    break
                matches = [i for i, b in listed if b == want_bd]
                if len(matches) == 1:
                    sel_idx = matches[0]
                    sel_bd = want_bd
                    try:
                        os.write(master_fd, ("%d\n" % sel_idx).encode("ascii"))
                    except OSError:
                        sel_err = "REFUSED: failed sending device index %s to prompt" % sel_idx
                        stop = True
                        break
                else:
                    sel_err = "REFUSED: target BDF %s (Bus=0x%s) matched %d Vulkan devices (%s)" % (
                        target_bdf, want_bd, len(matches), ", ".join("%d=0x%s" % (i, b) for i, b in listed)
                    )
                    stop = True
                    break
            if not passed and pass_re.search(cur_text):
                passed = True
                stop = True
                break
        else:
            if proc.poll() is not None and not pgid_alive(pgid):
                break
            time.sleep(0.05)
        if proc.poll() is not None and not pgid_alive(pgid):
            while pty_open:
                pty_open = drain_once(0.02)
            break

    if stop:
        try:
            os.write(master_fd, b"\x03")
        except OSError:
            pass
        if wait_grp(2.0):
            term_stage = "ctrl_c"
        else:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
            if wait_grp(3.0):
                term_stage = "sigterm_pg"
            else:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
                wait_grp(2.0)
                term_stage = "sigkill_pg"
    rc = proc.wait(timeout=5.0)
    for _ in range(10):
        if not drain_once(0.01):
            break
finally:
    try:
        os.close(master_fd)
    except OSError:
        pass

text = b"".join(chunks).decode("utf-8", errors="replace")
with open(out_log, "w", encoding="utf-8") as fh:
    fh.write(text)
with open(meta_path, "w", encoding="utf-8") as fh:
    json.dump({
        "returncode": rc,
        "passed_banner_seen": passed or bool(pass_re.search(text)),
        "timed_out": timed_out,
        "elapsed_s": round(time.monotonic() - start, 3),
        "termination_stage": term_stage,
        "selected_device_index": sel_idx,
        "selected_bus_dev": sel_bd,
        "selection_error": sel_err,
    }, fh, sort_keys=True)
'''


SSH_MEM_RUNNER_PY = r'''
import base64, fcntl, hashlib, json, os, shutil, stat, subprocess, sys, tempfile

SENTINEL = "__CIMP_MEM_RUN_JSON__:"
WANT_SHA = "eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760"
WANT_SZ = 846136

bdf = sys.argv[1]
raw_bin = sys.argv[2]
duration_s = sys.argv[3]
allow_unpinned = (sys.argv[4] == "1")
vk_dir_arg = sys.argv[5]
pty_b64 = sys.argv[6]

burn_lock = os.environ.get("VFI_BURN_LOCK", "/run/lock/vfi-burn.lock")
pico_lock = os.environ.get("VFI_PICO_LOCK", "/run/lock/vfi-pico.lock")

def emit(obj):
    print(SENTINEL + json.dumps(obj, sort_keys=True))

def dmesg_delta(pre_lines, post_lines, pre_ok, post_ok):
    if not pre_ok or not post_ok:
        return (list(post_lines) if post_ok else []), False, False, False
    if not pre_lines:
        return list(post_lines), True, False, False
    n_pre, n_post = len(pre_lines), len(post_lines)
    if n_post >= n_pre and post_lines[:n_pre] == pre_lines:
        return list(post_lines[n_pre:]), True, False, False
    for k in range(min(n_pre, n_post), 0, -1):
        if pre_lines[n_pre - k:] == post_lines[:k]:
            return list(post_lines[k:]), True, True, False
    return list(post_lines), False, True, True

def lock_one(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: " + path)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        emit({"ok": False, "lock_busy": True, "errors": ["REFUSED: canonical lock busy: " + path]})
        sys.exit(75)
    except Exception as exc:
        os.close(fd)
        emit({"ok": False, "errors": ["REFUSED: lock error on " + path + ": " + str(exc)]})
        sys.exit(1)
    return fd

fd_b = lock_one(burn_lock)
try:
    fd_p = lock_one(pico_lock)
except BaseException:
    os.close(fd_b)
    raise

wd = tempfile.mkdtemp(prefix="cimp-mem-ssh-")
try:
    os.chmod(wd, 0o700)
    resolved_bin = raw_bin
    if "/" not in raw_bin:
        found = shutil.which(raw_bin)
        if not found:
            emit({"ok": False, "errors": ["REFUSED: memtest_vulkan binary not found on target PATH: " + raw_bin]})
            sys.exit(1)
        resolved_bin = found
    resolved_bin = os.path.abspath(resolved_bin)
    if not os.path.isfile(resolved_bin):
        emit({"ok": False, "errors": ["REFUSED: memtest_vulkan binary missing on target: " + resolved_bin]})
        sys.exit(1)
    h = hashlib.sha256()
    sz = 0
    with open(resolved_bin, "rb") as fh:
        for blk in iter(lambda: fh.read(65536), b""):
            h.update(blk)
            sz += len(blk)
    got_sha = h.hexdigest().lower()
    pinned_ok = (got_sha == WANT_SHA and sz == WANT_SZ)
    if not allow_unpinned and not pinned_ok:
        emit({"ok": False, "errors": ["REFUSED: memtest_vulkan SHA-256 mismatch on target (%s / %d)" % (got_sha, sz)]})
        sys.exit(1)

    run_env = dict(os.environ)
    vk_dir = vk_dir_arg
    if not vk_dir and os.path.isfile("/opt/a1-media-test/vk615/libEGL_nvidia.so.0"):
        vk_dir = "/opt/a1-media-test/vk615"
    if vk_dir and os.path.isfile(os.path.join(vk_dir, "libEGL_nvidia.so.0")):
        icd_p = os.path.join(wd, "vk_egl_icd.json")
        egl_p = os.path.join(wd, "egl_vendor_nvidia.json")
        lib_p = os.path.join(os.path.abspath(vk_dir), "libEGL_nvidia.so.0")
        with open(icd_p, "w", encoding="utf-8") as fh:
            json.dump({"file_format_version": "1.0.1", "ICD": {"library_path": lib_p, "api_version": "1.4.351"}}, fh)
        with open(egl_p, "w", encoding="utf-8") as fh:
            json.dump({"file_format_version": "1.0.0", "ICD": {"library_path": lib_p}}, fh)
        run_env["VK_DRIVER_FILES"] = icd_p
        run_env["VK_ICD_FILENAMES"] = icd_p
        run_env["__EGL_VENDOR_LIBRARY_FILENAMES"] = egl_p
        prev_ld = run_env.get("LD_LIBRARY_PATH", "")
        run_env["LD_LIBRARY_PATH"] = (vk_dir + ":" + prev_ld) if prev_ld else vk_dir

    _proc_mods_p = os.environ.get("CIMP_MEM_PROC_MODULES", "/proc/modules")
    _nv_loaded = None
    try:
        with open(_proc_mods_p, encoding="utf-8", errors="replace") as _mf:
            _nv_loaded = any(ln.split(" ", 1)[0] == "nvidia" for ln in _mf)
    except OSError:
        _nv_loaded = None
    if _nv_loaded is False:
        _cmd_p = os.environ.get("CIMP_MEM_PROC_CMDLINE") or os.environ.get("CIMP_PROC_CMDLINE") or "/proc/cmdline"
        _raw_cmd = ""
        try:
            _raw_cmd = open(_cmd_p, encoding="utf-8", errors="replace").read()
        except OSError:
            _raw_cmd = ""
        _active_bl = None
        _ci, _cn = 0, len(_raw_cmd)
        while _ci < _cn:
            while _ci < _cn and _raw_cmd[_ci].isspace():
                _ci += 1
            if _ci >= _cn:
                break
            _inq, _cs = False, _ci
            while _ci < _cn:
                _ch = _raw_cmd[_ci]
                if _ch == '"':
                    _inq = not _inq
                    _ci += 1
                    continue
                if not _inq and _ch.isspace():
                    break
                _ci += 1
            _tok = _raw_cmd[_cs:_ci]
            if _tok == "--":
                break
            if len(_tok) >= 2 and _tok[0] == '"' and _tok[-1] == '"':
                _tok = _tok[1:-1]
            _eq = _tok.find("=")
            if _eq >= 0 and _tok[:_eq].replace("-", "_") == "module_blacklist":
                _val = _tok[_eq + 1:]
                if len(_val) >= 2 and _val[0] == '"' and _val[-1] == '"':
                    _val = _val[1:-1]
                _active_bl = _val
        _bl_set = set(x for x in (_active_bl or "").split(",") if x)
        _blocked = [m for m in ("nvidia", "nvidia_uvm") if m in _bl_set]
        if _blocked:
            emit({
                "ok": False,
                "driver_not_loaded": True,
                "cmdline_module_blacklist": _blocked,
                "errors": [
                    "REFUSED: nvidia kernel module is not loaded in /proc/modules; kernel command line module_blacklist= blocks %s "
                    "(manual modprobe/insmod and --temp-driver fail with Operation not permitted until reboot). "
                    "Boot an entry that uses modprobe.blacklist= instead, or boot the normal NVIDIA driver entry."
                    % ", ".join(_blocked)
                ],
            })
            sys.exit(1)

    def run_nsmi():
        if not shutil.which("nvidia-smi"):
            return ""
        cmd = ["nvidia-smi", "-q"] + (["-i", bdf] if bdf else [])
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return p.stdout if p.returncode == 0 else ""

    def run_dmesg():
        if not shutil.which("dmesg"):
            return [], False
        p = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
        return ((p.stdout or "").splitlines(), True) if p.returncode == 0 else ([], False)

    pre_nsmi = run_nsmi()
    pre_dm, pre_dm_ok = run_dmesg()

    pty_p = os.path.join(wd, "pty_exec.py")
    with open(pty_p, "w", encoding="utf-8") as fh:
        fh.write(base64.b64decode(pty_b64).decode("utf-8"))
    log_p = os.path.join(wd, "m.log")
    meta_p = os.path.join(wd, "m.json")
    p_pty = subprocess.run(
        ["python3", pty_p, resolved_bin, duration_s, log_p, meta_p, bdf],
        env=run_env,
        capture_output=True,
        text=True,
        check=False,
    )

    post_nsmi = run_nsmi()
    post_dm, post_dm_ok = run_dmesg()
    delta_dm, dm_complete, dm_rot, dm_lost = dmesg_delta(pre_dm, post_dm, pre_dm_ok, post_dm_ok)

    mem_log = ""
    log_file_ok = False
    if os.path.exists(log_p):
        try:
            mem_log = open(log_p, encoding="utf-8", errors="replace").read()
            log_file_ok = True
        except OSError:
            mem_log = ""
    pty_stdout = p_pty.stdout or ""
    used_stdout_fallback = False
    if (not mem_log) and pty_stdout:
        mem_log = pty_stdout
        used_stdout_fallback = True
    meta = {}
    meta_err = ""
    meta_loaded = False
    if os.path.exists(meta_p):
        try:
            raw_m = json.loads(open(meta_p, encoding="utf-8").read())
            if isinstance(raw_m, dict):
                meta = raw_m
                meta_loaded = True
            else:
                meta_err = "PTY helper metadata is not a JSON object"
        except (OSError, ValueError, json.JSONDecodeError) as e:
            meta_err = "PTY helper metadata unreadable: %s" % e
    else:
        meta_err = "PTY helper did not write worker status file"

    rc_val = meta.get("returncode")
    has_int_rc = isinstance(rc_val, int) and not isinstance(rc_val, bool)
    meta["pty_helper_returncode"] = p_pty.returncode
    meta["pty_helper_ok"] = bool(p_pty.returncode == 0 and meta_loaded and has_int_rc)
    if not meta["pty_helper_ok"]:
        err_bits = []
        if p_pty.returncode != 0:
            err_bits.append("pty_exec.py exited %d" % p_pty.returncode)
        if meta_err:
            err_bits.append(meta_err)
        elif not has_int_rc:
            err_bits.append("missing integer worker returncode in PTY metadata")
        tail_err = (p_pty.stderr or "").strip().splitlines()
        if tail_err:
            err_bits.append(tail_err[-1][:160])
        meta["pty_helper_error"] = "; ".join(err_bits)
    meta["mem_log_source"] = "pty_stdout_fallback" if used_stdout_fallback else ("log_file" if log_file_ok else "unavailable")
    meta["locks_acquired"] = True
    meta["lock_paths"] = [burn_lock, pico_lock]
    meta["dmesg_capture_complete"] = dm_complete
    meta["dmesg_rotated"] = dm_rot
    meta["dmesg_boundary_lost"] = dm_lost
    emit({
        "ok": True,
        "vk_dir": vk_dir,
        "binary": {
            "path": resolved_bin,
            "sha256": got_sha,
            "size": sz,
            "pinned_ok": pinned_ok,
            "allow_unpinned": allow_unpinned,
        },
        "memtest_log": mem_log,
        "nvidia_smi_pre": pre_nsmi,
        "nvidia_smi_post": post_nsmi,
        "dmesg_delta": "\n".join(delta_dm),
        "dmesg_capture_complete": dm_complete,
        "meta": meta,
    })
finally:
    shutil.rmtree(wd, ignore_errors=True)
    for fd in (fd_p, fd_b):
        try:
            os.close(fd)
        except OSError:
            pass
'''


TEMP_DRIVER_MEM_WRAPPER_SH = r'''#!/bin/bash
set -uo pipefail

BDF="$1"
DRV_DIR="$2"
VK_DIR="$3"
MEMTEST_BIN="$4"
DURATION_S="$5"
ALLOW_UNPINNED="$6"
ALLOW_LOADED_NV="$7"
EXPECT_DIE_SHA="${8:-}"
PTY_EXEC_B64="${9:-}"

SYSFS_PCI="${CIMP_MEM_SYSFS_PCI:-/sys/bus/pci}"
PROC_MODULES="${CIMP_MEM_PROC_MODULES:-/proc/modules}"
PROC_CMDLINE="${CIMP_MEM_PROC_CMDLINE:-${CIMP_PROC_CMDLINE:-/proc/cmdline}}"
BURN_LOCK="${VFI_BURN_LOCK:-/run/lock/vfi-burn.lock}"
PICO_LOCK="${VFI_PICO_LOCK:-/run/lock/vfi-pico.lock}"

# Step 0: Acquire canonical locks in strict order (/run/lock/vfi-burn.lock then /run/lock/vfi-pico.lock)
# using O_NOFOLLOW | O_CLOEXEC + 0600, holding both across the entire driver-load/test/restore lifecycle.
if [ "${CIMP_MEM_LOCKS_HELD:-0}" != "1" ]; then
  exec python3 - "$0" "$@" <<'LOCKPY'
import fcntl, os, stat, sys

def lock_one(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: " + path)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        print('__CIMP_MEM_RUN_JSON__:{"ok":false,"lock_busy":true,"errors":["REFUSED: canonical lock busy: ' + path + '"]}')
        sys.exit(75)
    except Exception as e:
        os.close(fd)
        print('__CIMP_MEM_RUN_JSON__:{"ok":false,"errors":["REFUSED: lock error on ' + path + ': ' + str(e) + '"]}')
        sys.exit(1)
    os.set_inheritable(fd, True)
    return fd

burn_lock = os.environ.get("VFI_BURN_LOCK", "/run/lock/vfi-burn.lock")
pico_lock = os.environ.get("VFI_PICO_LOCK", "/run/lock/vfi-pico.lock")
fd_b = lock_one(burn_lock)
try:
    fd_p = lock_one(pico_lock)
except BaseException:
    os.close(fd_b)
    raise
env = dict(os.environ)
env["CIMP_MEM_LOCKS_HELD"] = "1"
env["CIMP_MEM_BURN_LOCK_FD"] = str(fd_b)
env["CIMP_MEM_PICO_LOCK_FD"] = str(fd_p)
os.execvpe("bash", ["bash", sys.argv[1]] + sys.argv[2:], env)
LOCKPY
fi

ORIG_DRIVER=""
ORIG_OVERRIDE=""
HAS_OVERRIDE_FILE=0
ORIG_OVERRIDE_READ=0
PRE_MODS=""
LOADED_TEMP=0
LOADED_MODS=()
IN_CRITICAL=0
SIGNAL_RC=0
RESTORE_RAN=0
PTY_PID=""
if [ -n "${CIMP_MEM_PIDFILE:-}" ]; then
  printf '%s
' "$$" > "${CIMP_MEM_PIDFILE}" 2>/dev/null || true
fi
WORKDIR="$(mktemp -d /tmp/cimp-mem-run.XXXXXX)"
chmod 700 "$WORKDIR" 2>/dev/null || true

emit_err() {
  python3 -c 'import json,sys; print("__CIMP_MEM_RUN_JSON__:" + json.dumps({"ok":False,"errors":[sys.argv[1]]}))' "$1" 2>/dev/null \
    || printf '__CIMP_MEM_RUN_JSON__:{"ok":false,"errors":["temp-driver preflight failed"]}\n'
}

read_override_norm() {
  local fpath="$1"
  local raw=""
  [ -r "$fpath" ] || return 1
  raw="$(cat "$fpath" 2>/dev/null)" || return 1
  raw="${raw%$'\r'}"
  [ "$raw" = "(null)" ] && raw=""
  printf '%s' "$raw"
  return 0
}

on_signal() {
  SIGNAL_RC="$1"
  if [ "$IN_CRITICAL" -eq 1 ]; then
    return 0
  fi
  exit "$1"
}

restore_stub() {
  local exit_rc=$?
  [ "$RESTORE_RAN" -eq 1 ] && return
  RESTORE_RAN=1
  trap '' INT TERM
  set +e
  if [ "$SIGNAL_RC" -ne 0 ] && [ "$exit_rc" -eq 0 ]; then
    exit_rc="$SIGNAL_RC"
  fi
  local err=""
  if [ -n "${PTY_PID:-}" ] && kill -0 "${PTY_PID}" 2>/dev/null; then
    kill -TERM "$PTY_PID" 2>/dev/null || true
    for _w in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
      kill -0 "$PTY_PID" 2>/dev/null || break
      sleep 0.5
    done
    if kill -0 "$PTY_PID" 2>/dev/null; then
      kill -KILL "$PTY_PID" 2>/dev/null || true
      wait "$PTY_PID" 2>/dev/null || true
    fi
  fi
  if [ "$LOADED_TEMP" -eq 1 ]; then
    # Wait for /dev/nvidia* users to close before unbinding nvidia.ko so nvidia_remove never hits non-zero usage count
    if [ "$SYSFS_PCI" = "/sys/bus/pci" ] && command -v fuser >/dev/null 2>&1; then
      for _u in 1 2 3 4 5 6 7 8 9 10; do
        fuser /dev/nvidia* >/dev/null 2>&1 || break
        sleep 0.5
      done
    fi
    if [ -e "${SYSFS_PCI}/drivers/nvidia/${BDF}" ]; then
      echo "${BDF}" > "${SYSFS_PCI}/drivers/nvidia/unbind" 2>/dev/null || err="${err} unbind_nvidia_failed"
    fi
    local i m
    for (( i=${#LOADED_MODS[@]}-1; i>=0; i-- )); do
      m="${LOADED_MODS[$i]}"
      if [ -r "$PROC_MODULES" ] && awk '{print $1}' "$PROC_MODULES" 2>/dev/null | grep -qx "$m"; then
        rmmod "$m" 2>/dev/null || err="${err} rmmod_${m}_failed"
      fi
    done
    if [ -r "$PROC_MODULES" ]; then
      local cur_sub
      for cur_sub in $(awk '$1 ~ /^nvidia_/ {print $1}' "$PROC_MODULES" 2>/dev/null); do
        if ! printf '%s\n' "$PRE_MODS" | awk '{print $1}' | grep -qx "$cur_sub"; then
          rmmod "$cur_sub" 2>/dev/null || err="${err} rmmod_${cur_sub}_failed"
        fi
      done
      if awk '$1 == "nvidia" {found=1} END{exit !found}' "$PROC_MODULES" 2>/dev/null; then
        if ! printf '%s\n' "$PRE_MODS" | awk '{print $1}' | grep -qx "nvidia"; then
          rmmod nvidia 2>/dev/null || err="${err} rmmod_nvidia_failed"
        fi
      fi
    fi
    if [ "$ORIG_DRIVER" = "pci-stub" ]; then
      modprobe pci-stub 2>/dev/null || true
      if [ ! -e "${SYSFS_PCI}/drivers/pci-stub/${BDF}" ]; then
        echo "pci-stub" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} override_stub_failed"
        echo "${BDF}" > "${SYSFS_PCI}/drivers_probe" 2>/dev/null || err="${err} probe_stub_failed"
      fi
    fi
    if [ "$HAS_OVERRIDE_FILE" -eq 1 ]; then
      if [ -z "$ORIG_OVERRIDE" ]; then
        echo "" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} restore_override_failed"
      else
        printf '%s\n' "$ORIG_OVERRIDE" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} restore_override_failed"
      fi
    fi
  fi
  if [ "$LOADED_TEMP" -eq 1 ]; then
    if [ -w "${SYSFS_PCI}/devices/${BDF}/power/control" ]; then
      echo on > "${SYSFS_PCI}/devices/${BDF}/power/control" 2>/dev/null || true
    fi
    if [ "$SYSFS_PCI" = "/sys/bus/pci" ] && command -v setpci >/dev/null 2>&1; then
      _r_cmd="$(setpci -s "${BDF}" COMMAND 2>/dev/null || true)"
      if [ -n "$_r_cmd" ]; then
        _r_new="$(printf "%04x" $(( 0x${_r_cmd} | 0x0006 )) 2>/dev/null || true)"
        [ -n "$_r_new" ] && [ "$_r_new" != "$_r_cmd" ] && setpci -s "${BDF}" "COMMAND=0x${_r_new}" 2>/dev/null || true
      fi
    fi
  fi
  local bound=""
  [ -L "${SYSFS_PCI}/devices/${BDF}/driver" ] && bound="$(basename "$(readlink "${SYSFS_PCI}/devices/${BDF}/driver")")"
  local nv_left=0
  if [ -r "$PROC_MODULES" ] && awk '{print $1}' "$PROC_MODULES" 2>/dev/null | grep -Eq '^nvidia($|_)'; then
    nv_left=1
  fi
  python3 - "$BDF" "$ORIG_DRIVER" "$bound" "$nv_left" "$err" <<'RPY'
import json, sys
bdf, orig, bound, nv_left, err = sys.argv[1:6]
ok = (bound == orig) and (nv_left == "0" or orig == "nvidia") and (not err.strip())
print("__CIMP_MEM_RESTORE_JSON__:" + json.dumps({
    "ok": ok, "bdf": bdf, "orig_driver": orig, "restored_driver": bound,
    "nvidia_still_loaded": (nv_left == "1"), "error": err.strip(),
}, sort_keys=True))
sys.exit(0 if ok else 86)
RPY
  local rst_rc=$?
  if [ "$rst_rc" -ne 0 ] && [ "$exit_rc" -eq 0 ]; then
    exit_rc="$rst_rc"
  fi
  [ -n "${CIMP_MEM_PIDFILE:-}" ] && rm -f "${CIMP_MEM_PIDFILE}" 2>/dev/null || true
  rm -rf "$WORKDIR" 2>/dev/null || true
  exit "$exit_rc"
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap restore_stub EXIT

# 1. Check /proc/modules for pre-loaded nvidia unless ALLOW_LOADED_NV=1
if [ ! -r "$PROC_MODULES" ] || ! PRE_MODS="$(cat "$PROC_MODULES" 2>/dev/null)"; then
  emit_err "REFUSED: ${PROC_MODULES} is unreadable"
  exit 1
fi
if [ "$ALLOW_LOADED_NV" != "1" ] && printf '%s\n' "$PRE_MODS" | awk '{print $1}' | grep -Eq '^nvidia($|_)'; then
  emit_err "REFUSED: nvidia module already loaded on host; pass --allow-loaded-nvidia or unload nvidia first"
  exit 1
fi

# 2. Verify PCI device, starting driver, DSOV==1, EN_SW==0, and canonical 16-hex die-ID
if [ ! -d "${SYSFS_PCI}/devices/${BDF}" ]; then
  emit_err "REFUSED: PCI device not found: ${BDF}"
  exit 1
fi
[ -L "${SYSFS_PCI}/devices/${BDF}/driver" ] && ORIG_DRIVER="$(basename "$(readlink "${SYSFS_PCI}/devices/${BDF}/driver")")"
if [ "$ORIG_DRIVER" != "pci-stub" ] && [ -n "$ORIG_DRIVER" ] && [ "$ALLOW_LOADED_NV" != "1" ]; then
  emit_err "REFUSED: unexpected starting driver ${ORIG_DRIVER} (expected pci-stub or unbound)"
  exit 1
fi
if [ -e "${SYSFS_PCI}/devices/${BDF}/driver_override" ]; then
  HAS_OVERRIDE_FILE=1
  if ORIG_OVERRIDE="$(read_override_norm "${SYSFS_PCI}/devices/${BDF}/driver_override")"; then
    ORIG_OVERRIDE_READ=1
  fi
fi

# 2a. Check kernel /proc/cmdline module_blacklist= BEFORE any sysfs/BAR0 mutation or taint stamp
if [ "$ORIG_DRIVER" != "nvidia" ]; then
  CMDLINE_OUT="$(python3 - "$PROC_CMDLINE" "$PROC_MODULES" <<'CMDPY'
import sys
p_cmd, p_mod = sys.argv[1], sys.argv[2]
loaded = set()
try:
    for ln in open(p_mod, encoding="utf-8", errors="replace"):
        tok = ln.split(" ", 1)[0].strip()
        if tok:
            loaded.add(tok)
except OSError:
    pass
try:
    raw = open(p_cmd, encoding="utf-8", errors="replace").read()
except OSError:
    raw = ""
active_val = None
n = len(raw)
i = 0
while i < n:
    while i < n and raw[i].isspace():
        i += 1
    if i >= n:
        break
    in_q = False
    st = i
    while i < n:
        ch = raw[i]
        if ch == '"':
            in_q = not in_q
            i += 1
            continue
        if not in_q and ch.isspace():
            break
        i += 1
    tok = raw[st:i]
    if tok == "--":
        break
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        tok = tok[1:-1]
    eq = tok.find("=")
    if eq < 0 or tok[:eq].replace("-", "_") != "module_blacklist":
        continue
    val = tok[eq + 1:]
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1]
    active_val = val
bl = set(x for x in (active_val or "").split(",") if x)
blocked = [m for m in ("nvidia", "nvidia_uvm") if m in bl and m not in loaded]
if blocked:
    print(
        "REFUSED: kernel command line module_blacklist= blocks %s "
        "(the kernel refuses modprobe, modprobe --ignore-install, and insmod with Operation not permitted until reboot). "
        "Boot an entry that uses modprobe.blacklist= instead (for same-boot testing), or boot the normal NVIDIA driver entry."
        % ", ".join(blocked)
    )
    sys.exit(1)
print("CMDLINE_OK")
CMDPY
)"
  if [ "$CMDLINE_OUT" != "CMDLINE_OK" ]; then
    emit_err "${CMDLINE_OUT:-REFUSED: kernel cmdline module_blacklist= preflight failed}"
    exit 1
  fi
fi

ORIG_DID="$(cat "${SYSFS_PCI}/devices/${BDF}/device" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
# Wake PCI runtime PM and enable MMIO/BusMaster if a previous driver unload auto-suspended the unbound GPU
if [ -w "${SYSFS_PCI}/devices/${BDF}/power/control" ]; then
  echo on > "${SYSFS_PCI}/devices/${BDF}/power/control" 2>/dev/null || true
fi
if [ -w "${SYSFS_PCI}/devices/${BDF}/enable" ]; then
  if [ "$(cat "${SYSFS_PCI}/devices/${BDF}/enable" 2>/dev/null || echo 0)" = "0" ]; then
    echo 1 > "${SYSFS_PCI}/devices/${BDF}/enable" 2>/dev/null || true
  fi
fi
if [ "$SYSFS_PCI" = "/sys/bus/pci" ] && command -v setpci >/dev/null 2>&1; then
  _cur_cmd="$(setpci -s "${BDF}" COMMAND 2>/dev/null || true)"
  if [ -n "$_cur_cmd" ]; then
    _new_cmd="$(printf "%04x" $(( 0x${_cur_cmd} | 0x0006 )) 2>/dev/null || true)"
    [ -n "$_new_cmd" ] && [ "$_new_cmd" != "$_cur_cmd" ] && setpci -s "${BDF}" "COMMAND=0x${_new_cmd}" 2>/dev/null || true
  fi
fi
PRE_OUT="$(python3 - "$SYSFS_PCI" "$BDF" "$EXPECT_DIE_SHA" <<'PREPY'
import hashlib, mmap, os, struct, sys, time
sysfs_pci, bdf, exp_die = sys.argv[1:4]
ven = open(os.path.join(sysfs_pci, "devices", bdf, "vendor")).read().strip().lower()
did = open(os.path.join(sysfs_pci, "devices", bdf, "device")).read().strip().lower()
if ven != "0x10de" or did not in ("0x20c2", "0x20b5", "0x20f1", "0x20f5", "0x2082"):
    print("REFUSED: unsupported PCI device %s:%s at %s" % (ven, did, bdf))
    sys.exit(1)
res0 = os.path.join(sysfs_pci, "devices", bdf, "resource0")
try:
    fd = os.open(res0, os.O_RDONLY)
    try:
        mm = mmap.mmap(fd, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ)
        try:
            if mm.size() < 0x820100:
                print("REFUSED: BAR0 mapping too short (%d bytes)" % mm.size())
                sys.exit(1)
            dsov = struct.unpack_from("<I", mm, 0x820084)[0]
            en_sw = struct.unpack_from("<I", mm, 0x820040)[0]
        finally:
            mm.close()
    finally:
        os.close(fd)
except (OSError, ValueError) as e:
    print("REFUSED: BAR0 unreadable (%s)" % e)
    sys.exit(1)
pre_tag = "PRE_OK"
if en_sw != 0:
    print("REFUSED: card has live software fuse override active (DSOV=0x%x EN_SW=0x%x; require EN_SW=0x0); cold-cycle first" % (dsov, en_sw))
    sys.exit(1)
if dsov != 1:
    if dsov != 0:
        print("REFUSED: card NOT in cold boot state (DSOV=0x%x EN_SW=0x%x; require DSOV=0x1 EN_SW=0x0)" % (dsov, en_sw))
        sys.exit(1)
    if did not in ("0x20f1", "0x2082"):
        print("REFUSED: 8 GB card (%s) is NOT in cold boot state (DSOV=0x0 EN_SW=0x0; live glitch hold or unverified state, 8 GB cards strictly require DSOV=0x1 EN_SW=0x0); cold-cycle first" % did)
        sys.exit(1)
    want_did = int(did, 16)
    try:
        fd_rw = os.open(res0, os.O_RDWR)
        try:
            mm = mmap.mmap(fd_rw, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
            try:
                if mm.size() < 0x820600:
                    print("REFUSED: BAR0 mapping too short for permanent RIR verification (%d bytes)" % mm.size())
                    sys.exit(1)
                crc_v = struct.unpack_from("<I", mm, 0x820070)[0]
                dbg_v = struct.unpack_from("<I", mm, 0x820060)[0]
                fc_v = struct.unpack_from("<I", mm, 0x820000)[0]
                devida_v = struct.unpack_from("<I", mm, 0x8204D8)[0] & 0xFFFF
                devidb_v = struct.unpack_from("<I", mm, 0x82056C)[0] & 0xFFFF
                if crc_v != 0x55:
                    print("REFUSED: %s DSOV=0x0 cannot verify permanent RIR unlock (CRC_STATUS=0x%02x != 0x55; fuse engine not clean)" % (did, crc_v))
                    sys.exit(1)
                if dbg_v != 0:
                    print("REFUSED: %s DSOV=0x0 cannot verify permanent RIR unlock (DEBUGCTRL=0x%08x != 0)" % (did, dbg_v))
                    sys.exit(1)
                if fc_v == 0xFFFFFFFF or ((fc_v >> 16) & 31) != 4 or (fc_v & 3) != 0:
                    print("REFUSED: %s DSOV=0x0 cannot verify permanent RIR unlock (FUSECTRL=0x%08x not idle)" % (did, fc_v))
                    sys.exit(1)
                if devida_v != want_did and devidb_v != want_did:
                    print("REFUSED: %s DSOV=0x0 BAR0 device ID mismatch (DEVIDA=0x%04x DEVIDB=0x%04x)" % (did, devida_v, devidb_v))
                    sys.exit(1)
                orig_addr = struct.unpack_from("<I", mm, 0x820004)[0]
                try:
                    def _read_row(row_idx):
                        struct.pack_into("<I", mm, 0x820004, row_idx)
                        c = struct.unpack_from("<I", mm, 0x820000)[0]
                        struct.pack_into("<I", mm, 0x820000, (c & ~3) | 1)
                        st_v = 0
                        for _ in range(200):
                            st_v = struct.unpack_from("<I", mm, 0x820000)[0]
                            if ((st_v >> 16) & 31) == 4 and (st_v & 3) == 0:
                                return True, struct.unpack_from("<I", mm, 0x820008)[0] & 0xFFFFFFFF
                            time.sleep(0.001)
                        return False, st_v
                    ok0a, r0a = _read_row(0)
                    ok1a, r1a = _read_row(1) if ok0a else (False, 0)
                    ok0b, r0b = _read_row(0) if ok1a else (False, 0)
                    ok1b, r1b = _read_row(1) if ok0b else (False, 0)
                finally:
                    try:
                        struct.pack_into("<I", mm, 0x820004, orig_addr)
                    except Exception:
                        pass
                dbg_post = struct.unpack_from("<I", mm, 0x820060)[0]
                dsov_post = struct.unpack_from("<I", mm, 0x820084)[0]
                en_sw_post = struct.unpack_from("<I", mm, 0x820040)[0]
                crc_post = struct.unpack_from("<I", mm, 0x820070)[0]
                if dbg_post != 0 or dsov_post != 0 or en_sw_post != 0 or crc_post != 0x55:
                    print("REFUSED: %s BAR0 gate registers changed during permanent RIR check (DBG=0x%x DSOV=0x%x EN_SW=0x%x CRC=0x%x)" % (did, dbg_post, dsov_post, en_sw_post, crc_post))
                    sys.exit(1)
                if not (ok0a and ok1a and ok0b and ok1b):
                    print("REFUSED: %s fuse row 0/1 readback timed out during permanent RIR check" % did)
                    sys.exit(1)
                if r0a != r0b or r1a != r1b:
                    print("REFUSED: %s unstable fuse row 0/1 readback during permanent RIR check" % did)
                    sys.exit(1)
                if r0a in (0, 0xFFFFFFFF) or r1a in (0, 0xFFFFFFFF):
                    print("REFUSED: %s unreadable or poisoned fuse row 0/1 (0x%08x, 0x%08x)" % (did, r0a, r1a))
                    sys.exit(1)
                if (r0a & (1 << 5)) != 0 or (r1a & (1 << 5)) != 0:
                    print("REFUSED: %s has DSOV=0x0 without permanent RIR unlock (row0=0x%08x row1=0x%08x bit 5 still set; possible live glitch hold or unpatched die); cold-cycle first" % (did, r0a, r1a))
                    sys.exit(1)
                pre_tag = "PRE_OK_RIR"
            finally:
                mm.close()
        finally:
            os.close(fd_rw)
    except (OSError, ValueError) as e:
        print("REFUSED: %s BAR0 permanent RIR verification unreadable (%s)" % (did, e))
        sys.exit(1)
if exp_die:
    fd_rw = os.open(res0, os.O_RDWR)
    try:
        mm = mmap.mmap(fd_rw, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        orig_addr = struct.unpack_from("<I", mm, 0x820004)[0]
        try:
            words = []
            for r in range(8, 16):
                struct.pack_into("<I", mm, 0x820004, r)
                c = struct.unpack_from("<I", mm, 0x820000)[0]
                struct.pack_into("<I", mm, 0x820000, (c & ~3) | 1)
                done = False
                st = 0
                for _ in range(200):
                    st = struct.unpack_from("<I", mm, 0x820000)[0]
                    if ((st >> 16) & 31) == 4 and (st & 3) == 0:
                        done = True
                        break
                    time.sleep(0.001)
                if not done:
                    print("REFUSED: fuse read timed out on row %d (FUSECTRL=0x%08x)" % (r, st))
                    sys.exit(1)
                words.append(struct.unpack_from("<I", mm, 0x820008)[0] & 0xFFFFFFFF)
        finally:
            try:
                struct.pack_into("<I", mm, 0x820004, orig_addr)
            except Exception:
                pass
            mm.close()
    finally:
        os.close(fd_rw)
    if all(w == 0 for w in words) or any(w == 0xFFFFFFFF for w in words):
        print("REFUSED: unreadable or poisoned live die-ID fuse rows 8..15")
        sys.exit(1)
    live_die = hashlib.sha256(",".join("%08x" % w for w in words).encode("utf-8")).hexdigest()[:16]
    if live_die != exp_die.strip().lower():
        print("REFUSED: live die_id_sha256 %s != snapshot %s" % (live_die, exp_die.strip().lower()))
        sys.exit(1)
print(pre_tag)
PREPY
)"
if [ "$PRE_OUT" != "PRE_OK" ] && [ "$PRE_OUT" != "PRE_OK_RIR" ]; then
  emit_err "${PRE_OUT:-REFUSED: BAR0 cold-boot/die-ID gate failed}"
  exit 1
fi

# 2b. Auto-detect staged NVIDIA driver directory and pinned memtest_vulkan binary when set to 'auto'
if [ -z "$DRV_DIR" ] || [ "$DRV_DIR" = "auto" ]; then
  DRV_DIR=""
  for d_cand in /opt/a1-media-test/mods /opt/cimp-media-mods; do
    if [ -f "${d_cand}/nvidia.ko" ] && [ -f "${d_cand}/nvidia-uvm.ko" ]; then
      DRV_DIR="$d_cand"
      break
    fi
  done
  [ -n "$DRV_DIR" ] || DRV_DIR="system"
fi
if [ -z "$MEMTEST_BIN" ] || [ "$MEMTEST_BIN" = "auto" ]; then
  MEMTEST_BIN=""
  CAND_BINS=("/usr/local/bin/memtest_vulkan" "/opt/a1-media-test/tools/memtest_vulkan" "/opt/cimp-media-mods/memtest_vulkan" "${HOME}/.cache/cimp/memtest_vulkan/memtest_vulkan")
  if [ -n "$DRV_DIR" ] && [ "$DRV_DIR" != "system" ]; then
    CAND_BINS=("$(dirname "$DRV_DIR")/tools/memtest_vulkan" "${CAND_BINS[@]}")
  fi
  for b_cand in "${CAND_BINS[@]}"; do
    if [ -f "$b_cand" ]; then
      MEMTEST_BIN="$b_cand"
      break
    fi
  done
  [ -n "$MEMTEST_BIN" ] || MEMTEST_BIN="/usr/local/bin/memtest_vulkan"
fi

# 3. Verify memtest_vulkan binary SHA-256 on target unless ALLOW_UNPINNED=1
BIN_META="${WORKDIR}/bin_meta.json"
BIN_OK="$(python3 - "$MEMTEST_BIN" "$ALLOW_UNPINNED" "$BIN_META" <<'BINPY'
import hashlib, json, os, sys
p, allow, out_meta = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
want_sha = "eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760"
want_sz = 846136
if not os.path.isfile(p):
    print("REFUSED: memtest_vulkan binary missing on target: " + p)
    sys.exit(1)
h = hashlib.sha256()
sz = 0
with open(p, "rb") as fh:
    for blk in iter(lambda: fh.read(65536), b""):
        h.update(blk); sz += len(blk)
got = h.hexdigest().lower()
pinned_ok = (got == want_sha and sz == want_sz)
if not allow and not pinned_ok:
    print("REFUSED: memtest_vulkan SHA-256 mismatch on target (%s / %d)" % (got, sz))
    sys.exit(1)
with open(out_meta, "w", encoding="utf-8") as fh:
    json.dump({"path": p, "sha256": got, "size": sz, "pinned_ok": pinned_ok, "allow_unpinned": allow}, fh, sort_keys=True)
print("BIN_OK")
BINPY
)"
if [ "$BIN_OK" != "BIN_OK" ]; then
  emit_err "${BIN_OK:-REFUSED: memtest_vulkan binary verification failed}"
  exit 1
fi

# 4. Capture pre-load dmesg baseline
DMESG_PRE="${WORKDIR}/dmesg_pre.txt"
DMESG_PRE_OK=0
if dmesg > "$DMESG_PRE" 2>/dev/null; then
  DMESG_PRE_OK=1
fi

# 4b. Verify driver modules exist and detect /bin/false or /bin/true install overrides BEFORE mutating sysfs or tainting
NV_IGNORE_INSTALL=0
UVM_IGNORE_INSTALL=0
MODESET_IGNORE_INSTALL=0
DRM_IGNORE_INSTALL=0
if [ "$ORIG_DRIVER" != "nvidia" ]; then
  if [ "$DRV_DIR" = "system" ]; then
    MOD_CHK_OUT="$(python3 - <<'MODPY'
import subprocess, sys
block_cmds = {"/bin/false", "/usr/bin/false", "false", "/bin/true", "/usr/bin/true", "true"}
def check_one(mod, required):
    try:
        p = subprocess.run(["modprobe", "--show-depends", mod], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        if required:
            print("REFUSED: modprobe --show-depends %s failed (%s)" % (mod, e))
            sys.exit(1)
        return "0"
    if p.returncode != 0:
        if required:
            print("REFUSED: system %s kernel module not installed" % mod)
            sys.exit(1)
        return "0"
    lines = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    if lines and lines[-1].startswith("install "):
        cmd_s = lines[-1][len("install "):].strip()
        if cmd_s in block_cmds:
            try:
                p2 = subprocess.run(["modprobe", "--ignore-install", "--show-depends", mod], capture_output=True, text=True, timeout=5)
            except (OSError, subprocess.SubprocessError) as e:
                if required:
                    print("REFUSED: modprobe --ignore-install --show-depends %s failed (%s)" % (mod, e))
                    sys.exit(1)
                return "0"
            lines2 = [ln.strip() for ln in (p2.stdout or "").splitlines() if ln.strip()]
            if p2.returncode != 0 or (lines2 and lines2[-1].startswith("install ")):
                if required:
                    print("REFUSED: system %s kernel module not installed (install %s override present)" % (mod, cmd_s))
                    sys.exit(1)
                return "0"
            return "1"
    return "0"
f_nv = check_one("nvidia", True)
f_uvm = check_one("nvidia_uvm", True)
f_ms = check_one("nvidia_modeset", False)
f_drm = check_one("nvidia_drm", False)
print("MOD_OK %s %s %s %s" % (f_nv, f_uvm, f_ms, f_drm))
MODPY
)"
    if [[ "$MOD_CHK_OUT" != MOD_OK\ * ]]; then
      emit_err "${MOD_CHK_OUT:-REFUSED: system driver preflight failed}"
      exit 1
    fi
    read -r _ _nv_ign _uvm_ign _ms_ign _drm_ign <<< "$MOD_CHK_OUT"
    NV_IGNORE_INSTALL="${_nv_ign:-0}"
    UVM_IGNORE_INSTALL="${_uvm_ign:-0}"
    MODESET_IGNORE_INSTALL="${_ms_ign:-0}"
    DRM_IGNORE_INSTALL="${_drm_ign:-0}"
  else
    if [ ! -f "${DRV_DIR}/nvidia.ko" ] || [ ! -f "${DRV_DIR}/nvidia-uvm.ko" ]; then
      emit_err "REFUSED: nvidia.ko / nvidia-uvm.ko missing in ${DRV_DIR}"
      exit 1
    fi
  fi
fi

# 5. Load temporary NVIDIA driver modules if not already bound
IN_CRITICAL=1
if [ "$ORIG_DRIVER" != "nvidia" ]; then
  LOADED_TEMP=1
  if [ -e "${SYSFS_PCI}/drivers/pci-stub/${BDF}" ]; then
    echo "${BDF}" > "${SYSFS_PCI}/drivers/pci-stub/unbind" || { IN_CRITICAL=0; emit_err "failed to unbind pci-stub"; exit 1; }
  fi
  if [ "$SYSFS_PCI" = "/sys/bus/pci" ] || [ -n "${CIMP_TEMP_DRIVER_TAINT_FILE:-}" ]; then
    _TAINT_F="${CIMP_TEMP_DRIVER_TAINT_FILE:-/run/cimp-temp-driver-tainted.boot_id}"
    _CUR_BID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    [ -n "$_CUR_BID" ] && [ ! -L "$_TAINT_F" ] && printf '%s\n' "$_CUR_BID" > "$_TAINT_F" 2>/dev/null || true
  fi
  modprobe ecc 2>/dev/null || true
  if [ "$DRV_DIR" = "system" ]; then
    LOADED_MODS+=("nvidia" "nvidia_modeset" "nvidia_drm" "nvidia_uvm")
    if [ "$NV_IGNORE_INSTALL" = "1" ]; then
      modprobe --ignore-install nvidia || { IN_CRITICAL=0; emit_err "modprobe --ignore-install nvidia failed"; exit 1; }
    else
      modprobe nvidia || { IN_CRITICAL=0; emit_err "modprobe nvidia failed"; exit 1; }
    fi
    if [ "$MODESET_IGNORE_INSTALL" = "1" ]; then
      modprobe --ignore-install nvidia_modeset 2>/dev/null || true
    else
      modprobe nvidia_modeset 2>/dev/null || true
    fi
    if [ "$DRM_IGNORE_INSTALL" = "1" ]; then
      modprobe --ignore-install nvidia_drm 2>/dev/null || true
    else
      modprobe nvidia_drm 2>/dev/null || true
    fi
    if [ "$UVM_IGNORE_INSTALL" = "1" ]; then
      modprobe --ignore-install nvidia_uvm || { IN_CRITICAL=0; emit_err "modprobe --ignore-install nvidia_uvm failed"; exit 1; }
    else
      modprobe nvidia_uvm || { IN_CRITICAL=0; emit_err "modprobe nvidia_uvm failed"; exit 1; }
    fi
  else
    LOADED_MODS+=("nvidia")
    if [ "$ORIG_DID" = "0x20c2" ]; then
      insmod "${DRV_DIR}/nvidia.ko" \
        NVreg_RegistryDwords="RmForceEnableGen2=1;CmpFbGeometry=1" \
        NVreg_RegistryDwordsPerDevice="pci=${BDF};RMPcieLinkSpeed=0x5" || { IN_CRITICAL=0; emit_err "insmod nvidia.ko (CMP) failed"; exit 1; }
    else
      insmod "${DRV_DIR}/nvidia.ko" || { IN_CRITICAL=0; emit_err "insmod nvidia.ko failed"; exit 1; }
    fi
    if [ -f "${DRV_DIR}/nvidia-modeset.ko" ]; then
      LOADED_MODS+=("nvidia_modeset")
      insmod "${DRV_DIR}/nvidia-modeset.ko" 2>/dev/null || true
    fi
    if [ -f "${DRV_DIR}/nvidia-drm.ko" ]; then
      LOADED_MODS+=("nvidia_drm")
      insmod "${DRV_DIR}/nvidia-drm.ko" 2>/dev/null || true
    fi
    LOADED_MODS+=("nvidia_uvm")
    insmod "${DRV_DIR}/nvidia-uvm.ko" || { IN_CRITICAL=0; emit_err "insmod nvidia-uvm.ko failed"; exit 1; }
  fi
fi
IN_CRITICAL=0
sleep 2

if [ ! -e "${SYSFS_PCI}/drivers/nvidia/${BDF}" ]; then
  echo "nvidia" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || true
  echo "${BDF}" > "${SYSFS_PCI}/drivers_probe" 2>/dev/null || true
  echo "" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || true
  sleep 1
fi

# 6. Create missing /dev/nvidia* device nodes (required for headless Vulkan + CUDA)
[ -e /dev/nvidiactl ] || mknod -m 666 /dev/nvidiactl c 195 255 2>/dev/null || true
[ -e /dev/nvidia0 ] || mknod -m 666 /dev/nvidia0 c 195 0 2>/dev/null || true
[ -e /dev/nvidia-modeset ] || mknod -m 666 /dev/nvidia-modeset c 195 254 2>/dev/null || true
if [ ! -e /dev/nvidia-uvm ]; then
  UVM_MAJ="$(awk '$2 == "nvidia-uvm" {print $1}' /proc/devices 2>/dev/null | head -n1)"
  if [ -n "$UVM_MAJ" ]; then
    mknod -m 666 /dev/nvidia-uvm c "$UVM_MAJ" 0 2>/dev/null || true
  fi
fi

# 7. Auto-detect vk_dir and generate headless Vulkan vk_egl_icd.json (api_version 1.4.351)
if [ -z "$VK_DIR" ]; then
  if [ -n "$DRV_DIR" ] && [ "$DRV_DIR" != "system" ]; then
    PARENT_D="$(dirname "$DRV_DIR")"
    for cand in $(ls -dr "${PARENT_D}"/vk* 2>/dev/null); do
      if [ -f "${cand}/libEGL_nvidia.so.0" ]; then
        VK_DIR="$cand"
        break
      fi
    done
  fi
  if [ -z "$VK_DIR" ] && [ -f "/opt/a1-media-test/vk615/libEGL_nvidia.so.0" ]; then
    VK_DIR="/opt/a1-media-test/vk615"
  fi
fi

if [ -n "$VK_DIR" ] && [ -f "${VK_DIR}/libEGL_nvidia.so.0" ]; then
  ICD_JSON="${WORKDIR}/vk_egl_icd.json"
  EGL_JSON="${WORKDIR}/egl_vendor_nvidia.json"
  cat > "$ICD_JSON" <<ICDEOF
{
  "file_format_version": "1.0.1",
  "ICD": {
    "library_path": "${VK_DIR}/libEGL_nvidia.so.0",
    "api_version": "1.4.351"
  }
}
ICDEOF
  cat > "$EGL_JSON" <<EGLEOF
{
  "file_format_version": "1.0.0",
  "ICD": {
    "library_path": "${VK_DIR}/libEGL_nvidia.so.0"
  }
}
EGLEOF
  export VK_DRIVER_FILES="$ICD_JSON"
  export VK_ICD_FILENAMES="$ICD_JSON"
  export __EGL_VENDOR_LIBRARY_FILENAMES="$EGL_JSON"
  export LD_LIBRARY_PATH="${VK_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
fi

# 8. Capture pre-test nvidia-smi -q, execute memtest_vulkan in PTY with target BDF, capture post-test nvidia-smi -q + dmesg
NSMI_PRE="${WORKDIR}/nsmi_pre.txt"
NSMI_POST="${WORKDIR}/nsmi_post.txt"
MEM_LOG="${WORKDIR}/memtest.log"
MEM_META="${WORKDIR}/memtest_meta.json"
DMESG_POST="${WORKDIR}/dmesg_post.txt"

nvidia-smi -q -i "$BDF" > "$NSMI_PRE" 2>/dev/null || nvidia-smi -q > "$NSMI_PRE" 2>/dev/null || true

PTY_SCRIPT="${WORKDIR}/pty_exec.py"
python3 -c 'import base64,sys; open(sys.argv[2],"w",encoding="utf-8").write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$PTY_EXEC_B64" "$PTY_SCRIPT"
PTY_RC=0
PTY_OUT_FILE="${WORKDIR}/pty_stdout.txt"
python3 "$PTY_SCRIPT" "$MEMTEST_BIN" "$DURATION_S" "$MEM_LOG" "$MEM_META" "$BDF" > "$PTY_OUT_FILE" &
PTY_PID=$!
wait "$PTY_PID" || PTY_RC=$?
PTY_PID=""
if [ "${CIMP_MEM_STREAM_STDERR:-0}" = "1" ]; then
    printf "\n[memtest_vulkan finished; collecting ECC/remapper telemetry and restoring bench driver...]\n" >&2
fi
PTY_STREAM_OUT=""
[ -r "$PTY_OUT_FILE" ] && PTY_STREAM_OUT="$(cat "$PTY_OUT_FILE" 2>/dev/null || true)"
export CIMP_PTY_STREAM_FALLBACK="$PTY_STREAM_OUT"

nvidia-smi -q -i "$BDF" > "$NSMI_POST" 2>/dev/null || nvidia-smi -q > "$NSMI_POST" 2>/dev/null || true
DMESG_POST_OK=0
if dmesg > "$DMESG_POST" 2>/dev/null; then
  DMESG_POST_OK=1
fi

python3 - "$NSMI_PRE" "$NSMI_POST" "$MEM_LOG" "$MEM_META" "$DMESG_PRE" "$DMESG_POST" "$VK_DIR" "$BIN_META" "$DMESG_PRE_OK" "$DMESG_POST_OK" "$PTY_RC" <<'EMITPY'
import json, os, sys
nsmi_pre_p, nsmi_post_p, mem_log_p, meta_p, dm_pre_p, dm_post_p, vk_dir, bin_meta_p, dm_pre_ok_s, dm_post_ok_s, pty_rc_s = sys.argv[1:12]
def rd(p):
    try:
        return open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""
def dmesg_delta(pre_lines, post_lines, pre_ok, post_ok):
    if not pre_ok or not post_ok:
        return (list(post_lines) if post_ok else []), False, False, False
    if not pre_lines:
        return list(post_lines), True, False, False
    n_pre, n_post = len(pre_lines), len(post_lines)
    if n_post >= n_pre and post_lines[:n_pre] == pre_lines:
        return list(post_lines[n_pre:]), True, False, False
    for k in range(min(n_pre, n_post), 0, -1):
        if pre_lines[n_pre - k:] == post_lines[:k]:
            return list(post_lines[k:]), True, True, False
    return list(post_lines), False, True, True
meta = {}
meta_loaded = False
try:
    raw_m = json.loads(rd(meta_p))
    if isinstance(raw_m, dict):
        meta = raw_m
        meta_loaded = True
except Exception:
    meta = {}
pty_rc = int(pty_rc_s) if pty_rc_s.lstrip("-").isdigit() else 1
rc_val = meta.get("returncode")
has_int_rc = isinstance(rc_val, int) and not isinstance(rc_val, bool)
meta["pty_helper_returncode"] = pty_rc
meta["pty_helper_ok"] = bool(pty_rc == 0 and meta_loaded and has_int_rc)
if not meta["pty_helper_ok"]:
    meta["pty_helper_error"] = "pty_exec.py exited %d or missing integer worker returncode" % pty_rc
meta["locks_acquired"] = True
bin_info = {}
try:
    bin_info = json.loads(rd(bin_meta_p) or "{}")
except Exception:
    bin_info = {}
dm_pre_lines = rd(dm_pre_p).splitlines()
dm_post_lines = rd(dm_post_p).splitlines()
delta, dm_complete, dm_rot, dm_lost = dmesg_delta(dm_pre_lines, dm_post_lines, dm_pre_ok_s == "1", dm_post_ok_s == "1")
meta["dmesg_capture_complete"] = dm_complete
meta["dmesg_rotated"] = dm_rot
meta["dmesg_boundary_lost"] = dm_lost
print("__CIMP_MEM_RUN_JSON__:" + json.dumps({
    "ok": True,
    "vk_dir": vk_dir,
    "binary": bin_info,
    "meta": meta,
    "memtest_log": rd(mem_log_p) or os.environ.get("CIMP_PTY_STREAM_FALLBACK", ""),
    "nvidia_smi_pre": rd(nsmi_pre_p),
    "nvidia_smi_post": rd(nsmi_post_p),
    "dmesg_delta": "\n".join(delta),
    "dmesg_capture_complete": dm_complete,
}, sort_keys=True))
EMITPY
'''


# ------------------------------------------------------------------ E2E orchestrator

def _extract_sentinel_json(stdout: str, sentinel: str) -> dict[str, Any] | None:
    found = None
    for ln in (stdout or "").splitlines():
        idx = ln.find(sentinel)
        if idx >= 0:
            raw = ln[idx + len(sentinel):].strip()
            try:
                found = json.loads(raw)
            except json.JSONDecodeError:
                pass
    return found


def _load_snapshot_metadata(snapshot_path: str) -> dict[str, Any]:
    """Load canonical die-ID, BDF, DEVIDA, and real hbm_topo capacity metadata from a snapshot JSON."""
    if not snapshot_path:
        return {}
    if not os.path.isfile(snapshot_path):
        raise FileNotFoundError("snapshot file not found: %s" % snapshot_path)
    with open(snapshot_path, "r", encoding="utf-8") as fh:
        snap = json.load(fh)
    rows = snap.get("rows")
    if not isinstance(rows, list) or len(rows) < 16:
        raise ValueError("REFUSED: snapshot %s missing fuse rows 8..15 for die-ID verification" % snapshot_path)
    words = [int(rows[r], 0) if isinstance(rows[r], str) else int(rows[r]) for r in range(8, 16)]
    die_sha = canonical_die_id_from_words(words)

    raw_bdf = str(snap.get("bdf") or "").strip()
    snap_bdf = bp.parse_bdf(raw_bdf)["canonical"] if raw_bdf else ""

    raw_uuid = str(
        snap.get("gpu_uuid")
        or ((snap.get("card_identity") or {}).get("gpu_uuid") if isinstance(snap.get("card_identity"), dict) else "")
        or ""
    ).strip()
    snap_uuid = bp.parse_gpu_uuid(raw_uuid)["canonical"] if raw_uuid else ""

    topo = ht.load_snapshot_topo(snapshot_path)
    summ = topo.get("summary") or {}
    meta = topo.get("card_meta") or {}
    ag = summ.get("active_gib")
    ug = summ.get("unlockable_gib")
    return {
        "snapshot_file": os.path.basename(snapshot_path),
        "die_id_sha256": die_sha,
        "bdf": snap_bdf,
        "gpu_uuid": snap_uuid,
        "active_gib": float(ag) if isinstance(ag, (int, float)) and ag > 0 else None,
        "unlockable_gib": float(ug) if isinstance(ug, (int, float)) and ug > 0 else 0.0,
        "already_at_ceiling": bool(summ.get("already_at_ceiling", False)),
        "devida": meta.get("devida"),
        "topo": topo,
    }


def is_expected_memtest_exit(
    returncode: int | None,
    *,
    passed_banner_seen: bool,
    termination_stage: str,
    event_count: int,
    helper_ok: bool = True,
) -> bool:
    """Return True only when helper succeeded and returncode is an integer 0, signal stop, or documented non-abort code.

    Upstream memtest_vulkan v0.5.0 (src/close.rs) encodes exit codes with signature bits (rc & 0xE0) == 0x40:
      bit 0 (0x01): INITED_OK
      bit 1 (0x02): RUNTIME_ERRORS (non-fatal memory errors detected)
      bit 2 (0x04): RUNTIME_ABORT  (unexpected abort -> always treated as failure)
      bit 3 (0x08): USE_GRACEFUL_HANDLER
      bit 4 (0x10): QUIT_JOB_REQUESTED
    """
    if not helper_ok:
        return False
    if isinstance(returncode, bool) or not isinstance(returncode, int):
        return False
    if returncode == 0:
        return True
    # Always inspect documented memtest_vulkan v0.5.0 status codes FIRST so RUNTIME_ABORT (0x04, e.g. 71/0x47)
    # or failed init (not INITED_OK) is NEVER masked by post-pass Ctrl+C/signal teardown.
    if isinstance(returncode, int) and 0 <= returncode <= 255 and (returncode & 0xE0) == 0x40:
        inited_ok = bool(returncode & 0x01)
        runtime_errors = bool(returncode & 0x02)
        runtime_abort = bool(returncode & 0x04)
        graceful_handler = bool(returncode & 0x08)
        if runtime_abort:
            return False
        if inited_ok:
            if runtime_errors:
                return event_count > 0
            return bool(passed_banner_seen)
        # Upstream memtest_vulkan v0.5.0 parent wrapper exits 0x48 (72) or 0x58 (88) on graceful
        # Ctrl+C after printing "Standard 5-minute test PASSed!" / "no any errors, testing PASSed."
        if graceful_handler and not runtime_errors and passed_banner_seen and termination_stage in ("ctrl_c", "sigterm_pg"):
            return True
        return False
    # Ordinary signal-induced shutdown after pass banner (never accept arbitrary exit codes like 23 or 71)
    if passed_banner_seen:
        if termination_stage == "ctrl_c":
            return returncode in (-signal.SIGINT, 130)
        if termination_stage == "sigterm_pg":
            return returncode in (-signal.SIGTERM, 143, -signal.SIGINT, 130)
        if termination_stage == "sigkill_pg":
            return returncode in (-signal.SIGKILL, 137, -signal.SIGTERM, 143, -signal.SIGINT, 130)
    return False


def _load_snapshot_die_id(snapshot_path: str) -> str | None:
    if not snapshot_path:
        return None
    return _load_snapshot_metadata(snapshot_path)["die_id_sha256"]


def _infer_geom_gib(
    report: dict[str, Any],
    *,
    fb_total_mib: int | None = None,
    tested_gpu: dict[str, Any] | None = None,
    nsmi_text: str = "",
    explicit_vram_gib: float | None = None,
    mem_text: str = "",
    snapshot_path: str = "",
    snap_meta: dict[str, Any] | None = None,
) -> tuple[float | None, str]:
    """Infer verified GPU VRAM capacity in GiB and refuse contradictory explicit --vram-gib overrides.

    Returns (gib_or_None, source). Never silently defaults unknown capacity to 64 GiB.
    """
    measured: list[tuple[float, str]] = []

    if isinstance(fb_total_mib, int) and fb_total_mib > 0:
        measured.append((_mib_to_nominal_gib(fb_total_mib), "nvidia_smi"))
    elif nsmi_text:
        m = re.search(r"FB\s+Memory\s+Usage\s*\n\s*Total\s*:\s*(\d+)\s*MiB", nsmi_text, re.I)
        if m:
            measured.append((_mib_to_nominal_gib(int(m.group(1))), "nvidia_smi"))

    if tested_gpu and isinstance(tested_gpu.get("reported_gb"), int) and tested_gpu["reported_gb"] > 0:
        gb = int(tested_gpu["reported_gb"])
        if gb in (8, 10, 16, 24, 32, 40, 48, 64, 80, 96):
            measured.append((float(gb), "memtest_header"))
    elif mem_text and not (tested_gpu and tested_gpu.get("listed_devices")):
        m2 = re.search(r"DevId=0x[0-9a-fA-F]+[^\n]*?\b(\d+)\s*GB\b", mem_text)
        if m2:
            gb = int(m2.group(1))
            if gb in (8, 10, 16, 24, 32, 40, 48, 64, 80, 96):
                measured.append((float(gb), "memtest_header"))

    snap_gib: float | None = None
    if snap_meta and isinstance(snap_meta.get("active_gib"), (int, float)) and snap_meta["active_gib"] > 0:
        snap_gib = float(snap_meta["active_gib"])
    elif snapshot_path:
        topo = ht.load_snapshot_topo(snapshot_path)
        ag = topo.get("summary", {}).get("active_gib")
        if isinstance(ag, (int, float)) and ag > 0:
            snap_gib = float(ag)
    if snap_gib is not None:
        measured.append((snap_gib, "snapshot_topo"))

    if explicit_vram_gib is not None and explicit_vram_gib > 0:
        exp_val = float(explicit_vram_gib)
        live_measured = [(v, s) for v, s in measured if s in ("nvidia_smi", "memtest_header")]
        check_against = live_measured if live_measured else measured
        for m_val, m_src in check_against:
            if abs(exp_val - m_val) > 4.0:
                raise ValueError(
                    "REFUSED: explicit --vram-gib %.1f conflicts with measured GPU capacity %.1f GiB (%s)"
                    % (exp_val, m_val, m_src)
                )
        return exp_val, "explicit_arg"

    if measured:
        return measured[0]

    mb = report.get("tested_mb")
    if isinstance(mb, (int, float)) and mb > 0:
        if mb >= 68000:
            return 80.0, "memtest_tested_mb"
        if mb >= 50000:
            return 64.0, "memtest_tested_mb"

    return None, "unknown"


def _save_failed_evidence(payload: dict[str, Any], receipt_path: str, *, suffix: str = ".failed-restore-evidence.json") -> str:
    """Atomically write private 0600 failure evidence WITHOUT creating a verified receipt at receipt_path."""
    base = os.path.abspath(os.path.expanduser(str(receipt_path or "").strip()))
    if not base:
        return ""
    ev_path = base + suffix
    parent = os.path.dirname(ev_path) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.islink(ev_path):
        raise ValueError("refusing to overwrite symlink evidence path: %s" % ev_path)
    tmp_path = "%s.tmp.%d.%s" % (ev_path, os.getpid(), os.urandom(6).hex())
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=1, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, ev_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return ev_path


def _save_failed_restore_evidence(payload: dict[str, Any], receipt_path: str) -> str:
    return _save_failed_evidence(payload, receipt_path, suffix=".failed-restore-evidence.json")


def _run_local_nvidia_smi(bdf: str = "") -> str:
    if not shutil.which("nvidia-smi"):
        return ""
    cmd = ["nvidia-smi", "-q"]
    if bdf:
        cmd.extend(["-i", bdf])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if p.returncode == 0 and p.stdout:
            return p.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _probe_dmesg_readable() -> bool:
    if not shutil.which("dmesg"):
        return False
    try:
        p = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _run_local_dmesg() -> str:
    if not shutil.which("dmesg"):
        return ""
    try:
        p = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _run_remote_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str] | None,
    timeout: float,
    stream_cb: Callable[[str], None] | None,
    cancel_cb: Callable[[], None] | None = None,
):
    """Run remote SSH command; stream stderr into stream_cb live when provided, else use subprocess.run."""
    if stream_cb is None:
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    import threading
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    err_chunks: list[str] = []

    def _drain_err() -> None:
        assert proc.stderr is not None
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            fd = proc.stderr.fileno()
            while True:
                raw = os.read(fd, 4096)
                if not raw:
                    break
                ch = dec.decode(raw, final=False)
                if ch:
                    err_chunks.append(ch)
                    try:
                        stream_cb(ch)
                    except Exception:
                        pass
            tail = dec.decode(b"", final=True)
            if tail:
                err_chunks.append(tail)
                try:
                    stream_cb(tail)
                except Exception:
                    pass
        except Exception:
            pass

    out_chunks: list[str] = []

    def _drain_out() -> None:
        assert proc.stdout is not None
        try:
            data = proc.stdout.read()
            if data:
                out_chunks.append(data.decode("utf-8", errors="replace"))
        except Exception:
            pass

    t_out = threading.Thread(target=_drain_out, daemon=True)
    t_err = threading.Thread(target=_drain_err, daemon=True)
    t_out.start()
    t_err.start()
    try:
        proc.wait(timeout=timeout)
    except KeyboardInterrupt:
        if stream_cb is not None:
            try:
                stream_cb("\n[Ctrl+C] Stopping remote memtest_vulkan and restoring bench driver cleanly...\n")
            except Exception:
                pass
        if cancel_cb is not None:
            try:
                cancel_cb()
            except Exception:
                pass
        try:
            proc.wait(timeout=20.0)
        except Exception:
            proc.kill()
            proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        raise
    except subprocess.TimeoutExpired:
        if cancel_cb is not None:
            try:
                cancel_cb()
            except Exception:
                pass
        proc.kill()
        proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        raise
    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    for pipe in (proc.stdout, proc.stderr):
        try:
            if pipe is not None:
                pipe.close()
        except Exception:
            pass

    class _DoneProc:
        def __init__(self, rc: int, out: str, err: str):
            self.returncode = rc
            self.stdout = out
            self.stderr = err

    out_text = "".join(out_chunks).replace("\r\n", "\n")
    err_text = "".join(err_chunks).replace("\r\n", "\n")
    return _DoneProc(proc.returncode, out_text, err_text)


def run_mem_e2e(
    *,
    card_label: str = "",
    bdf: str = "",
    local: bool = False,
    host: str = "",
    temp_driver: bool = False,
    driver_dir: str = "",
    vk_dir: str = "",
    memtest_bin: str = "",
    fetch: bool = False,
    allow_unpinned: bool = False,
    allow_loaded_nvidia: bool = False,
    duration: float = DEFAULT_DURATION_S,
    snapshot: str = "",
    save_receipt: str = "",
    mock_log: str = "",
    mock_nsmi: str = "",
    mock_dmesg: str = "",
    vram_gib: float | None = None,
    cache_dir: str | None = None,
    ssh_cmd: list[str] | None = None,
    ssh_env: dict[str, str] | None = None,
    burn_lock: str | None = None,
    pico_lock: str | None = None,
    stream_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute end-to-end memtest_vulkan run (or --mock-log replay), reconcile identity/health, save 0600 receipt, and emit IFTTT."""
    clean_bdf = bp.parse_bdf(bdf)["canonical"] if bdf else ""
    snap_meta = _load_snapshot_metadata(snapshot) if snapshot else {}
    if not clean_bdf and snap_meta.get("bdf"):
        clean_bdf = str(snap_meta["bdf"])
    die_id_sha = snap_meta.get("die_id_sha256") if snap_meta else None

    if temp_driver and local and not mock_log:
        raise ValueError("REFUSED: --temp-driver is for bench profiles or --host, not --local")

    mode = "mock" if mock_log else ("temp_driver" if temp_driver else ("ssh" if host else "local"))
    mem_text = ""
    nsmi_pre = ""
    nsmi_post = ""
    dmesg_text = ""
    dmesg_capture_complete: bool | None = None
    exec_meta: dict[str, Any] = {}
    restore_meta: dict[str, Any] | None = None
    binary_info: dict[str, Any] | None = None
    icd_info: dict[str, Any] | None = None
    restore_failure_error = ""

    eff_burn_lock = burn_lock or os.environ.get("VFI_BURN_LOCK", DEFAULT_BURN_LOCK)
    eff_pico_lock = pico_lock or os.environ.get("VFI_PICO_LOCK", DEFAULT_PICO_LOCK)

    if mock_log:
        if not os.path.isfile(mock_log):
            raise FileNotFoundError("mock log not found: %s" % mock_log)
        mem_text = Path(mock_log).read_text(encoding="utf-8", errors="replace")
        if mock_nsmi:
            if not os.path.isfile(mock_nsmi):
                raise FileNotFoundError("mock nvidia-smi file not found: %s" % mock_nsmi)
            nsmi_post = Path(mock_nsmi).read_text(encoding="utf-8", errors="replace")
        if mock_dmesg:
            if not os.path.isfile(mock_dmesg):
                raise FileNotFoundError("mock dmesg file not found: %s" % mock_dmesg)
            dmesg_text = Path(mock_dmesg).read_text(encoding="utf-8", errors="replace")
            dmesg_capture_complete = True
        exec_meta = {"mode": "mock", "mock_log": os.path.basename(mock_log)}
    elif mode == "local":
        if memtest_bin:
            binary_info = verify_memtest_binary(memtest_bin, allow_unpinned=allow_unpinned)
        elif fetch:
            binary_info = fetch_memtest_vulkan(cache_dir=cache_dir, allow_unpinned=allow_unpinned)
        else:
            cand = os.path.join(cache_dir or default_cache_dir(), "memtest_vulkan")
            if os.path.isfile(cand):
                binary_info = verify_memtest_binary(cand, allow_unpinned=allow_unpinned)
            else:
                raise FileNotFoundError(
                    "memtest_vulkan binary not found in cache (%s); pass --memtest-bin PATH or --fetch" % cand
                )

        lock_fds = acquire_canonical_locks(eff_burn_lock, eff_pico_lock)
        run_env = dict(os.environ)
        icd_tmp = None
        try:
            detected_vk = detect_vk_dir(vk_dir=vk_dir, driver_dir=driver_dir)
            if detected_vk:
                icd_tmp = tempfile.mkdtemp(prefix="cimp-vk-icd-")
                icd_info = build_headless_vulkan_env(detected_vk, icd_tmp, base_env=run_env)
                run_env = icd_info["env"]
            if _proc_modules_has_nvidia() is False:
                _loc_bl = kernel_module_blacklist_blocks(read_proc_cmdline())
                if _loc_bl:
                    raise RuntimeError(format_module_blacklist_error(_loc_bl, temp_driver=False))
            nsmi_pre = _run_local_nvidia_smi(clean_bdf)
            dmesg_pre_raw = _run_local_dmesg()
            dmesg_pre_ok = True if dmesg_pre_raw != "" else _probe_dmesg_readable()
            dmesg_pre = dmesg_pre_raw.splitlines()
            exec_meta = run_memtest_pty(
                [binary_info["path"]],
                env=run_env,
                timeout=duration,
                stop_on_pass=True,
                target_bdf=clean_bdf,
                stream_cb=stream_cb,
            )
            exec_meta["locks_acquired"] = True
            exec_meta["lock_paths"] = [eff_burn_lock, eff_pico_lock]
            mem_text = exec_meta.pop("stdout", "")
            nsmi_post = _run_local_nvidia_smi(clean_bdf)
            dmesg_post_raw = _run_local_dmesg()
            dmesg_post_ok = True if dmesg_post_raw != "" else _probe_dmesg_readable()
            dmesg_post = dmesg_post_raw.splitlines()
            dm_info = compute_dmesg_delta(dmesg_pre, dmesg_post, pre_ok=dmesg_pre_ok, post_ok=dmesg_post_ok)
            dmesg_text = "\n".join(dm_info["delta_lines"])
            dmesg_capture_complete = bool(dm_info["complete"])
            exec_meta["dmesg_capture_complete"] = dmesg_capture_complete
            exec_meta["dmesg_rotated"] = bool(dm_info["rotated"])
            exec_meta["dmesg_boundary_lost"] = bool(dm_info["boundary_lost"])
        finally:
            if icd_tmp:
                shutil.rmtree(icd_tmp, ignore_errors=True)
            release_canonical_locks(lock_fds)
        if exec_meta.get("selection_error"):
            raise ValueError(exec_meta["selection_error"])
    elif mode == "temp_driver":
        if not host and not ssh_cmd:
            raise ValueError("REFUSED: --temp-driver requires --host or a configured bench profile")
        if not clean_bdf:
            raise ValueError("REFUSED: --temp-driver requires target PCI --bdf (or profile BDF)")
        clean_drv = (
            validate_safe_path(driver_dir, "--driver-dir")
            if (driver_dir and driver_dir not in ("system", "auto"))
            else (driver_dir or "auto")
        )
        clean_vk = validate_safe_path(vk_dir, "--vk-dir") if vk_dir else ""
        clean_bin = (
            validate_safe_path(memtest_bin, "--memtest-bin")
            if (memtest_bin and memtest_bin != "auto")
            else "auto"
        )
        pty_b64 = base64.b64encode(REMOTE_PTY_EXEC_PY.encode("utf-8")).decode("ascii")
        wrapper_b64 = base64.b64encode(TEMP_DRIVER_MEM_WRAPPER_SH.encode("utf-8")).decode("ascii")

        args_sh = " ".join(
            shlex.quote(x)
            for x in [
                clean_bdf,
                clean_drv,
                clean_vk,
                clean_bin,
                str(float(duration)),
                "1" if allow_unpinned else "0",
                "1" if allow_loaded_nvidia else "0",
                die_id_sha or "",
                pty_b64,
            ]
        )
        remote_pidfile = "/tmp/cimp-mem-pid.%s.pid" % hashlib.sha256(os.urandom(16)).hexdigest()[:12]
        stream_env_pfx = "CIMP_MEM_STREAM_STDERR=1 " if stream_cb is not None else ""
        pid_env_pfx = "CIMP_MEM_PIDFILE=%s " % shlex.quote(remote_pidfile)
        remote_cmd = (
            "W=$(mktemp /tmp/cimp-mem-wrap.XXXXXX.sh) && chmod 700 \"$W\" && "
            "python3 -c 'import base64,sys; open(sys.argv[2],\"w\").write(base64.b64decode(sys.argv[1]).decode())' "
            + shlex.quote(wrapper_b64) + " \"$W\" && "
            + pid_env_pfx + stream_env_pfx + "bash \"$W\" " + args_sh + "; RC=$?; rm -f \"$W\"; exit $RC"
        )
        cmd_prefix = list(ssh_cmd) if ssh_cmd else ["ssh", "-o", "BatchMode=yes", validate_host_arg(host)]

        def _cancel_remote() -> None:
            kill_cmd = (
                "if [ -r %s ]; then P=$(cat %s 2>/dev/null); [ -n \"$P\" ] && kill -TERM \"$P\" 2>/dev/null || true; fi"
                % (shlex.quote(remote_pidfile), shlex.quote(remote_pidfile))
            )
            subprocess.run(cmd_prefix + [kill_cmd], env=ssh_env, capture_output=True, text=True, timeout=10)

        proc = _run_remote_subprocess(
            cmd_prefix + [remote_cmd],
            env=ssh_env,
            timeout=int(duration) + 120,
            stream_cb=stream_cb,
            cancel_cb=_cancel_remote if stream_cb is not None else None,
        )
        run_obj = _extract_sentinel_json(proc.stdout or "", RUN_SENTINEL)
        restore_meta = _extract_sentinel_json(proc.stdout or "", RESTORE_SENTINEL)
        if proc.returncode == 75 or (run_obj and run_obj.get("lock_busy")):
            errs = (run_obj or {}).get("errors") or ["REFUSED: canonical bench lock busy"]
            raise LockBusyError("; ".join(str(e) for e in errs))
        if not run_obj or not run_obj.get("ok"):
            errs = (run_obj or {}).get("errors") or [proc.stderr.strip() or proc.stdout.strip() or ("rc=%d" % proc.returncode)]
            if isinstance(restore_meta, dict) and restore_meta.get("ok") is False:
                errs = list(errs) + ["driver restore failed (driver=%s nvidia_still_loaded=%s err=%s)" % (
                    restore_meta.get("restored_driver"), restore_meta.get("nvidia_still_loaded"), restore_meta.get("error")
                )]
            raise RuntimeError("; ".join(str(e) for e in errs))
        mem_text = run_obj.get("memtest_log", "")
        nsmi_pre = run_obj.get("nvidia_smi_pre", "")
        nsmi_post = run_obj.get("nvidia_smi_post", "")
        dmesg_text = run_obj.get("dmesg_delta", "")
        binary_info = run_obj.get("binary") or None
        exec_meta = dict(run_obj.get("meta") or {})
        exec_meta["vk_dir"] = run_obj.get("vk_dir", "")
        exec_meta["temp_driver_used"] = True
        exec_meta["transport_rc"] = proc.returncode
        if "dmesg_capture_complete" in run_obj:
            dmesg_capture_complete = bool(run_obj.get("dmesg_capture_complete"))
        elif "dmesg_capture_complete" in exec_meta:
            dmesg_capture_complete = bool(exec_meta.get("dmesg_capture_complete"))
        if exec_meta.get("selection_error"):
            raise ValueError(exec_meta["selection_error"])

        restore_ok = isinstance(restore_meta, dict) and (restore_meta.get("ok") is True)
        if (not restore_ok) or (proc.returncode != 0):
            if restore_meta is None:
                restore_failure_error = (
                    "temp-driver restore confirmation missing (transport rc=%d); bench driver state is unknown"
                    % proc.returncode
                )
            elif restore_meta.get("ok") is not True:
                restore_failure_error = (
                    "temp-driver driver restore failed (rc=%d, restored_driver=%r, orig_driver=%r, nvidia_still_loaded=%s, error=%r)"
                    % (
                        proc.returncode,
                        restore_meta.get("restored_driver"),
                        restore_meta.get("orig_driver"),
                        restore_meta.get("nvidia_still_loaded"),
                        restore_meta.get("error"),
                    )
                )
            else:
                restore_failure_error = "temp-driver transport exited non-zero (rc=%d)" % proc.returncode
    else:
        clean_host = validate_host_arg(host)
        clean_bin = validate_safe_path(memtest_bin or "memtest_vulkan", "--memtest-bin")
        clean_vk = validate_safe_path(vk_dir, "--vk-dir") if vk_dir else ""
        pty_b64 = base64.b64encode(REMOTE_PTY_EXEC_PY.encode("utf-8")).decode("ascii")
        runner_b64 = base64.b64encode(SSH_MEM_RUNNER_PY.encode("utf-8")).decode("ascii")
        args_sh = " ".join(
            shlex.quote(x)
            for x in [
                clean_bdf,
                clean_bin,
                str(float(duration)),
                "1" if allow_unpinned else "0",
                clean_vk,
                pty_b64,
            ]
        )
        stream_env_pfx = "CIMP_MEM_STREAM_STDERR=1 " if stream_cb is not None else ""
        remote_cmd = (
            "S=$(mktemp /tmp/cimp-mem-ssh.XXXXXX.py) && chmod 700 \"$S\" && "
            "python3 -c 'import base64,sys; open(sys.argv[2],\"w\").write(base64.b64decode(sys.argv[1]).decode())' "
            + shlex.quote(runner_b64) + " \"$S\" && "
            + stream_env_pfx + "python3 \"$S\" " + args_sh + "; RC=$?; rm -f \"$S\"; exit $RC"
        )
        cmd_prefix = list(ssh_cmd) if ssh_cmd else ["ssh", "-o", "BatchMode=yes", clean_host]
        proc = _run_remote_subprocess(
            cmd_prefix + [remote_cmd], env=ssh_env, timeout=int(duration) + 120, stream_cb=stream_cb
        )
        run_obj = _extract_sentinel_json(proc.stdout or "", RUN_SENTINEL)
        if proc.returncode == 75 or (run_obj and run_obj.get("lock_busy")):
            errs = (run_obj or {}).get("errors") or ["REFUSED: canonical remote lock busy"]
            raise LockBusyError("; ".join(str(e) for e in errs))
        if proc.returncode != 0 or not run_obj or not run_obj.get("ok"):
            errs = (run_obj or {}).get("errors") or [(proc.stderr or proc.stdout).strip()[:300] or ("rc=%d" % proc.returncode)]
            raise RuntimeError("remote memtest_vulkan failed (rc=%d): %s" % (proc.returncode, "; ".join(str(e) for e in errs)))
        mem_text = run_obj.get("memtest_log", "")
        nsmi_pre = run_obj.get("nvidia_smi_pre", "")
        nsmi_post = run_obj.get("nvidia_smi_post", "")
        dmesg_text = run_obj.get("dmesg_delta", "")
        binary_info = run_obj.get("binary") or None
        exec_meta = dict(run_obj.get("meta") or {})
        exec_meta["vk_dir"] = run_obj.get("vk_dir", "")
        exec_meta["transport_rc"] = proc.returncode
        if "dmesg_capture_complete" in run_obj:
            dmesg_capture_complete = bool(run_obj.get("dmesg_capture_complete"))
        elif "dmesg_capture_complete" in exec_meta:
            dmesg_capture_complete = bool(exec_meta.get("dmesg_capture_complete"))
        if exec_meta.get("selection_error"):
            raise ValueError(exec_meta["selection_error"])

    def _corroborate_snapshot(id_info: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        """Verify snapshot compatibility and require a durable identity link before binding card_identity.die_id_sha256.

        A reused PCI slot + same capacity (e.g. a8 and a9 on the same 0000:01:00.0 bench) does NOT prove two
        artifacts belong to the same silicon die. Only live --temp-driver BAR0 verification or a matching durable
        gpu_uuid binds card_identity.die_id_sha256; otherwise the observed runtime GPU UUID is preserved and the
        uncorroborated snapshot is labeled separately in snapshot_context.
        """
        if not snap_meta:
            return None, None
        resolved_b = id_info.get("resolved_bdf") or ""
        resolved_u = id_info.get("resolved_uuid") or ""
        snap_b = snap_meta.get("bdf") or ""
        snap_u = snap_meta.get("gpu_uuid") or ""

        if snap_u and resolved_u and snap_u != resolved_u:
            raise ValueError(
                "REFUSED: snapshot gpu_uuid %s conflicts with tested GPU UUID %s"
                % (snap_u, resolved_u)
            )
        if mode != "temp_driver":
            if resolved_b:
                if not snap_b:
                    raise ValueError(
                        "REFUSED: snapshot %s has no BDF to corroborate tested GPU %s; use --temp-driver for live BAR0 die-ID verification"
                        % (snapshot, resolved_b)
                    )
                if snap_b != resolved_b:
                    raise ValueError(
                        "REFUSED: snapshot BDF %s conflicts with tested GPU BDF %s; cannot attach uncorroborated die_id_sha256 without live --temp-driver BAR0 check"
                        % (snap_b, resolved_b)
                    )
            snap_g = snap_meta.get("active_gib")
            if snap_g is not None:
                fb_mib = id_info.get("fb_total_mib")
                if isinstance(fb_mib, int) and fb_mib > 0:
                    nsmi_g = _mib_to_nominal_gib(fb_mib)
                    if abs(snap_g - nsmi_g) > 4.0:
                        raise ValueError(
                            "REFUSED: snapshot active capacity %.0f GiB conflicts with nvidia-smi capacity %.1f GiB"
                            % (snap_g, nsmi_g)
                        )
                rep_gb = (id_info.get("tested_gpu") or {}).get("reported_gb")
                if isinstance(rep_gb, int) and rep_gb > 0 and abs(snap_g - float(rep_gb)) > 4.0:
                    raise ValueError(
                        "REFUSED: snapshot active capacity %.0f GiB conflicts with workload capacity %d GiB"
                        % (snap_g, rep_gb)
                    )

        if mode == "temp_driver":
            ctx = {
                "snapshot_file": snap_meta.get("snapshot_file", ""),
                "snapshot_die_id_sha256": die_id_sha,
                "snapshot_bdf": snap_b,
                "snapshot_active_gib": snap_meta.get("active_gib"),
                "corroborated": True,
                "binding_status": "live_bar0_verified",
            }
            return ctx, die_id_sha
        if snap_u and resolved_u and snap_u == resolved_u:
            ctx = {
                "snapshot_file": snap_meta.get("snapshot_file", ""),
                "snapshot_die_id_sha256": die_id_sha,
                "snapshot_bdf": snap_b,
                "snapshot_gpu_uuid": snap_u,
                "snapshot_active_gib": snap_meta.get("active_gib"),
                "corroborated": True,
                "binding_status": "durable_gpu_uuid_matched",
            }
            return ctx, die_id_sha

        ctx = {
            "snapshot_file": snap_meta.get("snapshot_file", ""),
            "snapshot_die_id_sha256": die_id_sha,
            "snapshot_bdf": snap_b,
            "snapshot_active_gib": snap_meta.get("active_gib"),
            "corroborated": False,
            "binding_status": "uncorroborated_snapshot",
            "reason": (
                "PCI slot and capacity match do not prove silicon die identity across slot reuse; "
                "live --temp-driver BAR0 verification or matching durable snapshot gpu_uuid is required "
                "to bind card_identity.die_id_sha256."
            ),
        }
        return ctx, None

    def _build_triage_and_health(
        id_info: dict[str, Any],
        *,
        snap_ctx: dict[str, Any] | None = None,
        bound_die_id: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], float | None, bool, str]:
        resolved_bdf = id_info["resolved_bdf"]
        resolved_uuid = id_info["resolved_uuid"]
        tested_bd = (id_info.get("tested_gpu") or {}).get("bus_dev")
        xid_info = extract_dmesg_xids(
            dmesg_text,
            target_bdf=resolved_bdf or None,
            target_bus_dev=tested_bd,
            multi_gpu_present=id_info["multi_gpu_present"],
        )
        tested_meta = id_info.get("tested_gpu") or {}
        diag_info = filter_hbm_diag_lines_for_target(
            dmesg_text,
            target_bdf=resolved_bdf or None,
            target_bus_dev=tested_bd,
            target_gpu_uuid=resolved_uuid,
            multi_gpu_present=id_info["multi_gpu_present"],
            host_bdfs=id_info.get("all_bdfs"),
            excluded_bdfs=tested_meta.get("other_index_full_bdfs"),
            excluded_uuids=tested_meta.get("other_index_uuids"),
            ambiguous_bus_dev=bool(tested_meta.get("duplicate_bus_dev_listed")),
        )
        context_lines = list(id_info["target_nsmi_lines"])
        if dmesg_text:
            context_lines.extend(dmesg_text.splitlines())

        rt_ctx = bp.extract_runtime_context(
            context_lines,
            target_bdf=resolved_bdf or None,
            target_gpu_uuid=resolved_uuid,
        )
        hw_rr = rt_ctx.get("hw_remapped_rows") or {}

        snap_corrob = bool(snap_ctx and snap_ctx.get("corroborated"))
        inferred_vram, cap_source = _infer_geom_gib(
            bp.parse_log_lines(mem_text.splitlines()),
            fb_total_mib=id_info["fb_total_mib"],
            tested_gpu=id_info["tested_gpu"],
            nsmi_text="\n".join(id_info["target_nsmi_lines"]),
            explicit_vram_gib=vram_gib,
            mem_text=mem_text,
            snapshot_path=(snapshot if snap_corrob else ""),
            snap_meta=(snap_meta if snap_corrob else None),
        )
        cap_verified = inferred_vram is not None and inferred_vram > 0

        triage_rep = bp.run_triage(
            log_lines=mem_text.splitlines(),
            diag_lines=diag_info["target_diag_lines"] if diag_info["target_diag_lines"] else None,
            vram_gib=inferred_vram if cap_verified else 64.0,
            card_label=card_label or None,
            bdf=resolved_bdf or None,
            gpu_uuid=resolved_uuid,
            die_id_sha256=bound_die_id,
            ecc_mode=rt_ctx.get("ecc_mode"),
            driver_build=rt_ctx.get("driver_build"),
            driver_retired_pages_64k=rt_ctx.get("driver_retired_pages_64k"),
            hw_remapped_correctable=hw_rr.get("correctable"),
            hw_remapped_uncorrectable=hw_rr.get("uncorrectable"),
            hw_remapped_pending=hw_rr.get("pending"),
            hw_remapped_failure=hw_rr.get("failure_occurred"),
        )
        triage_rep["capacity_verified"] = cap_verified
        triage_rep["capacity_source"] = cap_source
        triage_rep["vram_gib_inferred"] = inferred_vram
        if snap_ctx is not None:
            triage_rep["snapshot_context"] = snap_ctx
            if not snap_ctx.get("corroborated"):
                triage_rep.setdefault("warnings", []).append(
                    "Snapshot %s (%s) is uncorroborated for this run; card_identity.die_id_sha256 was NOT attached to avoid mixing cards across slot reuse."
                    % (snap_ctx.get("snapshot_file") or "snapshot", snap_ctx.get("snapshot_die_id_sha256") or "?")
                )
        if not cap_verified:
            triage_rep.setdefault("warnings", []).append(
                "VRAM capacity is unverified (unknown); 64 GiB used only as nominal triage math bound, "
                "and hardware-change/clearance recommendations are withheld."
            )
        if diag_info["attribution_blocked"]:
            triage_rep["diag_attribution_blocked"] = True
            triage_rep.setdefault("warnings", []).append(
                "Excluded %d foreign and %d unattributed HBM_DIAG line(s); physical page mapping and retirement advice withheld until target-GPU allocation is captured."
                % (len(diag_info["foreign_diag_lines"]), len(diag_info["unattributed_diag_lines"]))
            )
        elif diag_info["foreign_diag_lines"]:
            triage_rep.setdefault("warnings", []).append(
                "Excluded %d HBM_DIAG line(s) belonging to other GPU(s)." % len(diag_info["foreign_diag_lines"])
            )

        dev_id = (id_info.get("tested_gpu") or {}).get("dev_id") or (snap_meta.get("devida") if (snap_meta and snap_corrob) else None)
        snap_ceiling = snap_meta.get("already_at_ceiling") if (snap_meta and snap_corrob) else None
        snap_unlock_g = snap_meta.get("unlockable_gib") if (snap_meta and snap_corrob) else None
        device_health = evaluate_device_health(
            triage_rep,
            xid_info=xid_info,
            volatile_ecc_uncorrectable=id_info["volatile_ecc_uncorrectable"],
            volatile_ecc_dram_correctable=id_info.get("volatile_ecc_dram_correctable"),
            volatile_ecc_dram_correctable_run=id_info.get("volatile_ecc_dram_correctable_run"),
            volatile_ecc_dram_has_pre=bool(id_info.get("volatile_ecc_dram_has_pre")),
            volatile_ecc_sram_correctable=id_info.get("volatile_ecc_sram_correctable"),
            volatile_ecc_sram_correctable_run=id_info.get("volatile_ecc_sram_correctable_run"),
            volatile_ecc_sram_has_pre=bool(id_info.get("volatile_ecc_sram_has_pre")),
            aggregate_ecc_dram_correctable=id_info.get("aggregate_ecc_dram_correctable"),
            aggregate_ecc_sram_correctable=id_info.get("aggregate_ecc_sram_correctable"),
            bank_remap_histogram=id_info.get("bank_remap_histogram"),
            capacity_verified=cap_verified,
            geom_gib=inferred_vram,
            nsmi_present=id_info["nsmi_present"],
            pre_only_nsmi_fallback=bool(id_info.get("pre_only_nsmi_fallback")),
            dmesg_capture_complete=dmesg_capture_complete,
            dev_id=dev_id,
            snapshot_already_at_ceiling=snap_ceiling,
            snapshot_unlockable_gib=snap_unlock_g,
        )
        triage_rep["device_health"] = device_health
        if any(id_info.get(k) is not None for k in (
            "volatile_ecc_dram_correctable", "volatile_ecc_sram_correctable",
            "volatile_ecc_uncorrectable", "aggregate_ecc_dram_correctable",
            "aggregate_ecc_sram_correctable", "aggregate_ecc_uncorrectable",
        )):
            triage_rep.setdefault("runtime_context", {})["ecc_counters"] = {
                "volatile_dram_correctable": id_info.get("volatile_ecc_dram_correctable"),
                "volatile_dram_correctable_run": id_info.get("volatile_ecc_dram_correctable_run"),
                "volatile_sram_correctable": id_info.get("volatile_ecc_sram_correctable"),
                "volatile_sram_correctable_run": id_info.get("volatile_ecc_sram_correctable_run"),
                "volatile_uncorrectable": id_info.get("volatile_ecc_uncorrectable"),
                "aggregate_dram_correctable": id_info.get("aggregate_ecc_dram_correctable"),
                "aggregate_sram_correctable": id_info.get("aggregate_ecc_sram_correctable"),
                "aggregate_uncorrectable": id_info.get("aggregate_ecc_uncorrectable"),
            }
        if id_info.get("bank_remap_histogram"):
            triage_rep.setdefault("runtime_context", {}).setdefault("hw_remapped_rows", {})["bank_histogram"] = dict(
                id_info["bank_remap_histogram"]
            )
        for w_msg in (device_health.get("warnings") or []):
            if w_msg not in triage_rep.setdefault("warnings", []):
                triage_rep["warnings"].append(w_msg)
        return triage_rep, device_health, inferred_vram, cap_verified, cap_source

    # If temp-driver restore failed, preserve captured evidence and return ok=False without saving a verified receipt
    if restore_failure_error:
        triage_rep_fail: dict[str, Any] | None = None
        device_health_fail: dict[str, Any] | None = None
        inferred_vram_fail: float | None = None
        cap_verified_fail = False
        try:
            id_info = reconcile_gpu_identity(
                requested_bdf=clean_bdf,
                mem_text=mem_text,
                nsmi_pre=nsmi_pre,
                nsmi_post=nsmi_post,
            )
            snap_ctx_f, bound_die_f = _corroborate_snapshot(id_info)
            triage_rep_fail, device_health_fail, inferred_vram_fail, cap_verified_fail, _ = _build_triage_and_health(
                id_info, snap_ctx=snap_ctx_f, bound_die_id=bound_die_f
            )
            device_health_fail["cleared_for_production"] = False
            device_health_fail["blockers"] = list(device_health_fail.get("blockers") or []) + [restore_failure_error]
            triage_rep_fail["device_health"] = device_health_fail
            triage_rep_fail["operation_ok"] = False
            triage_rep_fail["operation_error"] = restore_failure_error
        except Exception:
            pass

        fail_ifttt = {
            "stage": "restore_failed",
            "code": "RESTORE_FAILED",
            "severity": "red",
            "geom_gib": inferred_vram_fail,
            "headline": "OPERATION FAILED: %s. Bench is NOT safe to glitch until driver restoration is completed or cold-booted." % restore_failure_error,
            "steps": [
                "Captured memory-test evidence was preserved without marking this run successful or saving a verified receipt.",
                "Unload remaining nvidia modules and rebind pci-stub (or cold-cycle the bench) before any glitch or burn attempt.",
                "Do not treat this failed-restore run as production clearance.",
            ],
        }
        if isinstance(triage_rep_fail, dict):
            triage_rep_fail["ifttt"] = fail_ifttt

        raw_ev = {
            "memtest_log": mem_text,
            "nvidia_smi_pre": nsmi_pre,
            "nvidia_smi_post": nsmi_post,
            "dmesg_delta": dmesg_text,
        }
        ev_payload = {
            "ok": False,
            "error": restore_failure_error,
            "mode": mode,
            "vram_gib": inferred_vram_fail,
            "capacity_verified": cap_verified_fail,
            "binary": binary_info,
            "exec": exec_meta,
            "restore": restore_meta,
            "device_health": device_health_fail,
            "ifttt": fail_ifttt,
            "report": triage_rep_fail,
            "raw_evidence": raw_ev,
        }
        ev_path = _save_failed_evidence(ev_payload, save_receipt, suffix=".failed-restore-evidence.json") if save_receipt else ""
        return {
            "ok": False,
            "error": restore_failure_error,
            "mode": mode,
            "vram_gib": inferred_vram_fail,
            "capacity_verified": cap_verified_fail,
            "binary": binary_info,
            "headless_icd": {k: v for k, v in icd_info.items() if k != "env"} if icd_info else None,
            "exec": exec_meta,
            "restore": restore_meta,
            "device_health": device_health_fail,
            "receipt_path": "",
            "evidence_path": ev_path,
            "raw_evidence": raw_ev,
            "report": triage_rep_fail,
            "ifttt": fail_ifttt,
        }

    # Check unexpected worker startup/runtime failure BEFORE strict multi-GPU identity checks so a crashed
    # worker (whether 0 events or 1+ parsed memory errors!) still reports WORKER_FAILED while preserving evidence.
    worker_rc = exec_meta.get("returncode") if mode != "mock" else None
    worker_passed = bool(exec_meta.get("passed_banner_seen"))
    worker_stage = str(exec_meta.get("termination_stage", "natural"))
    helper_ok = bool(exec_meta.get("pty_helper_ok", True)) if mode != "mock" else True
    parsed_precheck = bp.parse_log_lines(mem_text.splitlines())
    precheck_events = len(parsed_precheck.get("events") or [])
    if (
        mode != "mock"
        and not is_expected_memtest_exit(
            worker_rc,
            passed_banner_seen=worker_passed,
            termination_stage=worker_stage,
            event_count=precheck_events,
            helper_ok=helper_ok,
        )
    ):
        if not helper_ok or isinstance(worker_rc, bool) or not isinstance(worker_rc, int):
            helper_detail = str(exec_meta.get("pty_helper_error") or "worker exit status was not recorded")
            worker_err = (
                "memtest_vulkan worker exit status missing or PTY helper failed (%s; status=%r, stage=%s, parsed_events=%d)"
                % (helper_detail, worker_rc, worker_stage, precheck_events)
            )
        else:
            worker_err = (
                "memtest_vulkan worker exited unexpectedly with status %s (stage=%s, parsed_events=%d)"
                % (worker_rc, worker_stage, precheck_events)
            )
        triage_rep_w: dict[str, Any]
        device_health_w: dict[str, Any]
        inferred_vram_w: float | None = None
        cap_verified_w = False
        cap_source_w = "unknown"
        snap_ctx_w: dict[str, Any] | None = None
        try:
            id_w = reconcile_gpu_identity(
                requested_bdf=clean_bdf,
                mem_text=mem_text,
                nsmi_pre=nsmi_pre,
                nsmi_post=nsmi_post,
            )
            snap_ctx_w, bound_die_w = _corroborate_snapshot(id_w)
            triage_rep_w, device_health_w, inferred_vram_w, cap_verified_w, cap_source_w = _build_triage_and_health(
                id_w, snap_ctx=snap_ctx_w, bound_die_id=bound_die_w
            )
        except Exception:
            triage_rep_w = bp.run_triage(
                log_lines=mem_text.splitlines(),
                vram_gib=float(vram_gib) if (vram_gib and vram_gib > 0) else 64.0,
                card_label=card_label or None,
                bdf=clean_bdf or None,
            )
            triage_rep_w["capacity_verified"] = False
            triage_rep_w["capacity_source"] = "unknown"
            triage_rep_w["vram_gib_inferred"] = None
            device_health_w = evaluate_device_health(
                triage_rep_w,
                capacity_verified=False,
                geom_gib=None,
                nsmi_present=False,
                dmesg_capture_complete=dmesg_capture_complete,
            )
        triage_rep_w["operation_ok"] = False
        triage_rep_w["operation_error"] = worker_err
        device_health_w["status"] = "FAULT"
        device_health_w["cleared_for_production"] = False
        device_health_w["blockers"] = list(device_health_w.get("blockers") or []) + [worker_err]
        triage_rep_w["device_health"] = device_health_w
        worker_ifttt = {
            "stage": "worker_failed",
            "code": "WORKER_FAILED",
            "severity": "red",
            "geom_gib": inferred_vram_w,
            "headline": "OPERATION FAILED: %s." % worker_err,
            "steps": [
                "Inspect the preserved memtest_vulkan output, Vulkan ICD setup, and driver state.",
                "Diagnostic evidence was preserved without marking this run successful or writing a verified receipt.",
            ],
        }
        triage_rep_w["ifttt"] = worker_ifttt
        raw_ev = {
            "memtest_log": mem_text,
            "nvidia_smi_pre": nsmi_pre,
            "nvidia_smi_post": nsmi_post,
            "dmesg_delta": dmesg_text,
        }
        ev_payload = {
            "ok": False,
            "error": worker_err,
            "mode": mode,
            "vram_gib": inferred_vram_w,
            "capacity_verified": cap_verified_w,
            "capacity_source": cap_source_w,
            "binary": binary_info,
            "exec": exec_meta,
            "restore": restore_meta,
            "device_health": device_health_w,
            "ifttt": worker_ifttt,
            "report": triage_rep_w,
            "raw_evidence": raw_ev,
        }
        ev_path = _save_failed_evidence(ev_payload, save_receipt, suffix=".failed-run-evidence.json") if save_receipt else ""
        return {
            "ok": False,
            "error": worker_err,
            "mode": mode,
            "vram_gib": inferred_vram_w,
            "capacity_verified": cap_verified_w,
            "capacity_source": cap_source_w,
            "binary": binary_info,
            "headless_icd": {k: v for k, v in icd_info.items() if k != "env"} if icd_info else None,
            "exec": exec_meta,
            "restore": restore_meta,
            "device_health": device_health_w,
            "receipt_path": "",
            "evidence_path": ev_path,
            "raw_evidence": raw_ev,
            "report": triage_rep_w,
            "ifttt": worker_ifttt,
        }

    # Normal completed run: strictly reconcile GPU identity, corroborate snapshot, evaluate Xids/HBM_DIAG/health
    id_info = reconcile_gpu_identity(
        requested_bdf=clean_bdf,
        mem_text=mem_text,
        nsmi_pre=nsmi_pre,
        nsmi_post=nsmi_post,
    )
    snap_ctx, bound_die_id = _corroborate_snapshot(id_info)
    triage_rep, device_health, inferred_vram, capacity_verified, cap_source = _build_triage_and_health(
        id_info, snap_ctx=snap_ctx, bound_die_id=bound_die_id
    )

    ifttt = compute_ifttt_next_step(
        triage_rep,
        card_geom_gib=inferred_vram,
        capacity_verified=capacity_verified,
        device_health=device_health,
    )
    triage_rep["ifttt"] = ifttt

    saved_path = ""
    if save_receipt:
        saved_path = bp.save_receipt(triage_rep, save_receipt)

    return {
        "ok": True,
        "mode": mode,
        "vram_gib": inferred_vram,
        "capacity_verified": capacity_verified,
        "capacity_source": cap_source,
        "binary": binary_info,
        "headless_icd": {k: v for k, v in icd_info.items() if k != "env"} if icd_info else None,
        "exec": exec_meta,
        "restore": restore_meta,
        "device_health": device_health,
        "snapshot_context": snap_ctx,
        "receipt_path": saved_path,
        "report": triage_rep,
        "ifttt": ifttt,
    }
