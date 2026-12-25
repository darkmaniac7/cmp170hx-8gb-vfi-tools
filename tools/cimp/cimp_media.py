#!/usr/bin/env python3
"""In-app GA100 functional media & HBM2e ECC verifier (NVDEC, NVJPG, OFA, ECC).

Runs read-only hardware decode/image/optical-flow and HBM2e ECC sweep tests
against a target GPU resolved strictly by PCI Bus ID, diffs dmesg for new NVRM
Xids, evaluates results fail-closed, and writes a private mode-0600 JSON receipt.

MIG (sys_pipe) is intentionally excluded because it requires an A100 VBIOS
and nvidia-smi MIG mode activation rather than media/ECC functional testing.

Never loads kernel drivers implicitly on any transport (--local, --host, or
bench): checks /proc/modules and sysfs PCI driver binding BEFORE invoking any
NVIDIA userspace tool. On a driverless pci-stub glitch bench, reports
DRIVER_NOT_LOADED unless the operator explicitly requests guarded cold-boot
temp-driver mode (--temp-driver), which verifies live bench identity, zero
pre-loaded nvidia modules, free Pico lock, DSOV==1, EN_SW==0, and non-recovery
BAR1 before loading and unconditionally restores ONLY this BDF to its exact
original binding while checking outer dmesg Xids across load and restore.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import io
import json
import lzma
import math
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP_DIR = os.path.dirname(os.path.abspath(__file__))
for _p in (TOOLS_DIR, CIMP_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cimp_a100 as ca  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_plan as cp  # noqa: E402


ALLOWED_TEST_GROUPS: tuple[str, ...] = ("nvdec", "nvjpg_ofa", "ecc")
DEFAULT_MEDIA_GROUPS: tuple[str, ...] = ("nvdec", "nvjpg_ofa")
DEFAULT_NVDEC_CODECS: tuple[str, ...] = ("h264", "hevc")
ALLOWED_NVDEC_CODECS: tuple[str, ...] = ("h264", "hevc", "vp9")
CMP_FIRMWARE_DIDS: tuple[str, ...] = ("0x20c2", "0x2082")
A100_FIRMWARE_DIDS: tuple[str, ...] = ("0x20b5", "0x20f1", "0x20f5")
TEMP_DRIVER_DIDS: tuple[str, ...] = ("0x20c2", "0x20b5", "0x20f1", "0x20f5")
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
        key = tok[:eq].replace("-", "_")
        if key != "module_blacklist":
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
    p_cmd = path or os.environ.get("CIMP_MEDIA_PROC_CMDLINE") or os.environ.get("CIMP_PROC_CMDLINE") or "/proc/cmdline"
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
        "Kernel command line module_blacklist= blocks %s "
        "(manual modprobe/insmod and --temp-driver fail with Operation not permitted until reboot). "
        "Boot an entry that uses modprobe.blacklist= instead, or boot the normal NVIDIA driver entry."
        % mods
    )


def inspect_modprobe_module(mod: str) -> dict:
    """Check system module availability with modprobe --show-depends (never modprobe -n)."""
    try:
        p = subprocess.run(["modprobe", "--show-depends", mod], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        return {"available": False, "ignore_install": False, "install_stub": "", "error": str(e)}
    if p.returncode != 0:
        detail = (p.stderr or p.stdout or "").strip().splitlines()
        return {
            "available": False,
            "ignore_install": False,
            "install_stub": "",
            "error": detail[-1][:160] if detail else ("modprobe --show-depends %s exited rc=%d" % (mod, p.returncode)),
        }
    lines = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    if lines and lines[-1].startswith("install "):
        cmd_s = lines[-1][len("install "):].strip()
        if cmd_s in _MODPROBE_BLOCK_CMDS:
            try:
                p2 = subprocess.run(
                    ["modprobe", "--ignore-install", "--show-depends", mod],
                    capture_output=True, text=True, timeout=5,
                )
            except (OSError, subprocess.SubprocessError) as e:
                return {"available": False, "ignore_install": False, "install_stub": cmd_s, "error": str(e)}
            lines2 = [ln.strip() for ln in (p2.stdout or "").splitlines() if ln.strip()]
            if p2.returncode == 0 and (not lines2 or not lines2[-1].startswith("install ")):
                return {"available": True, "ignore_install": True, "install_stub": cmd_s, "error": ""}
            return {
                "available": False,
                "ignore_install": False,
                "install_stub": cmd_s,
                "error": "install %s override present and %s module is not installed" % (cmd_s, mod),
            }
    return {"available": True, "ignore_install": False, "install_stub": "", "error": ""}
ALLOWED_GA100_DIDS: tuple[str, ...] = ("0x20c2", "0x20b5", "0x20f1", "0x20f5", "0x2082")

# Official BtbN static Linux x86_64 GPL FFmpeg builds (includes cuda/nvdec, libx264, libx265, libvpx-vp9)
FFMPEG_BTBN_BASE_URL = "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest"
FFMPEG_DEFAULT_CHECKSUMS_URL = FFMPEG_BTBN_BASE_URL + "/checksums.sha256"
FFMPEG_MAX_ARCHIVE_BYTES = 150 * 1024 * 1024
FFMPEG_MAX_BINARY_BYTES = 260 * 1024 * 1024
FFMPEG_REMOTE_STAGE_PATHS: tuple[str, ...] = (
    "/opt/cimp-tools/ffmpeg",
    "~/.config/cimp/tools/ffmpeg/ffmpeg",
)
DEFAULT_STAGED_DRIVER_DIRS: tuple[str, ...] = (
    "/opt/a1-media-test/mods",
    "/opt/cimp-media-mods",
)
RESTORE_SENTINEL = "__CIMP_MEDIA_RESTORE_JSON__:"
PROBE_SENTINEL = "__CIMP_MEDIA_PROBE_JSON__:"

# Verified Optical Flow SDK API 2.0 ((2 << 4) | 0 = 0x20) struct sizes on x86_64 Linux.
# NVIDIA libnvidia-opticalflow.so.1 negotiates this exact ABI via NvOFAPICreateInstanceCuda(0x20, &api).
NV_OF_API_VERSION_2_0 = 0x20
OFA_V2_EXPECTED_SIZES: dict[str, int] = {
    "NV_OF_INIT_PARAMS": 48,
    "NV_OF_EXECUTE_INPUT_PARAMS": 56,
    "NV_OF_EXECUTE_OUTPUT_PARAMS": 24,
    "NV_OF_BUFFER_DESCRIPTOR": 16,
    "NV_OF_CUDA_BUFFER_STRIDE_INFO": 28,
    "NV_OF_CUDA_API_FUNCTION_LIST": 96,
    "CUDA_MEMCPY2D": 128,
}

# Deterministic 64x64 baseline SOF0 yuvj420p JPEG (ffmpeg testsrc2) so NVJPG
# hardware decode can run even on hosts without ffmpeg installed.
EMBEDDED_TEST_JPEG_B64 = (
    "/9j/4AAQSkZJRgABAgAAAQABAAD//gAQTGF2YzYwLjMxLjEwMgD/2wBDAAgICAkICQsLCwsLCw0M"
    "DQ0NDQ0NDQ0NDQ0ODg4REREODg4NDQ4OEBARERITEhERERETExQUFBgYFxccHB0iIin/xACeAAAD"
    "AQEBAQEAAAAAAAAAAAAGBQMHBAEIAAEBAAMBAQEAAAAAAAAAAAAABgcEBQMIARAAAgECBAIGCAMF"
    "CQEAAAAAAgEDEhETACEEBTFCgkEUFQazUSI0YTMyI8KBobFEQ4PSwbJUFqKkJPDTUhEAAgAEBQIF"
    "AwMFAQAAAAAAAQIRBAMSADEFEyFBIhQGMlEjYUJDscGhkfAHgRVx/8AAEQgAQABAAwEiAAIRAAMR"
    "AP/aAAwDAQACEQMRAD8Ay4y38+7kh22tA1u+GIgAgiIzOSwiK9ZEldpZbbU+P7OaSKMrVRjLVbbY"
    "biQt4mI7xoFf6qrX055vsSA/FNvTiySdzkGC7EpggKuQBa6VHYva/wDlO2X9cXhncsL73zu5VuvC"
    "7zi4VfOvC6PzLa05ydd16vqdb5KQNO/sp1Du7a1QrlgWK9i8Lwqrxy2Es/p6uk5KVazvSZnvQ+io"
    "aFY2U7CHW6Khl9RHRTnhKPmDzBw/dR1big6awaj2xiQGLsQkoyAha7U2vzy3g83+aNwTGPeVNCyf"
    "2NoIiIrUiIoUIpettLKffSYPhcQU7aaKSaTDkK62ynmRRYpEnakbMqlUlqS1zXYzKZcRhNhuJpJI"
    "zoArLcKGZlLhEkk6h1GlVNaitM4lSXl6tPcMnLsRxHaQ8bhW6EIWw7/VD69cYEnJS0pUaXpsKalr"
    "rVASLGgrWcARqXfH6I8ZR4wE+H8Tx8DD9vC7xeqLCwKasbGqwcO3Trpvpe+mbxS8S4VIQE8JyBHI"
    "mlFIMgEmxMDGsCF3ftC2r3XNZMsWDwXwzA/5PvPhuIWLgd8x8DE54mBrR862tF88e+PDHhUAU7Wa"
    "KSaTDkK62qmnRw4pEn9I2ZIlUlqQ65bL5o1Ss23UqVbTUqJDdqC5KaFlmB8r/G5FogrLHKocsXvD"
    "09PZa9J3DqisCptKs7BDRjYveqsSe5WIHKAc44OG8V4zJuV3eW5gJm3RAhAELqIyMEAik+ZNK79e"
    "X3jXmfFwsf2sPGvh7TDwrXxMWjDot0qrX0vfPBw51+LQmw3U00kMlAFZblQzkc2EQpXqG7FCqmtR"
    "HTLyuLwvuOF9/wCf3Gt4mF3nGwq+deF0fm21pzRnNbnBVgCzd1NOWYlUZAxrEl1O2hYqYqqxHLjL"
    "FPUNNk9aqrMTXzOsubXrAVGJSo8JYFqdSDmJYBXY88UznjPN/Iw3snavZ06izeGcJQtyLtWumvrt"
    "bPJxL3yXqf3BzLb9L8v7c1LA1FD1Cr+mNXzBBa068OVr1P5rQ/fHaefw58BVtDe2auNh8V689ZZl"
    "VwCRE5YFuruC4Uw69Ydf6fXC7dQgTZcidtdfh2XtmO2lodBPTo/q3ns3H/f0ypf1ZSIu5Ttb/X0/"
    "8xale4ANyP7y/bphyBiyWub5VwnS0+ds94TCdlyb7Nf22zXdNvH2ek3SD01dkt5PBgeSYw5gB1hD"
    "Fd9sdzNuTMAuLps6hXIUu0k812PBOI7jEw4Kqab/AHIlzvbma9WXeXXCP43U/FkrRrVaxWipReIB"
    "ipb0iOQdY5e4xJ/mvQ6I02dmaVV1rM6P3gPTBeYS7sXbYiBMO8Q+uEe08rcamnAA2tyd7LGgXIW+"
    "2VLLn/JPmP8AwP8AuNr/AO+Tvy77/H1vRnnRMl9b1qc02daXAl6lqobijiNwjlunEbaUjlZhKrKx"
    "pV7LkUoCDRpP6Wapz3w9XTHxeKnFJWuK7Lj+3nmkey3MyMwjuMdNbqDSrRcyTd/hm+dU4YTQyC6a"
    "AJqoUSVkZImkyXMuQiIIaek3n0VqmkSWnIjKJioXJ/JTXKEfwmJMeB+uK1KYCzVFDTu3dz0Na0VQ"
    "kQiGDGMO3gtkDHGaQ8K3p8or9eP+rPpcJ3y5xf64/wCvOxR7cpqIyNj9Xx0VJe009Xd+zyfbd2WU"
    "vEuEbnaKQ7VwhT924jeqlfRWy+p2/XJKeSXajUajfckTAsHFsTBoimnscL9GnfL85NCRmJwS8yx+"
    "BDWAWYU1dpdt6kulM1GbgUlZnP2xAOBzLrhH8bqfiylyS+Xv3j+V+PMeeJ8H81t9n2xtjd25wPv7"
    "YZeepzwHlqfmLNzb8P23WxumqS5waGccsFvl33+PrejPOiZBuD+/w9f0ZZOchfMEz4yfNa2y9E7Y"
    "3Qt7c4D29sQ/5bnPH0JqYs29yaPbddC2XornBY5Ryx8dZ1ThYwgpMLUJHElJZC25EbsdnJchEhRC"
    "na41OyPOV5JvLv7z/K/Hn2Vrcl4ygDuFAmYAiGuZfYg8Q46c8jHbTNN/6mpytE1TSHy8gE/iYx4Z"
    "DEW8cw55Bxpu2O+5BWs0bWvNkgJPUVa973u/jbJHkI4P7/D1/Rlk3yIqynhKloa4FF6QhAt9TgV/"
    "krS10jWJWXV9weApPG23OvXEALmP2xzOeP/Z"
)


def parse_groups(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Validate and deduplicate requested functional test groups."""
    if raw is None:
        return list(DEFAULT_MEDIA_GROUPS)
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out: list[str] = []
    for tok in items:
        g = str(tok or "").strip().lower()
        if not g:
            continue
        if g == "all":
            for ag in ALLOWED_TEST_GROUPS:
                if ag not in out:
                    out.append(ag)
            continue
        if g == "media":
            for ag in DEFAULT_MEDIA_GROUPS:
                if ag not in out:
                    out.append(ag)
            continue
        if g in ("nvjpg", "ofa"):
            g = "nvjpg_ofa"
        if g in ("col_ecc", "hbm_ecc"):
            g = "ecc"
        if g not in ALLOWED_TEST_GROUPS:
            raise ValueError(
                "unsupported test group %r (expected subset of %s, media, or all)"
                % (tok, ", ".join(ALLOWED_TEST_GROUPS))
            )
        if g not in out:
            out.append(g)
    if not out:
        raise ValueError("at least one test group must be selected (%s)" % ", ".join(ALLOWED_TEST_GROUPS))
    return out


def parse_codecs(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Validate and deduplicate required NVDEC codecs."""
    if raw is None:
        return list(DEFAULT_NVDEC_CODECS)
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out: list[str] = []
    for tok in items:
        c = str(tok or "").strip().lower()
        if not c:
            continue
        if c not in ALLOWED_NVDEC_CODECS:
            raise ValueError("unsupported NVDEC codec %r (expected subset of %s)" % (tok, ", ".join(ALLOWED_NVDEC_CODECS)))
        if c not in out:
            out.append(c)
    if not out:
        raise ValueError("at least one NVDEC codec must be specified (%s)" % ", ".join(ALLOWED_NVDEC_CODECS))
    return out


def validate_host_arg(host: str) -> str:
    """Validate an external SSH destination (user@host or host) against option injection."""
    h = (host or "").strip()
    if not h:
        raise ValueError("empty SSH host")
    if h.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._@:\[\]-]+", h):
        raise ValueError("invalid SSH host %r" % host)
    return h


def validate_driver_dir(path: str) -> str:
    """Validate --driver-dir (either literal 'system' or an absolute POSIX path)."""
    d = (path or "").strip()
    if not d:
        return ""
    if d == "system":
        return "system"
    if not d.startswith("/") or ".." in d.split("/") or not re.fullmatch(r"/[A-Za-z0-9._/+:-]+", d):
        raise ValueError("invalid driver directory %r (use 'system' or a clean absolute path)" % path)
    return d.rstrip("/") or "/"


def compare_rgb_buffers(buf_a, buf_b) -> tuple[int, float, bool]:
    """Compare two RGB byte buffers (including ctypes.c_ubyte arrays) safely via .cast('B')."""
    mv_a = memoryview(buf_a).cast("B")
    mv_b = memoryview(buf_b).cast("B")
    n = len(mv_a)
    if n == 0 or n != len(mv_b):
        raise ValueError("RGB buffer length mismatch (%d vs %d)" % (n, len(mv_b)))
    max_diff = 0
    sum_diff = 0
    mn_v, mx_v = 255, 0
    for a_b, b_b in zip(mv_a, mv_b):
        if a_b < mn_v:
            mn_v = a_b
        if a_b > mx_v:
            mx_v = a_b
        df = a_b - b_b if a_b >= b_b else b_b - a_b
        if df > max_diff:
            max_diff = df
        sum_diff += df
    mae = round(sum_diff / float(n), 5)
    non_flat = (mx_v - mn_v) >= 16
    return int(max_diff), mae, bool(non_flat)


def plan_test_groups_from_doc(doc: dict, *, include_ecc: bool = True) -> list[str]:
    """Return functional test groups (nvdec, nvjpg_ofa, ecc) directly from a parsed plan dict."""
    found: list[str] = []
    if not isinstance(doc, dict):
        return found

    def _add(g: str) -> None:
        if g == "ecc" and not include_ecc:
            return
        if g in ALLOWED_TEST_GROUPS and g not in found:
            found.append(g)

    raw_groups = doc.get("groups") or doc.get("allow_groups") or doc.get("enabled_groups") or []
    if isinstance(raw_groups, list):
        for g in raw_groups:
            gs = str(g or "").strip().lower()
            if gs in ("nvdec", "nvjpg_ofa"):
                _add(gs)
            elif gs in ("col_ecc", "col_row_remap", "a100_devid", "ecc"):
                _add("ecc")
    for key in ("records", "ff_records", "col_records", "column_writes"):
        recs = doc.get(key) or []
        if not isinstance(recs, list):
            continue
        for rec in recs:
            if not isinstance(rec, dict):
                continue
            blob = " ".join(str(rec.get(k) or "") for k in ("group", "groups", "field", "fields", "name", "note")).lower()
            if "nvdec" in blob:
                _add("nvdec")
            if "nvjpg" in blob or "ofa" in blob:
                _add("nvjpg_ofa")
            if "col_ecc" in blob or "ecc_en" in blob or "row_remap" in blob or "a100_devid" in blob:
                _add("ecc")
    return found


def expected_nvdec_engines_from_doc(doc: dict) -> int:
    """Derive expected active NVDEC engine count (1..5) strictly from a parsed plan dict."""
    if isinstance(doc, dict):
        mko = doc.get("media_keep_off")
        if isinstance(mko, dict) and isinstance(mko.get("nvdec"), int) and not isinstance(mko.get("nvdec"), bool):
            mask = int(mko["nvdec"]) & 0x1F
            return max(1, 5 - bin(mask).count("1"))
        if "nvdec" in plan_test_groups_from_doc(doc, include_ecc=False):
            return 5
    return 1


def load_verified_plan_bytes(
    candidates: list[str] | tuple[str, ...],
    expected_sha256: str,
) -> tuple[str, str, dict | None]:
    """Read candidate plan bytes ONCE and return (path, sha256, parsed_doc) only when SHA-256 matches expected_sha256."""
    want = (expected_sha256 or "").strip().lower()
    if not want or not re.fullmatch(r"[0-9a-f]{64}", want):
        return "", "", None
    seen: set[str] = set()
    for cand in candidates:
        c = str(cand or "").strip()
        if not c or c in seen or not os.path.isfile(c):
            continue
        seen.add(c)
        try:
            raw = Path(c).read_bytes()
        except OSError:
            continue
        got_sha = hashlib.sha256(raw).hexdigest().lower()
        if got_sha != want:
            continue
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(doc, dict):
            return c, got_sha, doc
    return "", "", None


def expected_nvdec_engines(plan_path: str = "", after_snap_path: str = "") -> int:
    """Derive expected active NVDEC engine count (1..5) from locked plan or post-burn snapshot."""
    if plan_path and os.path.isfile(plan_path):
        try:
            raw = Path(plan_path).read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            if isinstance(doc, dict):
                return expected_nvdec_engines_from_doc(doc)
        except (OSError, UnicodeDecodeError, ValueError):
            pass
    if after_snap_path and os.path.isfile(after_snap_path):
        try:
            info = cp.inspect_snapshot(after_snap_path)
            if isinstance(info, dict) and isinstance(info.get("nvdec_dis"), int):
                mask = int(info["nvdec_dis"]) & 0x1F
                active = 5 - bin(mask).count("1")
                if active >= 1:
                    return active
        except (OSError, ValueError):
            pass
    return 1


def plan_test_groups(plan_path: str, *, include_ecc: bool = True, expected_sha256: str = "") -> list[str]:
    """Return functional test groups (nvdec, nvjpg_ofa, ecc) directly targeted by a locked plan file."""
    if not plan_path or not os.path.isfile(plan_path):
        return []
    try:
        raw = Path(plan_path).read_bytes()
    except OSError:
        return []
    if expected_sha256:
        got_sha = hashlib.sha256(raw).hexdigest().lower()
        if got_sha != expected_sha256.strip().lower():
            return []
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return []
    return plan_test_groups_from_doc(doc, include_ecc=include_ecc)


def infer_test_groups(
    plan_path: str = "",
    after_snap_path: str = "",
    mf_record: dict | None = None,
    *,
    include_ecc: bool = True,
) -> list[str]:
    """Infer which functional test groups (nvdec, nvjpg_ofa, ecc) apply to this card/burn."""
    mf_sha = str((mf_record or {}).get("plan_sha256") or "").strip().lower()
    mf_plan = str((mf_record or {}).get("plan_path") or "").strip()

    # Prefer the exact plan bound to media_functional_owed when present.
    if mf_plan:
        got_mf = plan_test_groups(mf_plan, include_ecc=include_ecc, expected_sha256=mf_sha)
        if got_mf:
            return got_mf
    if plan_path:
        got_p = plan_test_groups(plan_path, include_ecc=include_ecc, expected_sha256=mf_sha if mf_sha else "")
        if got_p:
            return got_p

    # If media_functional_owed is active with a plan digest we couldn't verify locally,
    # fall back conservatively to all media groups so no burned media engine is skipped.
    if mf_record and mf_sha:
        return list(DEFAULT_MEDIA_GROUPS)

    found: list[str] = []

    def _add(g: str) -> None:
        if g == "ecc" and not include_ecc:
            return
        if g in ALLOWED_TEST_GROUPS and g not in found:
            found.append(g)

    snap_candidates = [p for p in (after_snap_path, (mf_record or {}).get("snapshot_path") or "") if p]
    for sp in snap_candidates:
        try:
            info = cp.inspect_snapshot(sp)
        except (OSError, ValueError):
            continue
        if isinstance(info, dict):
            nvdec_dis = info.get("nvdec_dis")
            if isinstance(nvdec_dis, int) and (nvdec_dis & 0x1F) != 0x1F:
                _add("nvdec")
            nvjpg_dis = info.get("nvjpg_dis")
            ofa_dis = info.get("ofa_dis")
            if (isinstance(nvjpg_dis, int) and nvjpg_dis == 0) or (isinstance(ofa_dis, int) and ofa_dis == 0):
                _add("nvjpg_ofa")
            if info.get("col_ecc_set") or info.get("ecc_en"):
                _add("ecc")
        if found:
            return found

    return list(DEFAULT_MEDIA_GROUPS)


infer_media_groups = infer_test_groups


# ------------------------------------------------------------------ passive driver pre-check (never mutates drivers)

DRIVER_STATE_PY = r'''
import glob, json, mmap, os, re, shutil, struct, subprocess, sys

bdf_filter = (sys.argv[1] if len(sys.argv) > 1 else "").strip().lower()
staged_dirs = [d for d in sys.argv[2:] if d]

def _norm_bdf(s):
    parts = (s or "").strip().lower().split(":")
    if len(parts) == 3:
        try:
            return "%04x:%s:%s" % (int(parts[0], 16), parts[1], parts[2])
        except ValueError:
            pass
    return (s or "").strip().lower()

want_bdf = _norm_bdf(bdf_filter) if bdf_filter else ""
allowed_dids = {"0x20c2", "0x20b5", "0x20f1", "0x20f5", "0x2082"}

sysfs_pci = os.environ.get("CIMP_MEDIA_SYSFS_PCI", "/sys/bus/pci")
matched = []
for dev_path in sorted(glob.glob(os.path.join(sysfs_pci, "devices", "*"))):
    bdf = os.path.basename(dev_path).lower()
    if want_bdf and _norm_bdf(bdf) != want_bdf:
        continue
    try:
        ven = open(os.path.join(dev_path, "vendor")).read().strip().lower()
        did = open(os.path.join(dev_path, "device")).read().strip().lower()
    except OSError:
        continue
    if ven != "0x10de":
        continue
    if not want_bdf and did not in allowed_dids:
        continue
    drv = ""
    drv_link = os.path.join(dev_path, "driver")
    if os.path.islink(drv_link):
        drv = os.path.basename(os.readlink(drv_link))
    matched.append({"bdf": bdf, "vendor": ven, "pci_did": did, "bound_driver": drv, "dev_path": dev_path})

nvidia_loaded = False
nvidia_modules = []
proc_modules_path = os.environ.get("CIMP_MEDIA_PROC_MODULES", "/proc/modules")
try:
    with open(proc_modules_path, encoding="utf-8") as fh:
        for ln in fh:
            mod = ln.split(" ", 1)[0]
            if mod == "nvidia" or mod.startswith("nvidia_"):
                nvidia_modules.append(mod)
                if mod == "nvidia":
                    nvidia_loaded = True
except OSError as e:
    print(json.dumps({"ok": False, "error": "cannot read %s: %s" % (proc_modules_path, e)}))
    sys.exit(0)

def _parse_module_blacklist(cmdline):
    active_val = None
    n = len(cmdline)
    i = 0
    while i < n:
        while i < n and cmdline[i].isspace():
            i += 1
        if i >= n:
            break
        in_q = False
        st = i
        while i < n:
            ch = cmdline[i]
            if ch == '"':
                in_q = not in_q
                i += 1
                continue
            if not in_q and ch.isspace():
                break
            i += 1
        tok = cmdline[st:i]
        if tok == "--":
            break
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
    return [x for x in active_val.split(",") if x]

def _verify_permanent_rir(res0_path, did_str, dev_path_str):
    import fcntl, stat, time
    if did_str not in ("0x20f1", "0x2082"):
        return False, "8 GB die strictly requires DSOV=1"
    want_did = int(did_str, 16)
    lock_fds = []
    try:
        if str(dev_path_str).startswith("/sys/bus/pci/"):
            for lk_env, lk_def in (("VFI_BURN_LOCK", "/run/lock/vfi-burn.lock"), ("VFI_PICO_LOCK", "/run/lock/vfi-pico.lock")):
                lp = os.environ.get(lk_env, lk_def)
                try:
                    if os.path.dirname(lp):
                        os.makedirs(os.path.dirname(lp), exist_ok=True)
                    lfd = os.open(lp, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                except OSError as e:
                    return False, "cannot acquire hardware lock %s (%s)" % (lp, e)
                try:
                    if not stat.S_ISREG(os.fstat(lfd).st_mode):
                        os.close(lfd)
                        return False, "hardware lock path is not a regular file"
                    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    os.close(lfd)
                    return False, "hardware lock %s is busy" % lp
                except OSError as e:
                    os.close(lfd)
                    return False, "hardware lock error (%s)" % e
                lock_fds.append(lfd)
        fd_rw = os.open(res0_path, os.O_RDWR)
        try:
            mm = mmap.mmap(fd_rw, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
            try:
                if mm.size() < 0x820600:
                    return False, "BAR0 mapping too short for RIR proof"
                dsov_v = struct.unpack_from("<I", mm, 0x820084)[0]
                en_sw_v = struct.unpack_from("<I", mm, 0x820040)[0]
                crc_v = struct.unpack_from("<I", mm, 0x820070)[0]
                dbg_v = struct.unpack_from("<I", mm, 0x820060)[0]
                fc_v = struct.unpack_from("<I", mm, 0x820000)[0]
                devida_v = struct.unpack_from("<I", mm, 0x8204D8)[0] & 0xFFFF
                devidb_v = struct.unpack_from("<I", mm, 0x82056C)[0] & 0xFFFF
                if dsov_v != 0 or en_sw_v != 0:
                    return False, "unexpected DSOV=0x%x EN_SW=0x%x" % (dsov_v, en_sw_v)
                if crc_v != 0x55:
                    return False, "CRC_STATUS=0x%02x != 0x55" % crc_v
                if dbg_v != 0:
                    return False, "DEBUGCTRL=0x%08x != 0" % dbg_v
                if fc_v == 0xFFFFFFFF or ((fc_v >> 16) & 31) != 4 or (fc_v & 3) != 0:
                    return False, "FUSECTRL=0x%08x not idle" % fc_v
                if devida_v != want_did and devidb_v != want_did:
                    return False, "BAR0 DEVIDA=0x%04x/DEVIDB=0x%04x != %s" % (devida_v, devidb_v, did_str)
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
                    return False, "BAR0 gate registers changed during readback (DBG=0x%x DSOV=0x%x EN_SW=0x%x CRC=0x%x)" % (dbg_post, dsov_post, en_sw_post, crc_post)
                if not (ok0a and ok1a and ok0b and ok1b):
                    return False, "fuse row 0/1 readback timed out"
                if r0a != r0b or r1a != r1b:
                    return False, "unstable fuse row 0/1 readback"
                if r0a in (0, 0xFFFFFFFF) or r1a in (0, 0xFFFFFFFF):
                    return False, "unreadable or poisoned fuse row 0/1 (0x%08x, 0x%08x)" % (r0a, r1a)
                if (r0a & (1 << 5)) != 0 or (r1a & (1 << 5)) != 0:
                    return False, "row0=0x%08x row1=0x%08x bit 5 still set (no permanent RIR unlock)" % (r0a, r1a)
                return True, "permanent RIR unlock verified on silicon (row0=0x%08x row1=0x%08x bit 5=0)" % (r0a, r1a)
            finally:
                mm.close()
        finally:
            os.close(fd_rw)
    except (OSError, ValueError) as e:
        return False, "BAR0 RIR check failed (%s)" % e
    finally:
        for lfd in reversed(lock_fds):
            try:
                os.close(lfd)
            except OSError:
                pass

proc_cmdline_path = os.environ.get("CIMP_MEDIA_PROC_CMDLINE") or os.environ.get("CIMP_PROC_CMDLINE") or "/proc/cmdline"
cmdline_raw = ""
try:
    with open(proc_cmdline_path, encoding="utf-8", errors="replace") as fh:
        cmdline_raw = fh.read()
except OSError:
    cmdline_raw = ""
bl_entries = set(_parse_module_blacklist(cmdline_raw))
cmdline_blocked = [m for m in ("nvidia", "nvidia_uvm") if m in bl_entries]
cmdline_bl_err = (
    "REFUSED: kernel command line module_blacklist= blocks %s "
    "(the kernel refuses modprobe, modprobe --ignore-install, and insmod with Operation not permitted until reboot). "
    "Boot an entry that uses modprobe.blacklist= instead (for same-boot testing), or boot the normal NVIDIA driver entry."
    % ", ".join(cmdline_blocked)
) if cmdline_blocked else ""

out = {
    "ok": True,
    "nvidia_loaded": nvidia_loaded,
    "nvidia_modules": nvidia_modules,
    "matched": [{k: v for k, v in m.items() if k != "dev_path"} for m in matched],
    "bdf": "",
    "pci_did": "",
    "bound_driver": "",
    "dsov": None,
    "en_sw": None,
    "dsov_permanent_rir": False,
    "cold_state": "unknown",
    "dsov_rir_reason": "",
    "bar1_gib": None,
    "staged_driver_dir": "",
    "system_nvidia_available": False,
    "modprobe_ignore_install_mods": [],
    "system_nvidia_error": "",
    "cmdline_module_blacklist": cmdline_blocked,
    "cmdline_blacklist_error": cmdline_bl_err,
    "ffmpeg_path": "",
    "error": "",
}

if len(matched) == 0:
    out["ok"] = False
    out["error"] = "no matching GA100 GPU found%s" % (" at %s" % want_bdf if want_bdf else "")
elif len(matched) > 1:
    out["ok"] = False
    out["error"] = "multiple GA100 GPUs found (%s); pass explicit --bdf" % ", ".join(m["bdf"] for m in matched)
else:
    m = matched[0]
    out["bdf"] = m["bdf"]
    out["pci_did"] = m["pci_did"]
    out["bound_driver"] = m["bound_driver"]
    # Wake PCI runtime PM + enable memory decode on unbound/pci-stub cold-booted 0x20b5/0x20c2 GPUs
    # (otherwise mmap(resource0) reads 0xffffffff on fresh cold boots before any driver binds).
    if str(m.get("dev_path") or "").startswith("/sys/bus/pci/") and m.get("bound_driver", "") in ("", "pci-stub"):
        try:
            with open(os.path.join(m["dev_path"], "power/control"), "w", encoding="utf-8") as _wf:
                _wf.write("on\n")
        except OSError:
            pass
        try:
            _en_p = os.path.join(m["dev_path"], "enable")
            if os.path.exists(_en_p) and open(_en_p, encoding="utf-8").read().strip() == "0":
                with open(_en_p, "w", encoding="utf-8") as _wf:
                    _wf.write("1\n")
        except OSError:
            pass
        try:
            subprocess.run(["setpci", "-s", m["bdf"], "COMMAND=0x0006:0x0006"],
                           capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
    res0 = os.path.join(m["dev_path"], "resource0")
    if os.path.exists(res0):
        try:
            fd = os.open(res0, os.O_RDONLY)
            try:
                mm = mmap.mmap(fd, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ)
                try:
                    if mm.size() >= 0x820100:
                        out["dsov"] = struct.unpack_from("<I", mm, 0x820084)[0]
                        out["en_sw"] = struct.unpack_from("<I", mm, 0x820040)[0]
                finally:
                    mm.close()
            finally:
                os.close(fd)
        except OSError:
            pass
    if out["en_sw"] not in (None, 0):
        out["cold_state"] = "en_sw_active"
    elif out["dsov"] == 1 and out["en_sw"] == 0:
        out["cold_state"] = "cold_boot"
    elif out["dsov"] == 0 and out["en_sw"] == 0:
        if m["pci_did"] in ("0x20f1", "0x2082") and m.get("bound_driver", "") in ("", "pci-stub") and os.path.exists(res0):
            rir_ok, rir_why = _verify_permanent_rir(res0, m["pci_did"], m.get("dev_path", ""))
            out["dsov_permanent_rir"] = bool(rir_ok)
            out["dsov_rir_reason"] = rir_why
            out["cold_state"] = "permanent_rir_unlock" if rir_ok else "live_hold_or_unverified"
        else:
            out["cold_state"] = "live_hold_or_unverified"
            out["dsov_rir_reason"] = (
                "8 GB die strictly requires DSOV=1"
                if m["pci_did"] not in ("0x20f1", "0x2082")
                else "driver bound or BAR0 unavailable"
            )
    try:
        p = subprocess.run(["lspci", "-vv", "-s", m["bdf"]], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            rm = re.search(r"Region 1:.*\[size=([0-9.]+)([MGT])\]", p.stdout)
            if rm:
                val, unit = float(rm.group(1)), rm.group(2)
                out["bar1_gib"] = round(val / 1024.0 if unit == "M" else (val * 1024.0 if unit == "T" else val), 2)
    except (OSError, subprocess.SubprocessError):
        pass

for sd in staged_dirs:
    if os.path.isfile(os.path.join(sd, "nvidia.ko")) and os.path.isfile(os.path.join(sd, "nvidia-uvm.ko")):
        out["staged_driver_dir"] = sd
        break

_mp_block_cmds = {"/bin/false", "/usr/bin/false", "false", "/bin/true", "/usr/bin/true", "true"}
def _check_sys_mod(mod_name):
    try:
        pm = subprocess.run(["modprobe", "--show-depends", mod_name], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        return False, False, str(e)
    if pm.returncode != 0:
        return False, False, (pm.stderr or pm.stdout or ("rc=%d" % pm.returncode)).strip()
    lns = [ln.strip() for ln in (pm.stdout or "").splitlines() if ln.strip()]
    if lns and lns[-1].startswith("install "):
        cmd_s = lns[-1][len("install "):].strip()
        if cmd_s in _mp_block_cmds:
            try:
                pm2 = subprocess.run(["modprobe", "--ignore-install", "--show-depends", mod_name], capture_output=True, text=True, timeout=5)
            except (OSError, subprocess.SubprocessError) as e:
                return False, False, str(e)
            lns2 = [ln.strip() for ln in (pm2.stdout or "").splitlines() if ln.strip()]
            if pm2.returncode == 0 and (not lns2 or not lns2[-1].startswith("install ")):
                return True, True, ""
            return False, False, "install %s override present and %s module is not installed" % (cmd_s, mod_name)
    return True, False, ""

_nv_ok, _nv_ign, _nv_err = _check_sys_mod("nvidia")
_uvm_ok, _uvm_ign, _uvm_err = _check_sys_mod("nvidia_uvm") if _nv_ok else (False, False, _nv_err)
out["system_nvidia_available"] = bool(_nv_ok and _uvm_ok)
_ign_list = []
if _nv_ok and _nv_ign:
    _ign_list.append("nvidia")
if _uvm_ok and _uvm_ign:
    _ign_list.append("nvidia_uvm")
out["modprobe_ignore_install_mods"] = _ign_list
if not out["system_nvidia_available"]:
    out["system_nvidia_error"] = _nv_err or _uvm_err or "system nvidia/nvidia_uvm kernel modules unavailable"

_ff = os.environ.get("CIMP_FFMPEG_BIN", "").strip()
if _ff and not (os.path.isfile(_ff) and os.access(_ff, os.X_OK)):
    _ff = ""
if not _ff:
    _ff = shutil.which("ffmpeg") or ""
if not _ff:
    for _cand in ("/opt/cimp-tools/ffmpeg", os.path.expanduser("~/.config/cimp/tools/ffmpeg/ffmpeg")):
        if os.path.isfile(_cand) and os.access(_cand, os.X_OK):
            _ff = _cand
            break
out["ffmpeg_path"] = _ff

print(json.dumps(out))
'''


# ------------------------------------------------------------------ self-contained userspace GPU media + ECC probe

MEDIA_PROBE_PY = r'''
import base64, ctypes, glob, json, math, mmap, os, re, shutil, struct, subprocess, sys, tempfile, threading, time

groups_arg = [g.strip().lower() for g in (sys.argv[1] if len(sys.argv) > 1 else "nvdec,nvjpg_ofa").split(",") if g.strip()]
bdf_filter = (sys.argv[2] if len(sys.argv) > 2 else "").strip()
streams_req = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 0
dur_sec = float(sys.argv[4]) if len(sys.argv) > 4 else 2.0
skip_ofa = (sys.argv[5] == "1") if len(sys.argv) > 5 else False
ecc_gib_req = int(sys.argv[6]) if len(sys.argv) > 6 and sys.argv[6].isdigit() else 0
ecc_pats_req = int(sys.argv[7]) if len(sys.argv) > 7 and sys.argv[7].isdigit() else 4
allow_ecc_disabled = (sys.argv[8] == "1") if len(sys.argv) > 8 else False
codecs_arg = [c.strip().lower() for c in (sys.argv[9] if len(sys.argv) > 9 else "h264,hevc").split(",") if c.strip()]
embedded_jpg_b64 = sys.argv[10] if len(sys.argv) > 10 else ""

PROBE_SENTINEL = "__CIMP_MEDIA_PROBE_JSON__:"
CMP_DIDS = {"0x20c2", "0x2082"}
ALLOWED_DIDS = {"0x20c2", "0x20b5", "0x20f1", "0x20f5", "0x2082"}
NV_OF_API_VERSION_2_0 = 0x20

def run_cmd(cmd, env=None, timeout=120):
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "", str(e)

def norm_bdf(s):
    parts = (s or "").strip().lower().split(":")
    if len(parts) == 3:
        try:
            return "%04x:%s:%s" % (int(parts[0], 16), parts[1], parts[2])
        except ValueError:
            pass
    return (s or "").strip().lower()

def norm_did(s):
    s = (s or "").strip().lower()
    if s.startswith("0x") and len(s) == 10 and s.endswith("10de"):
        return "0x" + s[2:6]
    if re.fullmatch(r"[0-9a-f]{4}", s):
        return "0x" + s
    if re.fullmatch(r"0x[0-9a-f]{4}", s):
        return s
    return s

def read_xids():
    rc, out, err = run_cmd(["dmesg"], timeout=15)
    if rc != 0:
        rc, out, err = run_cmd(["dmesg", "--time-format", "iso"], timeout=15)
    if rc != 0:
        return False, [], (err or out or ("rc=%d" % rc)).strip()
    xids = [ln.strip() for ln in out.splitlines() if "NVRM: Xid" in ln]
    return True, xids, ""

def diff_xids(pre_lines, post_lines):
    if len(post_lines) >= len(pre_lines) and post_lines[:len(pre_lines)] == pre_lines:
        return post_lines[len(pre_lines):]
    max_ov = min(len(pre_lines), len(post_lines))
    for k in range(max_ov, 0, -1):
        if pre_lines[-k:] == post_lines[:k]:
            return post_lines[k:]
    counts = {}
    for ln in pre_lines:
        counts[ln] = counts.get(ln, 0) + 1
    new_lines = []
    for ln in post_lines:
        if counts.get(ln, 0) > 0:
            counts[ln] -= 1
        else:
            new_lines.append(ln)
    return new_lines

def open_any(names):
    last_err = ""
    for n in names:
        if not n:
            continue
        try:
            return ctypes.CDLL(n), n, ""
        except OSError as e:
            last_err = str(e)
    return None, "", last_err

def read_framemd5(path):
    hashes = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in s.split(",")]
            if parts:
                hashes.append(parts[-1])
    return hashes

def is_na_telemetry(val):
    return str(val or "").strip().lower() in ("n/a", "[n/a]", "not supported", "[not supported]")

def is_cmp_did(did):
    return str(did or "").strip().lower() in CMP_DIDS

def is_healthy_remapped_fail(val, did=""):
    s = str(val or "").strip().lower()
    if s in ("no", "0"):
        return True
    if is_cmp_did(did) and is_na_telemetry(val):
        return True
    return False

def parse_uint_str(val):
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    s = str(val).strip()
    if re.fullmatch(r"[0-9]+", s):
        return int(s)
    return None

def is_negative_int_str(val):
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, int):
        return val < 0
    return bool(re.fullmatch(r"-[0-9]+", str(val).strip()))

def is_invalid_field_err(msg):
    s = str(msg or "").lower()
    return ("not a valid field" in s) or ("invalid field" in s) or ("not supported" in s and "field" in s)

def parse_remapped_rows_from_q(text):
    in_sec = False
    sec_indent = -1
    uncorr = ""
    corr = ""
    fail = ""
    found = False
    for raw_ln in (text or "").splitlines():
        if not raw_ln.strip():
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))
        s = raw_ln.strip()
        if not in_sec:
            m_top = re.match(r"^Remapped Rows\s*:\s*(.*)$", s, re.I)
            if m_top:
                val = m_top.group(1).strip()
                if val:
                    return True, val, val, val
                in_sec = True
                sec_indent = indent
                found = True
            elif s.lower() == "remapped rows":
                in_sec = True
                sec_indent = indent
                found = True
            continue
        if indent <= sec_indent:
            break
        if ":" in s:
            k, v = [p.strip() for p in s.split(":", 1)]
            kl = k.lower()
            if kl == "uncorrectable error":
                uncorr = v
            elif kl == "correctable error":
                corr = v
            elif kl == "remapping failure occurred":
                fail = v
    return found, uncorr, corr, fail

def query_remapped_rows_q(gpu_idx, did=""):
    rc, out, err = run_cmd(["nvidia-smi", "-i", str(gpu_idx), "-q"], timeout=25)
    if rc != 0 or not out.strip():
        return False, "", "", "", (err or out or ("rc=%d" % rc)).strip()
    found, ru, rco, rf = parse_remapped_rows_from_q(out)
    if not found:
        if is_cmp_did(did):
            return True, "[N/A]", "[N/A]", "[N/A]", ""
        return False, "", "", "", "Remapped Rows section not found in nvidia-smi -q"
    return True, ru, rco, rf, ""

def probe_bar0_hw_ecc(bdf):
    res0_path = os.path.join(SYSFS_PCI_ROOT, "devices", bdf, "resource0")
    info = {
        "sampled": False,
        "feature_readout": "",
        "ecc_dram_enabled": None,
        "fbpa_ecc_ctrl": "",
        "fbpa_master_en": None,
        "fbpa_live_count": 0,
        "fbpa_enabled_count": 0,
        "fbpa_disabled_units": [],
        "hw_ecc_active": None,
        "reason": "",
    }
    if not os.path.exists(res0_path):
        info["reason"] = "resource0_absent"
        return info
    try:
        fd = os.open(res0_path, os.O_RDONLY)
    except OSError as e:
        info["reason"] = str(e)
        return info
    try:
        mm = mmap.mmap(fd, 16 << 20, mmap.MAP_SHARED, mmap.PROT_READ)
        try:
            ro0 = struct.unpack_from("<I", mm, 0x00823814)[0]
            fbpa_raw = [struct.unpack_from("<I", mm, 0x00900470 + n * 0x4000)[0] for n in range(24)]
        finally:
            mm.close()
        if ro0 == 0xFFFFFFFF or (ro0 & 0xFFFF0000) == 0xBADF0000:
            info["reason"] = "bar0_unreadable_ro0=0x%08x" % ro0
            return info
        live_fbpas = []
        for idx, val in enumerate(fbpa_raw):
            if (val & 0xFFFF0000) == 0xBADF0000:
                continue
            if val == 0xFFFFFFFF:
                info["reason"] = "bar0_unreadable_fbpa%d=0xffffffff" % idx
                return info
            live_fbpas.append((idx, val))
        if not live_fbpas:
            info["reason"] = "bar0_no_live_fbpa_units"
            return info
        disabled_units = [idx for idx, val in live_fbpas if not (val & 1)]
        dram_en = bool((ro0 >> 16) & 1)
        fbpa_en = (len(disabled_units) == 0)
        rep_val = live_fbpas[0][1] if fbpa_en else next(val for _idx, val in live_fbpas if not (val & 1))
        info["sampled"] = True
        info["feature_readout"] = "0x%08x" % ro0
        info["ecc_dram_enabled"] = dram_en
        info["fbpa_ecc_ctrl"] = "0x%08x" % rep_val
        info["fbpa_master_en"] = fbpa_en
        info["fbpa_live_count"] = len(live_fbpas)
        info["fbpa_enabled_count"] = len(live_fbpas) - len(disabled_units)
        info["fbpa_disabled_units"] = disabled_units
        info["hw_ecc_active"] = bool(dram_en and fbpa_en)
    except (OSError, ValueError) as e:
        info["reason"] = str(e)
    finally:
        os.close(fd)
    return info

def query_ecc_snapshot(gpu_idx, did=""):
    core_fields = (
        "ecc.mode.current,ecc.mode.pending,"
        "ecc.errors.uncorrected.volatile.dram,ecc.errors.uncorrected.volatile.sram,"
        "ecc.errors.corrected.volatile.dram,ecc.errors.corrected.volatile.sram"
    )
    fields = core_fields + ",remapped_rows.uncorrectable,remapped_rows.correctable,remapped_rows.failure"
    rc, out, err = run_cmd(
        ["nvidia-smi", "-i", str(gpu_idx), "--query-gpu=" + fields, "--format=csv,noheader,nounits"],
        timeout=20,
    )
    if rc == 0 and out.strip():
        cols = [c.strip() for c in out.strip().splitlines()[0].split(",")]
        if len(cols) >= 9:
            return True, {
                "ecc_current": cols[0],
                "ecc_pending": cols[1],
                "uncorr_dram": cols[2],
                "uncorr_sram": cols[3],
                "corr_dram": cols[4],
                "corr_sram": cols[5],
                "remapped_uncorr": cols[6],
                "remapped_corr": cols[7],
                "remapped_fail": cols[8],
            }, ""
        return False, {}, "expected 9 ECC columns, got %d" % len(cols)
    first_err = (err or out or ("rc=%d" % rc)).strip()
    if not is_invalid_field_err(first_err):
        return False, {}, first_err
    rc2, out2, err2 = run_cmd(
        ["nvidia-smi", "-i", str(gpu_idx), "--query-gpu=" + core_fields, "--format=csv,noheader,nounits"],
        timeout=20,
    )
    if rc2 != 0 or not out2.strip():
        return False, {}, (err2 or out2 or ("rc=%d" % rc2)).strip()
    cols2 = [c.strip() for c in out2.strip().splitlines()[0].split(",")]
    if len(cols2) < 6:
        return False, {}, "expected 6 core ECC columns, got %d" % len(cols2)
    q_ok, ru, rco, rf, _q_err = query_remapped_rows_q(gpu_idx, did)
    return True, {
        "ecc_current": cols2[0],
        "ecc_pending": cols2[1],
        "uncorr_dram": cols2[2],
        "uncorr_sram": cols2[3],
        "corr_dram": cols2[4],
        "corr_sram": cols2[5],
        "remapped_uncorr": ru if q_ok else "",
        "remapped_corr": rco if q_ok else "",
        "remapped_fail": rf if q_ok else "",
        "query_fallback": "nvidia-smi -q",
    }, ""

report = {
    "ok": False,
    "driver_not_loaded": False,
    "groups_requested": groups_arg,
    "codecs_requested": codecs_arg,
    "gpu": {},
    "dmesg_ok": False,
    "pre_xid_count": 0,
    "new_xid_count": 0,
    "new_xids": [],
    "nvdec": None,
    "nvjpg": None,
    "ofa": None,
    "ecc": None,
    "post_health": None,
    "errors": [],
}

def emit_and_exit():
    print(PROBE_SENTINEL + json.dumps(report, sort_keys=True))
    sys.exit(0)

# 0. Passive pre-check of /proc/modules and sysfs PCI driver binding BEFORE calling
# nvidia-smi or libcuda so NVML/nvidia-modprobe can NEVER implicitly load a kernel driver!
PROC_MODULES_PATH = os.environ.get("CIMP_MEDIA_PROC_MODULES", "/proc/modules")
SYSFS_PCI_ROOT = os.environ.get("CIMP_MEDIA_SYSFS_PCI", "/sys/bus/pci")
nvidia_loaded = False
try:
    with open(PROC_MODULES_PATH, encoding="utf-8") as fh:
        for ln in fh:
            if ln.split(" ", 1)[0] == "nvidia":
                nvidia_loaded = True
                break
except OSError:
    pass

def _cmdline_blocked_nvidia():
    p_cmd = os.environ.get("CIMP_MEDIA_PROC_CMDLINE") or os.environ.get("CIMP_PROC_CMDLINE") or "/proc/cmdline"
    try:
        raw = open(p_cmd, encoding="utf-8", errors="replace").read()
    except OSError:
        return []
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
    if not active_val:
        return []
    bl = set(x for x in active_val.split(",") if x)
    return [m for m in ("nvidia", "nvidia_uvm") if m in bl]

if not nvidia_loaded:
    report["driver_not_loaded"] = True
    _bl = _cmdline_blocked_nvidia()
    if _bl:
        report["cmdline_module_blacklist"] = _bl
        report["errors"].append(
            "nvidia kernel module is not loaded in /proc/modules (refusing to invoke nvidia-smi); "
            "kernel command line module_blacklist= blocks %s (manual modprobe/insmod fails with Operation not permitted until reboot). "
            "Boot an entry using modprobe.blacklist= or boot the normal NVIDIA driver entry."
            % ", ".join(_bl)
        )
    else:
        report["errors"].append("nvidia kernel module is not loaded in /proc/modules (refusing to invoke nvidia-smi)")
    emit_and_exit()

want_bdf = norm_bdf(bdf_filter) if bdf_filter else ""
sysfs_matched = []
for dev_path in sorted(glob.glob(os.path.join(SYSFS_PCI_ROOT, "devices", "*"))):
    b = norm_bdf(os.path.basename(dev_path))
    if want_bdf and b != want_bdf:
        continue
    try:
        ven = open(os.path.join(dev_path, "vendor")).read().strip().lower()
        did = open(os.path.join(dev_path, "device")).read().strip().lower()
    except OSError:
        continue
    if ven != "0x10de" or did not in ALLOWED_DIDS:
        continue
    dlink = os.path.join(dev_path, "driver")
    drv = os.path.basename(os.readlink(dlink)) if os.path.islink(dlink) else ""
    sysfs_matched.append((b, did, drv))

if not sysfs_matched:
    report["errors"].append("no matching GA100 GPU found in sysfs%s" % (" at %s" % want_bdf if want_bdf else ""))
    emit_and_exit()
if len(sysfs_matched) > 1:
    report["errors"].append("multiple GA100 GPUs found in sysfs (%s); pass explicit --bdf" % ", ".join(x[0] for x in sysfs_matched))
    emit_and_exit()
if sysfs_matched[0][2] != "nvidia":
    report["driver_not_loaded"] = True
    _bl = _cmdline_blocked_nvidia()
    _msg = "target GPU %s (%s) is bound to %r, not 'nvidia'" % (sysfs_matched[0][0], sysfs_matched[0][1], sysfs_matched[0][2] or "none")
    if _bl:
        report["cmdline_module_blacklist"] = _bl
        _msg += (
            "; kernel command line module_blacklist= blocks %s "
            "(manual modprobe/insmod fails with Operation not permitted until reboot; "
            "boot an entry using modprobe.blacklist= or boot the normal NVIDIA driver entry)"
            % ", ".join(_bl)
        )
    report["errors"].append(_msg)
    emit_and_exit()

# 1. Query nvidia-smi & resolve exact GA100 GPU by PCI Bus ID
smi_fields = (
    "index,uuid,pci.bus_id,name,pci.device_id,pci.sub_device_id,vbios_version,"
    "memory.total,temperature.gpu,ecc.mode.current,"
    "ecc.errors.uncorrected.volatile.dram,ecc.errors.uncorrected.volatile.sram"
)
rc_smi, out_smi, err_smi = run_cmd(
    ["nvidia-smi", "--query-gpu=" + smi_fields, "--format=csv,noheader,nounits"],
    timeout=30,
)
if rc_smi != 0 or not out_smi.strip():
    report["errors"].append("nvidia-smi failed (rc=%d): %s" % (rc_smi, (err_smi or out_smi).strip()))
    emit_and_exit()

rows = [[c.strip() for c in ln.split(",")] for ln in out_smi.strip().splitlines() if ln.strip()]
sysfs_bdf = sysfs_matched[0][0]
matched_rows = []
for r in rows:
    if len(r) < 12:
        continue
    r_bdf = norm_bdf(r[2])
    r_did = norm_did(r[4])
    if r_bdf == sysfs_bdf:
        matched_rows.append((r, r_bdf, r_did))

if len(matched_rows) != 1:
    report["errors"].append("target GPU %s not uniquely matched in nvidia-smi (count=%d)" % (sysfs_bdf, len(matched_rows)))
    emit_and_exit()

row, target_bdf, target_did = matched_rows[0]
gpu_info = {
    "index": int(row[0]) if row[0].isdigit() else -1,
    "uuid": row[1],
    "bdf": target_bdf,
    "bdf_raw": row[2],
    "name": row[3],
    "pci_device_id": target_did,
    "pci_device_id_raw": row[4],
    "pci_sub_device_id": row[5],
    "vbios": row[6],
    "memory_mib": int(row[7]) if row[7].isdigit() else row[7],
    "temp_pre_c": int(row[8]) if row[8].isdigit() else None,
    "ecc_current": row[9],
    "ecc_uncorr_dram_pre": row[10],
    "ecc_uncorr_sram_pre": row[11],
}
report["gpu"] = gpu_info

# 2. Capture dmesg Xid baseline BEFORE running any GPU work
dmesg_pre_ok, pre_xids, pre_err = read_xids()
report["pre_xid_count"] = len(pre_xids)
if not dmesg_pre_ok:
    report["errors"].append("dmesg unreadable before test: %s" % pre_err)

# 3. Initialize CUDA context strictly by PCI Bus ID
cu, cu_lib_name, cu_err = open_any(["libcuda.so.1", "/usr/lib/x86_64-linux-gnu/libcuda.so.1"])
if cu is None:
    report["errors"].append("libcuda.so.1 not loadable: %s" % cu_err)
    emit_and_exit()

cu.cuInit.argtypes = [ctypes.c_uint]; cu.cuInit.restype = ctypes.c_int
cu.cuDeviceGetByPCIBusId.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_char_p]; cu.cuDeviceGetByPCIBusId.restype = ctypes.c_int
cu.cuDeviceGetPCIBusId.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int]; cu.cuDeviceGetPCIBusId.restype = ctypes.c_int
cu.cuDevicePrimaryCtxRetain.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]; cu.cuDevicePrimaryCtxRetain.restype = ctypes.c_int
cu.cuDevicePrimaryCtxRelease_v2.argtypes = [ctypes.c_int]; cu.cuDevicePrimaryCtxRelease_v2.restype = ctypes.c_int
cu.cuCtxSetCurrent.argtypes = [ctypes.c_void_p]; cu.cuCtxSetCurrent.restype = ctypes.c_int
cu.cuCtxSynchronize.argtypes = []; cu.cuCtxSynchronize.restype = ctypes.c_int
cu.cuMemGetInfo_v2.argtypes = [ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t)]; cu.cuMemGetInfo_v2.restype = ctypes.c_int
cu.cuMemAlloc_v2.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t]; cu.cuMemAlloc_v2.restype = ctypes.c_int
cu.cuMemFree_v2.argtypes = [ctypes.c_uint64]; cu.cuMemFree_v2.restype = ctypes.c_int
cu.cuMemsetD32_v2.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_size_t]; cu.cuMemsetD32_v2.restype = ctypes.c_int
cu.cuMemcpyDtoD_v2.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_size_t]; cu.cuMemcpyDtoD_v2.restype = ctypes.c_int
cu.cuMemcpyDtoH_v2.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_size_t]; cu.cuMemcpyDtoH_v2.restype = ctypes.c_int

class CUDA_MEMCPY2D(ctypes.Structure):
    _fields_ = [
        ("srcXInBytes", ctypes.c_size_t),
        ("srcY", ctypes.c_size_t),
        ("srcMemoryType", ctypes.c_int),
        ("srcHost", ctypes.c_void_p),
        ("srcDevice", ctypes.c_uint64),
        ("srcArray", ctypes.c_void_p),
        ("srcPitch", ctypes.c_size_t),
        ("dstXInBytes", ctypes.c_size_t),
        ("dstY", ctypes.c_size_t),
        ("dstMemoryType", ctypes.c_int),
        ("dstHost", ctypes.c_void_p),
        ("dstDevice", ctypes.c_uint64),
        ("dstArray", ctypes.c_void_p),
        ("dstPitch", ctypes.c_size_t),
        ("WidthInBytes", ctypes.c_size_t),
        ("Height", ctypes.c_size_t),
    ]

cu.cuMemcpy2D_v2.argtypes = [ctypes.POINTER(CUDA_MEMCPY2D)]; cu.cuMemcpy2D_v2.restype = ctypes.c_int

rc_ci = cu.cuInit(0)
if rc_ci != 0:
    report["errors"].append("cuInit failed rc=%d" % rc_ci)
    emit_and_exit()

cu_dev = ctypes.c_int(-1)
rc_dev = -1
for cand in (gpu_info["bdf_raw"], target_bdf):
    if cand:
        rc_dev = cu.cuDeviceGetByPCIBusId(ctypes.byref(cu_dev), cand.encode("ascii"))
        if rc_dev == 0:
            break
if rc_dev != 0:
    report["errors"].append("cuDeviceGetByPCIBusId(%s) failed rc=%d" % (target_bdf, rc_dev))
    emit_and_exit()

bus_buf = ctypes.create_string_buffer(64)
rc_bus = cu.cuDeviceGetPCIBusId(bus_buf, 64, cu_dev.value)
got_cu_bdf = norm_bdf(bus_buf.value.decode("ascii", errors="replace")) if rc_bus == 0 else ""
gpu_info["cuda_bdf"] = got_cu_bdf
if rc_bus != 0 or not got_cu_bdf or got_cu_bdf != target_bdf:
    report["errors"].append("CUDA PCI Bus ID mismatch: got %r want %r" % (got_cu_bdf, target_bdf))
    emit_and_exit()

cu_ctx = ctypes.c_void_p(0)
rc_ctx = cu.cuDevicePrimaryCtxRetain(ctypes.byref(cu_ctx), cu_dev.value)
if rc_ctx != 0 or not cu_ctx.value:
    report["errors"].append("cuDevicePrimaryCtxRetain failed rc=%d" % rc_ctx)
    emit_and_exit()
rc_sc = cu.cuCtxSetCurrent(cu_ctx)
if rc_sc != 0:
    cu.cuDevicePrimaryCtxRelease_v2(cu_dev.value)
    report["errors"].append("cuCtxSetCurrent failed rc=%d" % rc_sc)
    emit_and_exit()

tmpdir = tempfile.mkdtemp(prefix="cimp-media-")
os.chmod(tmpdir, 0o700)
def _select_ffmpeg_bin(req_codecs):
    cands = []
    env_ff = os.environ.get("CIMP_FFMPEG_BIN", "").strip()
    if env_ff:
        cands.append(env_ff)
    path_ff = shutil.which("ffmpeg") or ""
    if path_ff:
        cands.append(path_ff)
    for _c in ("/opt/cimp-tools/ffmpeg", os.path.expanduser("~/.config/cimp/tools/ffmpeg/ffmpeg")):
        if _c not in cands:
            cands.append(_c)
    valid = [c for c in cands if c and os.path.isfile(c) and os.access(c, os.X_OK)]
    if not valid:
        return ""
    if len(valid) == 1:
        return valid[0]
    enc_need = {"h264": "libx264", "hevc": "libx265", "vp9": "libvpx-vp9"}
    need_list = [enc_need[c] for c in (req_codecs or ["h264", "hevc"]) if c in enc_need]
    for cand in valid:
        rc_e, out_e, _ = run_cmd([cand, "-hide_banner", "-encoders"], timeout=15)
        rc_h, out_h, _ = run_cmd([cand, "-hide_banner", "-hwaccels"], timeout=15)
        if rc_e == 0 and rc_h == 0 and re.search(r"\bcuda\b", out_h or "") and all(re.search(r"\b" + re.escape(n) + r"\b", out_e or "") for n in need_list):
            return cand
    return valid[0]

ffmpeg_bin = _select_ffmpeg_bin(codecs_arg)
ff_env = dict(os.environ)
if gpu_info.get("uuid"):
    ff_env["CUDA_VISIBLE_DEVICES"] = gpu_info["uuid"]
    ff_hw_dev = "0"
else:
    ff_hw_dev = str(cu_dev.value)

try:
    # -------------------------------------------------------------- NVDEC test
    if "nvdec" in groups_arg:
        nvdec_res = {
            "ok": False,
            "cuvid_loaded": False,
            "h264_supported": False,
            "num_nvdecs": 0,
            "caps": {},
            "decodes": [],
            "concurrent": None,
            "bar0": None,
            "errors": [],
        }

        class CUVIDDECODECAPS(ctypes.Structure):
            _fields_ = [
                ("eCodecType", ctypes.c_int),
                ("eChromaFormat", ctypes.c_int),
                ("nBitDepthMinus8", ctypes.c_uint),
                ("reserved1", ctypes.c_uint * 3),
                ("bIsSupported", ctypes.c_ubyte),
                ("nNumNVDECs", ctypes.c_ubyte),
                ("nOutputFormatMask", ctypes.c_ushort),
                ("nMaxWidth", ctypes.c_uint),
                ("nMaxHeight", ctypes.c_uint),
                ("nMaxMBCount", ctypes.c_uint),
                ("nMinWidth", ctypes.c_ushort),
                ("nMinHeight", ctypes.c_ushort),
                ("bIsHistogramSupported", ctypes.c_ubyte),
                ("nCounterBitDepth", ctypes.c_ubyte),
                ("nMaxHistogramBins", ctypes.c_ushort),
                ("reserved3", ctypes.c_uint * 10),
                ("slack", ctypes.c_ubyte * 256),
            ]

        cv, cv_name, cv_err = open_any([
            "libnvcuvid.so.1",
            "/usr/lib/x86_64-linux-gnu/libnvcuvid.so.1",
            "libnvcuvid.so",
        ])
        if cv is None:
            nvdec_res["errors"].append("libnvcuvid.so.1 not found: %s" % cv_err)
        else:
            nvdec_res["cuvid_loaded"] = True
            get_caps = cv.cuvidGetDecoderCaps
            get_caps.argtypes = [ctypes.POINTER(CUVIDDECODECAPS)]
            get_caps.restype = ctypes.c_int
            codec_table = (
                ("MPEG2", 1, 1, 0),
                ("H264", 4, 1, 0),
                ("JPEG", 5, 1, 0),
                ("HEVC", 8, 1, 0),
                ("VP9", 10, 1, 0),
            )
            for cname, cid, chroma, bd in codec_table:
                caps = CUVIDDECODECAPS()
                caps.eCodecType = cid
                caps.eChromaFormat = chroma
                caps.nBitDepthMinus8 = bd
                rc_c = get_caps(ctypes.byref(caps))
                nvdec_res["caps"][cname] = {
                    "rc": int(rc_c),
                    "supported": bool(caps.bIsSupported),
                    "num_nvdecs": int(caps.nNumNVDECs),
                    "max_width": int(caps.nMaxWidth),
                    "max_height": int(caps.nMaxHeight),
                }
                if cname == "H264" and rc_c == 0 and caps.bIsSupported:
                    nvdec_res["h264_supported"] = True
                    nvdec_res["num_nvdecs"] = int(caps.nNumNVDECs)
            if not nvdec_res["h264_supported"] or nvdec_res["num_nvdecs"] < 1:
                nvdec_res["errors"].append(
                    "cuvidGetDecoderCaps reports H264 unsupported or 0 NVDEC engines (caps=%s)"
                    % json.dumps(nvdec_res["caps"].get("H264", {}))
                )

        if not ffmpeg_bin:
            nvdec_res["errors"].append(
                "ffmpeg not found in PATH, /opt/cimp-tools/ffmpeg, or ~/.config/cimp/tools/ffmpeg/ffmpeg "
                "(required for bit-exact NVDEC decode; run `./cimp media fetch-ffmpeg` or install ffmpeg)"
            )
        else:
            rc_enc, enc_out, _ = run_cmd([ffmpeg_bin, "-hide_banner", "-encoders"], timeout=15)
            avail_enc = enc_out if rc_enc == 0 else ""
            codec_map = {
                "h264": ("libx264", "mp4", ["-c:v", "libx264", "-preset", "ultrafast", "-crf", "22", "-pix_fmt", "yuv420p"]),
                "hevc": ("libx265", "mp4", ["-c:v", "libx265", "-preset", "ultrafast", "-crf", "24", "-pix_fmt", "yuv420p"]),
                "vp9": ("libvpx-vp9", "webm", ["-c:v", "libvpx-vp9", "-deadline", "realtime", "-cpu-used", "8", "-pix_fmt", "yuv420p"]),
            }
            want_codecs = codecs_arg or ["h264", "hevc"]
            clip_specs = []
            for cname in want_codecs:
                if cname not in codec_map:
                    nvdec_res["errors"].append("unsupported NVDEC codec requested: %s" % cname)
                    continue
                enc_nm, ext, enc_args = codec_map[cname]
                if not re.search(r"\b" + re.escape(enc_nm) + r"\b", avail_enc):
                    nvdec_res["errors"].append("ffmpeg missing required software encoder %s for codec %s" % (enc_nm, cname))
                    continue
                clip_specs.append((cname, ext, enc_args))

            built_clips = []
            for cname, ext, enc_args in clip_specs:
                clip_path = os.path.join(tmpdir, "%s.%s" % (cname, ext))
                ref_md5 = os.path.join(tmpdir, "%s.cpu.md5" % cname)
                gpu_md5 = os.path.join(tmpdir, "%s.gpu.md5" % cname)
                rc_g, _, err_g = run_cmd(
                    [ffmpeg_bin, "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
                     "-f", "lavfi", "-i", "testsrc2=duration=%.2f:size=640x360:rate=30" % max(1.0, min(dur_sec, 10.0))]
                    + enc_args + [clip_path],
                    timeout=60,
                )
                if rc_g != 0 or not os.path.isfile(clip_path):
                    nvdec_res["errors"].append("failed to synthesize %s test clip: %s" % (cname, err_g.strip()[:160]))
                    continue
                rc_ref, _, err_ref = run_cmd(
                    [ffmpeg_bin, "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
                     "-i", clip_path, "-pix_fmt", "yuv420p", "-f", "framemd5", ref_md5],
                    timeout=60,
                )
                if rc_ref != 0:
                    nvdec_res["errors"].append("CPU reference decode failed for %s: %s" % (cname, err_ref.strip()[:160]))
                    continue
                ref_hashes = read_framemd5(ref_md5)
                rc_gpu, _, err_gpu = run_cmd(
                    [ffmpeg_bin, "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
                     "-hwaccel", "cuda", "-hwaccel_device", ff_hw_dev, "-hwaccel_output_format", "cuda",
                     "-i", clip_path, "-vf", "hwdownload,format=nv12,format=yuv420p", "-f", "framemd5", gpu_md5],
                    env=ff_env,
                    timeout=60,
                )
                got_hashes = read_framemd5(gpu_md5) if rc_gpu == 0 and os.path.isfile(gpu_md5) else []
                bit_exact = (rc_gpu == 0 and len(ref_hashes) > 0 and got_hashes == ref_hashes)
                nvdec_res["decodes"].append({
                    "codec": cname,
                    "rc": int(rc_gpu),
                    "frames_expected": len(ref_hashes),
                    "frames_decoded": len(got_hashes),
                    "bit_exact": bool(bit_exact),
                    "stderr": "" if bit_exact else err_gpu.strip()[:200],
                })
                if not bit_exact:
                    nvdec_res["errors"].append(
                        "NVDEC %s decode mismatch (rc=%d, decoded=%d/%d): %s"
                        % (cname, rc_gpu, len(got_hashes), len(ref_hashes), err_gpu.strip()[:160])
                    )
                else:
                    built_clips.append((cname, clip_path, ref_hashes))

            if built_clips:
                n_streams = streams_req if streams_req > 0 else max(1, min(nvdec_res["num_nvdecs"] or 5, 5))
                loops = 3
                stop_ev = threading.Event()
                bar0_info = {"sampled": False, "active_engines": 0, "engines": {}}
                res0_path = os.path.join(SYSFS_PCI_ROOT, "devices", target_bdf, "resource0")

                def _bar0_sampler():
                    nvdec_bases = (
                        ("NVDEC0", 0x848000),
                        ("NVDEC1", 0x84c000),
                        ("NVDEC2", 0x850000),
                        ("NVDEC3", 0x854000),
                        ("NVDEC4", 0x858000),
                    )
                    stats = {nm: {"samples": 0, "awake": 0, "non_idle": 0, "ctx_hits": 0} for nm, _ in nvdec_bases}
                    try:
                        fd = os.open(res0_path, os.O_RDONLY)
                    except OSError:
                        return
                    try:
                        mm = mmap.mmap(fd, 16 << 20, mmap.MAP_SHARED, mmap.PROT_READ)
                        try:
                            bar0_info["sampled"] = True
                            while not stop_ev.is_set():
                                for nm, base in nvdec_bases:
                                    idle = struct.unpack_from("<I", mm, base + 0x4c)[0]
                                    ctx = struct.unpack_from("<I", mm, base + 0x50)[0]
                                    st = stats[nm]
                                    st["samples"] += 1
                                    if idle != 0xbadf1100:
                                        st["awake"] += 1
                                        if idle != 0:
                                            st["non_idle"] += 1
                                    if ctx != 0:
                                        st["ctx_hits"] += 1
                                time.sleep(0.005)
                        finally:
                            mm.close()
                    except (OSError, ValueError):
                        pass
                    finally:
                        os.close(fd)
                    act = 0
                    for nm, st in stats.items():
                        is_act = st["awake"] > 0 and (st["non_idle"] > 0 or st["ctx_hits"] > 0)
                        if is_act:
                            act += 1
                        bar0_info["engines"][nm] = {
                            "awake": st["awake"],
                            "non_idle": st["non_idle"],
                            "ctx_hits": st["ctx_hits"],
                            "active": is_act,
                        }
                    bar0_info["active_engines"] = act

                th = threading.Thread(target=_bar0_sampler, daemon=True)
                th.start()
                time.sleep(0.1)
                procs = []
                t_c0 = time.monotonic()
                for idx in range(n_streams):
                    cname, clip_path, ref_hashes = built_clips[idx % len(built_clips)]
                    md5_out = os.path.join(tmpdir, "conc-%d.md5" % idx)
                    cmd = [
                        ffmpeg_bin, "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
                        "-stream_loop", str(loops),
                        "-hwaccel", "cuda", "-hwaccel_device", ff_hw_dev, "-hwaccel_output_format", "cuda",
                        "-i", clip_path, "-vf", "hwdownload,format=nv12,format=yuv420p", "-f", "framemd5", md5_out,
                    ]
                    procs.append((idx, cname, md5_out, ref_hashes * (loops + 1), subprocess.Popen(cmd, env=ff_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
                    time.sleep(0.08)

                passed_s = 0
                total_frames = 0
                s_errs = []
                for idx, cname, md5_out, want_hashes, p in procs:
                    try:
                        _o, _e = p.communicate(timeout=120)
                        rc_p = p.returncode
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.communicate()
                        rc_p = -9
                        _e = "timeout"
                    got_h = read_framemd5(md5_out) if rc_p == 0 and os.path.isfile(md5_out) else []
                    ok_s = (rc_p == 0 and len(want_hashes) > 0 and got_h == want_hashes)
                    total_frames += len(got_h)
                    if ok_s:
                        passed_s += 1
                    else:
                        s_errs.append("stream %d (%s): rc=%d %d/%d (%s)" % (idx, cname, rc_p, len(got_h), len(want_hashes), (_e or "").strip()[:120]))

                dt_c = round(time.monotonic() - t_c0, 3)
                time.sleep(0.1)
                stop_ev.set()
                th.join(timeout=3.0)
                nvdec_res["bar0"] = bar0_info
                nvdec_res["concurrent"] = {
                    "ok": (passed_s == n_streams and n_streams >= 1 and total_frames > 0),
                    "total": n_streams,
                    "passed": passed_s,
                    "frames_decoded": total_frames,
                    "elapsed_s": dt_c,
                    "errors": s_errs,
                }
                if passed_s != n_streams:
                    nvdec_res["errors"].append("concurrent NVDEC decode failed (%d/%d passed)" % (passed_s, n_streams))

        decoded_codecs = {d["codec"] for d in nvdec_res["decodes"] if d["bit_exact"] and d["frames_decoded"] > 0}
        nvdec_res["ok"] = (
            nvdec_res["cuvid_loaded"]
            and nvdec_res["h264_supported"]
            and nvdec_res["num_nvdecs"] >= 1
            and all(c in decoded_codecs for c in (codecs_arg or ["h264", "hevc"]))
            and bool(nvdec_res["concurrent"] and nvdec_res["concurrent"]["ok"])
            and len(nvdec_res["errors"]) == 0
        )
        report["nvdec"] = nvdec_res

    # -------------------------------------------------------------- NVJPG + OFA tests
    if "nvjpg_ofa" in groups_arg:
        nvjpg_res = {
            "ok": False,
            "lib_loaded": False,
            "lib_name": "",
            "hw_backend_ok": False,
            "hw_backend_rc": None,
            "cases": [],
            "errors": [],
        }

        class NVJPEGImage(ctypes.Structure):
            _fields_ = [
                ("channel", ctypes.c_void_p * 4),
                ("pitch", ctypes.c_size_t * 4),
            ]

        nvjpg_candidates = [
            "libnvjpeg.so.12",
            "libnvjpeg.so.13",
            "libnvjpeg.so",
            "/usr/lib/x86_64-linux-gnu/libnvjpeg.so.12",
            "/usr/lib/x86_64-linux-gnu/libnvjpeg.so.13",
            "/usr/local/cuda/lib64/libnvjpeg.so.12",
            "/usr/local/cuda/lib64/libnvjpeg.so.13",
            "/usr/local/cuda/lib64/libnvjpeg.so",
        ]
        for root_c in ("/usr/local/cuda-12.9", "/usr/local/cuda-12.8", "/usr/local/cuda-12.6", "/usr/local/cuda-12.4"):
            nvjpg_candidates.append(root_c + "/lib64/libnvjpeg.so.12")
            nvjpg_candidates.append(root_c + "/targets/x86_64-linux/lib/libnvjpeg.so.12")

        jp, jp_name, jp_err = open_any(nvjpg_candidates)
        if jp is None:
            nvjpg_res["errors"].append("libnvjpeg not found: %s" % jp_err)
        else:
            nvjpg_res["lib_loaded"] = True
            nvjpg_res["lib_name"] = jp_name
            jp.nvjpegCreateEx.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p)]
            jp.nvjpegCreateEx.restype = ctypes.c_int
            jp.nvjpegDestroy.argtypes = [ctypes.c_void_p]; jp.nvjpegDestroy.restype = ctypes.c_int
            jp.nvjpegJpegStateCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]; jp.nvjpegJpegStateCreate.restype = ctypes.c_int
            jp.nvjpegJpegStateDestroy.argtypes = [ctypes.c_void_p]; jp.nvjpegJpegStateDestroy.restype = ctypes.c_int
            jp.nvjpegGetImageInfo.argtypes = [
                ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
            ]
            jp.nvjpegGetImageInfo.restype = ctypes.c_int
            jp.nvjpegDecode.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_int, ctypes.POINTER(NVJPEGImage), ctypes.c_void_p,
            ]
            jp.nvjpegDecode.restype = ctypes.c_int

            h_hw = ctypes.c_void_p(0)
            h_hy = ctypes.c_void_p(0)
            s_hw = ctypes.c_void_p(0)
            s_hy = ctypes.c_void_p(0)
            try:
                rc_hw = jp.nvjpegCreateEx(3, None, None, 0, ctypes.byref(h_hw))  # NVJPEG_BACKEND_HARDWARE = 3
                nvjpg_res["hw_backend_rc"] = int(rc_hw)
                if rc_hw != 0:
                    why = "ARCH_MISMATCH (NVJPG hardware engine absent or disabled)" if rc_hw == 7 else ("rc=%d" % rc_hw)
                    nvjpg_res["errors"].append("nvjpegCreateEx(HARDWARE) failed: %s" % why)
                else:
                    nvjpg_res["hw_backend_ok"] = True
                    rc_hy = jp.nvjpegCreateEx(1, None, None, 0, ctypes.byref(h_hy))  # NVJPEG_BACKEND_HYBRID = 1
                    if rc_hy != 0:
                        nvjpg_res["errors"].append("nvjpegCreateEx(HYBRID) failed rc=%d" % rc_hy)
                    else:
                        rc_s1 = jp.nvjpegJpegStateCreate(h_hw, ctypes.byref(s_hw))
                        rc_s2 = jp.nvjpegJpegStateCreate(h_hy, ctypes.byref(s_hy))
                        if rc_s1 != 0 or rc_s2 != 0:
                            nvjpg_res["errors"].append("nvjpegJpegStateCreate failed (hw=%d hy=%d)" % (rc_s1, rc_s2))
                        else:
                            jpg_inputs = []
                            if embedded_jpg_b64:
                                try:
                                    jpg_inputs.append(("embedded_64x64_420", base64.b64decode(embedded_jpg_b64)))
                                except ValueError:
                                    pass
                            if ffmpeg_bin:
                                fjpg = os.path.join(tmpdir, "nvjpg_640x360.jpg")
                                rc_fj, _, _ = run_cmd([
                                    ffmpeg_bin, "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
                                    "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=1",
                                    "-frames:v", "1", "-pix_fmt", "yuvj420p", "-q:v", "3", fjpg,
                                ], timeout=20)
                                if rc_fj == 0 and os.path.isfile(fjpg):
                                    with open(fjpg, "rb") as fh:
                                        jpg_inputs.append(("synth_640x360_420", fh.read()))

                            if not jpg_inputs:
                                nvjpg_res["errors"].append("no test JPEG available for NVJPG decode")

                            for jname, jbytes in jpg_inputs:
                                ncomp = ctypes.c_int(0)
                                sub = ctypes.c_int(0)
                                ws = (ctypes.c_int * 4)()
                                hs = (ctypes.c_int * 4)()
                                rc_info = jp.nvjpegGetImageInfo(h_hw, jbytes, len(jbytes), ctypes.byref(ncomp), ctypes.byref(sub), ws, hs)
                                w0, h0 = int(ws[0]), int(hs[0])
                                if rc_info != 0 or w0 <= 0 or h0 <= 0:
                                    nvjpg_res["errors"].append("nvjpegGetImageInfo(%s) failed rc=%d (%dx%d)" % (jname, rc_info, w0, h0))
                                    continue
                                nbytes = w0 * h0 * 3
                                d_hw = ctypes.c_uint64(0)
                                d_hy = ctypes.c_uint64(0)
                                try:
                                    if cu.cuMemAlloc_v2(ctypes.byref(d_hw), nbytes) != 0 or cu.cuMemAlloc_v2(ctypes.byref(d_hy), nbytes) != 0:
                                        nvjpg_res["errors"].append("cuMemAlloc_v2 failed for %s (%d bytes)" % (jname, nbytes))
                                        continue
                                    o_hw = NVJPEGImage()
                                    o_hw.channel[0] = d_hw.value
                                    o_hw.pitch[0] = w0 * 3
                                    o_hy = NVJPEGImage()
                                    o_hy.channel[0] = d_hy.value
                                    o_hy.pitch[0] = w0 * 3
                                    iters = 20
                                    rc_d = 0
                                    for _it in range(iters):
                                        rc_d = jp.nvjpegDecode(h_hw, s_hw, jbytes, len(jbytes), 5, ctypes.byref(o_hw), None)
                                        if rc_d != 0:
                                            break
                                    rc_dh = jp.nvjpegDecode(h_hy, s_hy, jbytes, len(jbytes), 5, ctypes.byref(o_hy), None) if rc_d == 0 else -1
                                    rc_sy = cu.cuCtxSynchronize()
                                    if rc_d != 0 or rc_dh != 0 or rc_sy != 0:
                                        nvjpg_res["errors"].append("nvjpegDecode(%s) failed (hw=%d hy=%d sync=%d)" % (jname, rc_d, rc_dh, rc_sy))
                                        continue
                                    b_hw = (ctypes.c_ubyte * nbytes)()
                                    b_hy = (ctypes.c_ubyte * nbytes)()
                                    if cu.cuMemcpyDtoH_v2(b_hw, d_hw.value, nbytes) != 0 or cu.cuMemcpyDtoH_v2(b_hy, d_hy.value, nbytes) != 0:
                                        nvjpg_res["errors"].append("cuMemcpyDtoH_v2 failed for %s" % jname)
                                        continue
                                    # Cast ctypes.c_ubyte memoryviews to 'B' (raw '<B' raises NotImplementedError on iteration)
                                    mv_hw = memoryview(b_hw).cast("B")
                                    mv_hy = memoryview(b_hy).cast("B")
                                    max_diff = 0
                                    sum_diff = 0
                                    mn_v, mx_v = 255, 0
                                    for a_b, b_b in zip(mv_hw, mv_hy):
                                        if a_b < mn_v:
                                            mn_v = a_b
                                        if a_b > mx_v:
                                            mx_v = a_b
                                        df = a_b - b_b if a_b >= b_b else b_b - a_b
                                        if df > max_diff:
                                            max_diff = df
                                        sum_diff += df
                                    mae = round(sum_diff / float(nbytes), 5)
                                    non_flat = (mx_v - mn_v) >= 16
                                    case_ok = (max_diff <= 2 and mae < 0.5 and non_flat)
                                    nvjpg_res["cases"].append({
                                        "name": jname,
                                        "width": w0,
                                        "height": h0,
                                        "iters": iters,
                                        "max_diff": int(max_diff),
                                        "mae": mae,
                                        "non_flat": bool(non_flat),
                                        "ok": bool(case_ok),
                                    })
                                    if not case_ok:
                                        nvjpg_res["errors"].append(
                                            "NVJPG %s verification failed (max_diff=%d mae=%.4f non_flat=%s)"
                                            % (jname, max_diff, mae, non_flat)
                                        )
                                finally:
                                    if d_hw.value:
                                        cu.cuMemFree_v2(d_hw.value)
                                    if d_hy.value:
                                        cu.cuMemFree_v2(d_hy.value)
            finally:
                if s_hw.value:
                    jp.nvjpegJpegStateDestroy(s_hw)
                if s_hy.value:
                    jp.nvjpegJpegStateDestroy(s_hy)
                if h_hw.value:
                    jp.nvjpegDestroy(h_hw)
                if h_hy.value:
                    jp.nvjpegDestroy(h_hy)

        nvjpg_res["ok"] = (
            nvjpg_res["lib_loaded"]
            and nvjpg_res["hw_backend_ok"]
            and len(nvjpg_res["cases"]) >= 1
            and all(c["ok"] for c in nvjpg_res["cases"])
            and len(nvjpg_res["errors"]) == 0
        )
        report["nvjpg"] = nvjpg_res

        # ---- OFA (Optical Flow Accelerator, API 2.0 = 0x20 exact struct ABI)
        if skip_ofa:
            report["ofa"] = {"ok": True, "skipped": True, "lib_loaded": False, "cases": [], "errors": []}
        else:
            ofa_res = {
                "ok": False,
                "skipped": False,
                "lib_loaded": False,
                "api_version": "",
                "max_supported_version": "",
                "cases": [],
                "errors": [],
            }
            of_lib, of_name, of_err = open_any([
                "libnvidia-opticalflow.so.1",
                "/usr/lib/x86_64-linux-gnu/libnvidia-opticalflow.so.1",
            ])
            if of_lib is None:
                ofa_res["errors"].append("libnvidia-opticalflow.so.1 not found: %s" % of_err)
            else:
                ofa_res["lib_loaded"] = True

                class NV_OF_INIT_PARAMS(ctypes.Structure):
                    _fields_ = [
                        ("width", ctypes.c_uint32),
                        ("height", ctypes.c_uint32),
                        ("outGridSize", ctypes.c_int),
                        ("hintGridSize", ctypes.c_int),
                        ("mode", ctypes.c_int),
                        ("perfLevel", ctypes.c_int),
                        ("enableExternalHints", ctypes.c_int),
                        ("enableOutputCost", ctypes.c_int),
                        ("hPrivData", ctypes.c_void_p),
                        ("disparityRange", ctypes.c_int),
                        ("enableRoi", ctypes.c_int),
                    ]

                class NV_OF_BUFFER_DESCRIPTOR(ctypes.Structure):
                    _fields_ = [
                        ("width", ctypes.c_uint32),
                        ("height", ctypes.c_uint32),
                        ("bufferUsage", ctypes.c_int),
                        ("bufferFormat", ctypes.c_int),
                    ]

                class NV_OF_BUFFER_STRIDE(ctypes.Structure):
                    _fields_ = [
                        ("strideXInBytes", ctypes.c_uint32),
                        ("strideYInBytes", ctypes.c_uint32),
                    ]

                class NV_OF_CUDA_BUFFER_STRIDE_INFO(ctypes.Structure):
                    _fields_ = [
                        ("strideInfo", NV_OF_BUFFER_STRIDE * 3),
                        ("numPlanes", ctypes.c_uint32),
                    ]

                class NV_OF_EXECUTE_INPUT_PARAMS(ctypes.Structure):
                    _fields_ = [
                        ("inputFrame", ctypes.c_void_p),
                        ("referenceFrame", ctypes.c_void_p),
                        ("externalHints", ctypes.c_void_p),
                        ("disableTemporalHints", ctypes.c_int),
                        ("padding", ctypes.c_uint32),
                        ("hPrivData", ctypes.c_void_p),
                        ("padding2", ctypes.c_uint32),
                        ("numRois", ctypes.c_uint32),
                        ("roiData", ctypes.c_void_p),
                    ]

                class NV_OF_EXECUTE_OUTPUT_PARAMS(ctypes.Structure):
                    _fields_ = [
                        ("outputBuffer", ctypes.c_void_p),
                        ("outputCostBuffer", ctypes.c_void_p),
                        ("hPrivData", ctypes.c_void_p),
                    ]

                PFN_CREATE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
                PFN_INIT = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(NV_OF_INIT_PARAMS))
                PFN_CREATE_BUF = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(NV_OF_BUFFER_DESCRIPTOR), ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
                PFN_GET_ARR = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)
                PFN_GET_PTR = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p)
                PFN_GET_STRIDE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(NV_OF_CUDA_BUFFER_STRIDE_INFO))
                PFN_SET_STREAM = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
                PFN_EXEC = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(NV_OF_EXECUTE_INPUT_PARAMS), ctypes.POINTER(NV_OF_EXECUTE_OUTPUT_PARAMS))
                PFN_DESTROY_BUF = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
                PFN_DESTROY = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
                PFN_LAST_ERR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32))
                PFN_GET_CAPS = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))

                class NV_OF_CUDA_API_FUNCTION_LIST(ctypes.Structure):
                    _fields_ = [
                        ("nvCreateOpticalFlowCuda", PFN_CREATE),
                        ("nvOFInit", PFN_INIT),
                        ("nvOFCreateGPUBufferCuda", PFN_CREATE_BUF),
                        ("nvOFGPUBufferGetCUarray", PFN_GET_ARR),
                        ("nvOFGPUBufferGetCUdeviceptr", PFN_GET_PTR),
                        ("nvOFGPUBufferGetStrideInfo", PFN_GET_STRIDE),
                        ("nvOFSetIOCudaStreams", PFN_SET_STREAM),
                        ("nvOFExecute", PFN_EXEC),
                        ("nvOFDestroyGPUBufferCuda", PFN_DESTROY_BUF),
                        ("nvOFDestroy", PFN_DESTROY),
                        ("nvOFGetLastError", PFN_LAST_ERR),
                        ("nvOFGetCaps", PFN_GET_CAPS),
                    ]

                # Explicit ABI sanity check matching API 2.0 (0x20) C header sizes before calling into native library
                if (
                    ctypes.sizeof(NV_OF_INIT_PARAMS) != 48
                    or ctypes.sizeof(NV_OF_EXECUTE_INPUT_PARAMS) != 56
                    or ctypes.sizeof(NV_OF_EXECUTE_OUTPUT_PARAMS) != 24
                    or ctypes.sizeof(NV_OF_CUDA_API_FUNCTION_LIST) != 96
                ):
                    ofa_res["errors"].append("OFA v2.0 ctypes ABI size mismatch on this platform")
                else:
                    of_lib.NvOFGetMaxSupportedApiVersion.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
                    of_lib.NvOFGetMaxSupportedApiVersion.restype = ctypes.c_int
                    of_lib.NvOFAPICreateInstanceCuda.argtypes = [ctypes.c_uint32, ctypes.POINTER(NV_OF_CUDA_API_FUNCTION_LIST)]
                    of_lib.NvOFAPICreateInstanceCuda.restype = ctypes.c_int

                    max_ver = ctypes.c_uint32(0)
                    rc_mv = of_lib.NvOFGetMaxSupportedApiVersion(ctypes.byref(max_ver))
                    ofa_res["max_supported_version"] = ("%d.%d" % (max_ver.value >> 4, max_ver.value & 0xF)) if rc_mv == 0 else ""
                    if rc_mv != 0 or max_ver.value < NV_OF_API_VERSION_2_0:
                        ofa_res["errors"].append("NvOFGetMaxSupportedApiVersion failed or < 2.0 (rc=%d max=0x%x)" % (rc_mv, max_ver.value))
                    else:
                        api_ver = NV_OF_API_VERSION_2_0
                        ofa_res["api_version"] = "2.0"

                        api = NV_OF_CUDA_API_FUNCTION_LIST()
                        h_of = ctypes.c_void_p(0)
                        b_in0 = ctypes.c_void_p(0)
                        b_in1 = ctypes.c_void_p(0)
                        b_out = ctypes.c_void_p(0)
                        try:
                            rc_inst = of_lib.NvOFAPICreateInstanceCuda(api_ver, ctypes.byref(api))
                            if rc_inst != 0:
                                ofa_res["errors"].append("NvOFAPICreateInstanceCuda(0x%x) failed rc=%d" % (api_ver, rc_inst))
                            else:
                                rc_cr = api.nvCreateOpticalFlowCuda(cu_ctx, ctypes.byref(h_of))
                                if rc_cr != 0 or not h_of.value:
                                    ofa_res["errors"].append("nvCreateOpticalFlowCuda failed rc=%d" % rc_cr)
                                else:
                                    W, H, grid, pad = 256, 256, 4, 24
                                    gW, gH = W // grid, H // grid
                                    init_p = NV_OF_INIT_PARAMS()
                                    init_p.width = W
                                    init_p.height = H
                                    init_p.outGridSize = 4     # NV_OF_OUTPUT_VECTOR_GRID_SIZE_4
                                    init_p.mode = 1            # NV_OF_MODE_OPTICALFLOW
                                    init_p.perfLevel = 5       # NV_OF_PERF_LEVEL_SLOW
                                    rc_in = api.nvOFInit(h_of, ctypes.byref(init_p))
                                    if rc_in != 0:
                                        ofa_res["errors"].append("nvOFInit failed rc=%d" % rc_in)
                                    else:
                                        d_in = NV_OF_BUFFER_DESCRIPTOR(W, H, 1, 1)    # INPUT, GRAYSCALE8
                                        d_out = NV_OF_BUFFER_DESCRIPTOR(gW, gH, 2, 5) # OUTPUT, SHORT2
                                        rc_b0 = api.nvOFCreateGPUBufferCuda(h_of, ctypes.byref(d_in), 2, ctypes.byref(b_in0))
                                        rc_b1 = api.nvOFCreateGPUBufferCuda(h_of, ctypes.byref(d_in), 2, ctypes.byref(b_in1)) if rc_b0 == 0 else -1
                                        rc_bo = api.nvOFCreateGPUBufferCuda(h_of, ctypes.byref(d_out), 2, ctypes.byref(b_out)) if rc_b1 == 0 else -1
                                        if rc_b0 != 0 or rc_b1 != 0 or rc_bo != 0:
                                            ofa_res["errors"].append("nvOFCreateGPUBufferCuda failed (%d/%d/%d)" % (rc_b0, rc_b1, rc_bo))
                                        else:
                                            FW, FH = W + 2 * pad, H + 2 * pad
                                            acc = [0.0] * (FW * FH)
                                            rng = 0x123456789ABCDEF0
                                            for _b in range(180):
                                                rng = (rng * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
                                                cx = (rng >> 33) % FW
                                                rng = (rng * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
                                                cy = (rng >> 33) % FH
                                                rng = (rng * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
                                                rad = 5.0 + float((rng >> 33) % 14)
                                                amp = 75.0 if ((rng >> 16) & 1) else -75.0
                                                ir = int(rad * 2.0)
                                                inv2s2 = 1.0 / (2.0 * rad * rad)
                                                y0 = max(0, cy - ir); y1 = min(FH - 1, cy + ir)
                                                x0 = max(0, cx - ir); x1 = min(FW - 1, cx + ir)
                                                for yy in range(y0, y1 + 1):
                                                    dy2 = float((yy - cy) * (yy - cy))
                                                    row_off = yy * FW
                                                    for xx in range(x0, x1 + 1):
                                                        dx = xx - cx
                                                        acc[row_off + xx] += amp * math.exp(-(dx * dx + dy2) * inv2s2)
                                            field = bytes(max(0, min(255, int(128.0 + v + 0.5))) for v in acc)

                                            s0 = NV_OF_CUDA_BUFFER_STRIDE_INFO()
                                            s1 = NV_OF_CUDA_BUFFER_STRIDE_INFO()
                                            so = NV_OF_CUDA_BUFFER_STRIDE_INFO()
                                            api.nvOFGPUBufferGetStrideInfo(b_in0, ctypes.byref(s0))
                                            api.nvOFGPUBufferGetStrideInfo(b_in1, ctypes.byref(s1))
                                            api.nvOFGPUBufferGetStrideInfo(b_out, ctypes.byref(so))
                                            p0 = api.nvOFGPUBufferGetCUdeviceptr(b_in0)
                                            p1 = api.nvOFGPUBufferGetCUdeviceptr(b_in1)
                                            po = api.nvOFGPUBufferGetCUdeviceptr(b_out)

                                            for sx, sy, iters in ((6, 4, 10), (0, 0, 5)):
                                                img0 = bytearray(W * H)
                                                img1 = bytearray(W * H)
                                                for yy in range(H):
                                                    src0 = (yy + pad) * FW + pad
                                                    src1 = (yy + pad - sy) * FW + (pad - sx)
                                                    dst = yy * W
                                                    img0[dst:dst + W] = field[src0:src0 + W]
                                                    img1[dst:dst + W] = field[src1:src1 + W]
                                                c0 = (ctypes.c_ubyte * (W * H)).from_buffer(img0)
                                                c1 = (ctypes.c_ubyte * (W * H)).from_buffer(img1)
                                                cp0 = CUDA_MEMCPY2D(
                                                    srcMemoryType=1, srcHost=ctypes.addressof(c0), srcPitch=W,
                                                    dstMemoryType=2, dstDevice=p0, dstPitch=s0.strideInfo[0].strideXInBytes,
                                                    WidthInBytes=W, Height=H,
                                                )
                                                cp1 = CUDA_MEMCPY2D(
                                                    srcMemoryType=1, srcHost=ctypes.addressof(c1), srcPitch=W,
                                                    dstMemoryType=2, dstDevice=p1, dstPitch=s1.strideInfo[0].strideXInBytes,
                                                    WidthInBytes=W, Height=H,
                                                )
                                                if cu.cuMemcpy2D_v2(ctypes.byref(cp0)) != 0 or cu.cuMemcpy2D_v2(ctypes.byref(cp1)) != 0:
                                                    ofa_res["errors"].append("OFA upload failed for shift (%d,%d)" % (sx, sy))
                                                    continue
                                                ex_in = NV_OF_EXECUTE_INPUT_PARAMS(inputFrame=b_in0, referenceFrame=b_in1, disableTemporalHints=1)
                                                ex_out = NV_OF_EXECUTE_OUTPUT_PARAMS(outputBuffer=b_out)
                                                rc_ex = 0
                                                for _it in range(iters):
                                                    rc_ex = api.nvOFExecute(h_of, ctypes.byref(ex_in), ctypes.byref(ex_out))
                                                    if rc_ex != 0:
                                                        break
                                                rc_sy = cu.cuCtxSynchronize()
                                                if rc_ex != 0 or rc_sy != 0:
                                                    ofa_res["errors"].append("nvOFExecute(%d,%d) failed (rc=%d sync=%d)" % (sx, sy, rc_ex, rc_sy))
                                                    continue
                                                flow_raw = (ctypes.c_int16 * (gW * gH * 2))()
                                                cpo = CUDA_MEMCPY2D(
                                                    srcMemoryType=2, srcDevice=po, srcPitch=so.strideInfo[0].strideXInBytes,
                                                    dstMemoryType=1, dstHost=ctypes.addressof(flow_raw), dstPitch=gW * 4,
                                                    WidthInBytes=gW * 4, Height=gH,
                                                )
                                                if cu.cuMemcpy2D_v2(ctypes.byref(cpo)) != 0:
                                                    ofa_res["errors"].append("OFA download failed for shift (%d,%d)" % (sx, sy))
                                                    continue
                                                margin = 8
                                                xs = []
                                                ys = []
                                                for gy in range(margin, gH - margin):
                                                    for gx in range(margin, gW - margin):
                                                        idx = (gy * gW + gx) * 2
                                                        xs.append(flow_raw[idx] / 32.0)
                                                        ys.append(flow_raw[idx + 1] / 32.0)
                                                xs.sort(); ys.sort()
                                                med_x = xs[len(xs) // 2]
                                                med_y = ys[len(ys) // 2]
                                                err_px = round(math.hypot(med_x - sx, med_y - sy), 4)
                                                c_ok = (math.isfinite(err_px) and err_px <= 1.0)
                                                ofa_res["cases"].append({
                                                    "shift": [sx, sy],
                                                    "iters": iters,
                                                    "median": [round(med_x, 3), round(med_y, 3)],
                                                    "err_px": err_px,
                                                    "ok": bool(c_ok),
                                                })
                                                if not c_ok:
                                                    ofa_res["errors"].append(
                                                        "OFA shift (%d,%d) error=%.3f px > 1.0 (median=%.2f,%.2f)"
                                                        % (sx, sy, err_px, med_x, med_y)
                                                    )
                        finally:
                            if b_in0.value and api.nvOFDestroyGPUBufferCuda:
                                api.nvOFDestroyGPUBufferCuda(b_in0)
                            if b_in1.value and api.nvOFDestroyGPUBufferCuda:
                                api.nvOFDestroyGPUBufferCuda(b_in1)
                            if b_out.value and api.nvOFDestroyGPUBufferCuda:
                                api.nvOFDestroyGPUBufferCuda(b_out)
                            if h_of.value and api.nvOFDestroy:
                                api.nvOFDestroy(h_of)

            ofa_res["ok"] = (
                ofa_res["lib_loaded"]
                and len(ofa_res["cases"]) >= 1
                and all(c["ok"] for c in ofa_res["cases"])
                and len(ofa_res["errors"]) == 0
            )
            report["ofa"] = ofa_res

    # -------------------------------------------------------------- HBM2e ECC sweep test
    if "ecc" in groups_arg:
        bar0_hw_ecc = probe_bar0_hw_ecc(target_bdf)
        ecc_res = {
            "ok": False,
            "ecc_pre_ok": False,
            "ecc_post_ok": False,
            "ecc_current": "",
            "ecc_post_current": "",
            "ecc_pending": "",
            "allow_ecc_disabled": bool(allow_ecc_disabled),
            "bar0_hw_ecc": bar0_hw_ecc,
            "pre": {},
            "post": {},
            "sweep": None,
            "errors": [],
        }
        pre_ok, pre_ecc, pre_e_err = query_ecc_snapshot(gpu_info["index"], target_did)
        ecc_res["ecc_pre_ok"] = bool(pre_ok)
        ecc_res["pre"] = pre_ecc
        pre_mode_l = ""
        pre_off_allowed = False
        if not pre_ok:
            ecc_res["errors"].append("pre-sweep ECC telemetry failed: %s" % pre_e_err)
        else:
            ecc_res["ecc_current"] = pre_ecc.get("ecc_current", "")
            ecc_res["ecc_pending"] = pre_ecc.get("ecc_pending", "")
            pre_mode_l = ecc_res["ecc_current"].strip().lower()
            pre_off_allowed = bool(
                allow_ecc_disabled
                and (pre_mode_l == "disabled" or (is_cmp_did(target_did) and is_na_telemetry(ecc_res["ecc_current"])))
            )
            if pre_mode_l == "enabled":
                for k in ("uncorr_dram", "uncorr_sram"):
                    v_raw = pre_ecc.get(k, "")
                    v_i = parse_uint_str(v_raw)
                    if v_i is None or v_i != 0:
                        ecc_res["errors"].append("pre-sweep %s=%r (expected 0)" % (k, v_raw))
                for k in ("corr_dram", "corr_sram"):
                    if parse_uint_str(pre_ecc.get(k, "")) is None:
                        ecc_res["errors"].append("pre-sweep %s=%r unreadable" % (k, pre_ecc.get(k, "")))
                if bar0_hw_ecc.get("sampled"):
                    if not bar0_hw_ecc.get("hw_ecc_active") or int(bar0_hw_ecc.get("fbpa_live_count") or 0) < 1:
                        ecc_res["errors"].append(
                            "BAR0 HW ECC mismatch while NVML reports Enabled (FEATURE_READOUT=%s DRAM=%s, FBPA_ECC_CTRL=%s MASTER_EN=%s live=%s/%s)"
                            % (
                                bar0_hw_ecc.get("feature_readout"),
                                bar0_hw_ecc.get("ecc_dram_enabled"),
                                bar0_hw_ecc.get("fbpa_ecc_ctrl"),
                                bar0_hw_ecc.get("fbpa_master_en"),
                                bar0_hw_ecc.get("fbpa_enabled_count"),
                                bar0_hw_ecc.get("fbpa_live_count"),
                            )
                        )
                elif is_cmp_did(target_did):
                    ecc_res["errors"].append(
                        "BAR0 HW ECC verification unavailable on CMP %s while NVML reports Enabled (%s)"
                        % (target_did, bar0_hw_ecc.get("reason") or "unsampled")
                    )
            elif pre_off_allowed:
                for k in ("uncorr_dram", "uncorr_sram"):
                    v_raw = pre_ecc.get(k, "")
                    v_i = parse_uint_str(v_raw)
                    if is_negative_int_str(v_raw) or (v_i is not None and v_i != 0):
                        ecc_res["errors"].append("pre-sweep %s=%r (expected 0)" % (k, v_raw))
            else:
                bar0_note = ""
                if bar0_hw_ecc.get("sampled"):
                    bar0_note = " [BAR0 DRAM_ECC=%d FBPA_EN=%d]" % (
                        1 if bar0_hw_ecc.get("ecc_dram_enabled") else 0,
                        1 if bar0_hw_ecc.get("fbpa_master_en") else 0,
                    )
                hint_cmp = (
                    " (on %s CMP firmware, HW ECC is off on stock fuses%s; use --groups media to test NVDEC/NVJPG/OFA only, "
                    "pass --allow-ecc-disabled for a non-ECC HBM2e sweep, or enable HW ECC via col_ecc + A100 VBIOS/InfoROM)"
                    % (target_did, bar0_note)
                    if is_cmp_did(target_did) else bar0_note
                )
                ecc_res["errors"].append(
                    "pre-sweep HW ECC mode is %r, expected %s%s"
                    % (ecc_res["ecc_current"] or "unknown", "Enabled or Disabled" if allow_ecc_disabled else "Enabled", hint_cmp)
                )
            if not is_healthy_remapped_fail(pre_ecc.get("remapped_fail"), target_did):
                ecc_res["errors"].append(
                    "pre-sweep remapped_rows.failure=%r (expected %s)"
                    % (pre_ecc.get("remapped_fail"), "No/0 or N/A on CMP" if is_cmp_did(target_did) else "No/0")
                )

        # Allocate HBM2e slab and run multi-pattern write + distinct-sentinel DtoD copy + host word verify
        free_b = ctypes.c_size_t(0)
        tot_b = ctypes.c_size_t(0)
        rc_mi = cu.cuMemGetInfo_v2(ctypes.byref(free_b), ctypes.byref(tot_b))
        if rc_mi != 0 or free_b.value < (1 << 30):
            ecc_res["errors"].append("cuMemGetInfo_v2 failed or <1 GiB free (rc=%d free=%d)" % (rc_mi, free_b.value))
        else:
            free_gib = int(free_b.value // (1 << 30))
            if ecc_gib_req > 0:
                use_gib = ecc_gib_req
            else:
                use_gib = max(1, min(free_gib - 2, 75)) if free_gib >= 4 else max(1, free_gib - 1)
            nbytes = use_gib * (1 << 30)
            half = nbytes // 2
            pat_pool = [0x00000000, 0xFFFFFFFF, 0x55555555, 0xAAAAAAAA, 0xA5A5A5A5, 0x5A5A5A5A]
            n_pats = max(1, min(ecc_pats_req, len(pat_pool)))
            pats = pat_pool[:n_pats]
            dptr = ctypes.c_uint64(0)
            rc_al = cu.cuMemAlloc_v2(ctypes.byref(dptr), nbytes)
            if rc_al != 0 or not dptr.value:
                ecc_res["errors"].append("cuMemAlloc_v2(%d GiB) failed rc=%d (free=%d GiB)" % (use_gib, rc_al, free_gib))
            else:
                try:
                    slice_words = 1024  # 4 KiB per spot-check slice
                    slice_bytes = slice_words * 4
                    host_buf = (ctypes.c_uint32 * slice_words)()
                    mismatches = 0
                    slices_checked = 0
                    t0 = time.monotonic()
                    for pat in pats:
                        inv_pat = pat ^ 0xFFFFFFFF
                        # Write pattern to lower half and inverted sentinel to upper half so a skipped DtoD copy fails readback
                        rc_ms1 = cu.cuMemsetD32_v2(dptr.value, pat, half // 4)
                        if rc_ms1 != 0:
                            raise RuntimeError("cuMemsetD32_v2(src) failed rc=%d" % rc_ms1)
                        rc_ms2 = cu.cuMemsetD32_v2(dptr.value + half, inv_pat, (nbytes - half) // 4)
                        if rc_ms2 != 0:
                            raise RuntimeError("cuMemsetD32_v2(dst sentinel) failed rc=%d" % rc_ms2)
                        rc_cp = cu.cuMemcpyDtoD_v2(dptr.value + half, dptr.value, half)
                        if rc_cp != 0:
                            raise RuntimeError("cuMemcpyDtoD_v2 failed rc=%d" % rc_cp)
                        rc_sy = cu.cuCtxSynchronize()
                        if rc_sy != 0:
                            raise RuntimeError("cuCtxSynchronize failed rc=%d" % rc_sy)
                        offsets = (
                            half,
                            half + max(0, (half // 2) - slice_bytes),
                            nbytes - slice_bytes,
                        )
                        for off in offsets:
                            rc_dh = cu.cuMemcpyDtoH_v2(host_buf, dptr.value + off, slice_bytes)
                            if rc_dh != 0:
                                raise RuntimeError("cuMemcpyDtoH_v2 failed rc=%d" % rc_dh)
                            slices_checked += 1
                            for wv in host_buf:
                                if wv != pat:
                                    mismatches += 1
                                    break
                    dt = max(1e-6, time.monotonic() - t0)
                    total_gib = use_gib * len(pats)
                    traffic_gib = 2.0 * total_gib
                    ecc_res["sweep"] = {
                        "gib_per_pattern": use_gib,
                        "patterns": len(pats),
                        "total_gib": total_gib,
                        "elapsed_s": round(dt, 3),
                        "bandwidth_gibs": round(traffic_gib / dt, 1),
                        "verify_slices": slices_checked,
                        "verify_mismatches": mismatches,
                    }
                    if mismatches > 0:
                        ecc_res["errors"].append("HBM2e data verification mismatch in %d/%d slices" % (mismatches, slices_checked))
                except RuntimeError as e:
                    ecc_res["errors"].append("HBM2e sweep error: %s" % e)
                finally:
                    cu.cuMemFree_v2(dptr.value)

        post_ok, post_ecc, post_e_err = query_ecc_snapshot(gpu_info["index"], target_did)
        ecc_res["ecc_post_ok"] = bool(post_ok)
        ecc_res["post"] = post_ecc
        post_mode_l = ""
        if not post_ok:
            ecc_res["errors"].append("post-sweep ECC telemetry failed: %s" % post_e_err)
        else:
            ecc_res["ecc_post_current"] = post_ecc.get("ecc_current", "")
            post_mode_l = ecc_res["ecc_post_current"].strip().lower()
            if post_mode_l != pre_mode_l:
                ecc_res["errors"].append("ECC mode changed across sweep (%r -> %r)" % (ecc_res["ecc_current"], ecc_res["ecc_post_current"]))
            if post_mode_l == "enabled":
                for k in ("uncorr_dram", "uncorr_sram"):
                    v_raw = post_ecc.get(k, "")
                    v_i = parse_uint_str(v_raw)
                    if v_i is None or v_i != 0:
                        ecc_res["errors"].append("post-sweep %s=%r (expected 0)" % (k, v_raw))
                for k in ("corr_dram", "corr_sram"):
                    v1 = parse_uint_str(pre_ecc.get(k, ""))
                    v2 = parse_uint_str(post_ecc.get(k, ""))
                    if v1 is None or v2 is None:
                        ecc_res["errors"].append("ECC counter %s unreadable (pre=%r post=%r)" % (k, pre_ecc.get(k, ""), post_ecc.get(k, "")))
                    elif v2 > v1:
                        ecc_res["errors"].append("new corrected ECC errors during sweep: %s %d -> %d" % (k, v1, v2))
                    elif v2 < v1:
                        ecc_res["errors"].append("ECC counter %s decreased during sweep (%d -> %d)" % (k, v1, v2))
            elif allow_ecc_disabled and (post_mode_l == "disabled" or (is_cmp_did(target_did) and is_na_telemetry(ecc_res["ecc_post_current"]))):
                for k in ("uncorr_dram", "uncorr_sram"):
                    v_raw = post_ecc.get(k, "")
                    v_i = parse_uint_str(v_raw)
                    if is_negative_int_str(v_raw) or (v_i is not None and v_i != 0):
                        ecc_res["errors"].append("post-sweep %s=%r (expected 0)" % (k, v_raw))
            else:
                ecc_res["errors"].append("post-sweep HW ECC mode is %r" % (ecc_res["ecc_post_current"] or "unknown"))
            for k in ("uncorr_dram", "uncorr_sram", "corr_dram", "corr_sram", "remapped_uncorr", "remapped_corr"):
                v1 = parse_uint_str(pre_ecc.get(k, ""))
                v2 = parse_uint_str(post_ecc.get(k, ""))
                if v1 is not None and v2 is not None:
                    if v2 < v1:
                        ecc_res["errors"].append("ECC counter %s decreased during sweep (%d -> %d)" % (k, v1, v2))
                    elif k == "remapped_uncorr" and v2 > v1:
                        ecc_res["errors"].append("new uncorrectable remapped rows during sweep: %d -> %d" % (v1, v2))
            if not is_healthy_remapped_fail(post_ecc.get("remapped_fail"), target_did):
                ecc_res["errors"].append(
                    "post-sweep remapped_rows.failure=%r (expected %s)"
                    % (post_ecc.get("remapped_fail"), "No/0 or N/A on CMP" if is_cmp_did(target_did) else "No/0")
                )

        post_off_allowed = bool(
            allow_ecc_disabled
            and (post_mode_l == "disabled" or (is_cmp_did(target_did) and is_na_telemetry(ecc_res["ecc_post_current"])))
        )
        mode_ok = (pre_mode_l == "enabled" and post_mode_l == "enabled") or (pre_off_allowed and post_off_allowed and pre_mode_l == post_mode_l)
        ecc_res["ok"] = (
            ecc_res["ecc_pre_ok"]
            and ecc_res["ecc_post_ok"]
            and mode_ok
            and bool(ecc_res["sweep"] and ecc_res["sweep"]["verify_mismatches"] == 0 and ecc_res["sweep"]["verify_slices"] >= 3)
            and len(ecc_res["errors"]) == 0
        )
        report["ecc"] = ecc_res

    # -------------------------------------------------------------- Post-test dmesg Xid & health check
    dmesg_post_ok, post_xids, post_err = read_xids()
    report["dmesg_ok"] = bool(dmesg_pre_ok and dmesg_post_ok)
    if not dmesg_post_ok:
        report["errors"].append("dmesg unreadable after test: %s" % post_err)
    else:
        new_xids = diff_xids(pre_xids, post_xids)
        report["new_xids"] = new_xids[:20]
        report["new_xid_count"] = len(new_xids)
        if new_xids:
            report["errors"].append("detected %d new NVRM Xid(s) during test" % len(new_xids))

    ph_core_fields = "pci.bus_id,temperature.gpu,ecc.mode.current,ecc.errors.uncorrected.volatile.dram,ecc.errors.uncorrected.volatile.sram"
    rc_p, out_p, err_p = run_cmd(
        ["nvidia-smi", "-i", str(gpu_info["index"]),
         "--query-gpu=" + ph_core_fields + ",remapped_rows.failure",
         "--format=csv,noheader,nounits"],
        timeout=20,
    )
    ph_fallback_q = False
    pcols = []
    if rc_p == 0 and out_p.strip():
        pcols = [c.strip() for c in out_p.strip().splitlines()[0].split(",")]
    else:
        first_ph_err = (err_p or out_p or "rc=%d" % rc_p).strip()
        if is_invalid_field_err(first_ph_err):
            rc_p2, out_p2, err_p2 = run_cmd(
                ["nvidia-smi", "-i", str(gpu_info["index"]),
                 "--query-gpu=" + ph_core_fields,
                 "--format=csv,noheader,nounits"],
                timeout=20,
            )
            if rc_p2 == 0 and out_p2.strip():
                pcols = [c.strip() for c in out_p2.strip().splitlines()[0].split(",")]
                q_ok_p, _ru_p, _rco_p, rf_p, _q_err_p = query_remapped_rows_q(gpu_info["index"], target_did)
                pcols.append(rf_p if q_ok_p else "")
                ph_fallback_q = True
                rc_p, out_p, err_p = rc_p2, out_p2, err_p2
            else:
                rc_p, out_p, err_p = rc_p2, out_p2, err_p2
    if rc_p != 0 or not out_p.strip():
        report["post_health"] = {"ok": False, "error": (err_p or out_p or "rc=%d" % rc_p).strip()}
        report["errors"].append("post-test nvidia-smi health check failed")
    else:
        p_bdf = norm_bdf(pcols[0]) if len(pcols) >= 1 else ""
        p_ecc = pcols[2] if len(pcols) >= 3 else ""
        p_ud = pcols[3] if len(pcols) >= 4 else ""
        p_us = pcols[4] if len(pcols) >= 5 else ""
        p_rf = pcols[5] if len(pcols) >= 6 else ""
        ph_errs = []
        if len(pcols) < 6:
            ph_errs.append("post-test nvidia-smi returned %d columns (expected 6)" % len(pcols))
        if p_bdf != target_bdf:
            ph_errs.append("post-test nvidia-smi BDF mismatch (%s != %s)" % (p_bdf, target_bdf))
        p_ecc_l = p_ecc.strip().lower()
        p_ecc_na_ok = bool(is_cmp_did(target_did) and is_na_telemetry(p_ecc))
        if p_ecc_l not in ("enabled", "disabled") and not p_ecc_na_ok:
            ph_errs.append("post-test ecc.mode.current=%r invalid (expected Enabled or Disabled)" % p_ecc)
        ud_i = parse_uint_str(p_ud)
        us_i = parse_uint_str(p_us)
        if is_negative_int_str(p_ud) or (ud_i is not None and ud_i != 0):
            ph_errs.append("post-test ecc_uncorr_dram=%r != 0" % p_ud)
        if is_negative_int_str(p_us) or (us_i is not None and us_i != 0):
            ph_errs.append("post-test ecc_uncorr_sram=%r != 0" % p_us)
        if p_ecc_l == "enabled":
            if ud_i is None:
                ph_errs.append("post-test ecc_uncorr_dram=%r unreadable while ECC Enabled" % p_ud)
            if us_i is None:
                ph_errs.append("post-test ecc_uncorr_sram=%r unreadable while ECC Enabled" % p_us)
            if not is_healthy_remapped_fail(p_rf, target_did):
                ph_errs.append("post-test remapped_rows.failure=%r" % p_rf)
        elif p_rf and str(p_rf).strip().lower() in ("yes", "1", "true"):
            ph_errs.append("post-test remapped_rows.failure=%r" % p_rf)
        if "ecc" in groups_arg and report.get("ecc"):
            exp_ecc_m = str(report["ecc"].get("ecc_post_current") or "").strip().lower()
            if (exp_ecc_m in ("enabled", "disabled") or (is_cmp_did(target_did) and is_na_telemetry(exp_ecc_m))) and p_ecc_l != exp_ecc_m:
                ph_errs.append("post-test ecc.mode.current=%r != sweep mode %r" % (p_ecc, exp_ecc_m))
        report["post_health"] = {
            "ok": (len(ph_errs) == 0),
            "bdf": p_bdf,
            "temp_post_c": int(pcols[1]) if len(pcols) > 1 and pcols[1].isdigit() else None,
            "ecc_current": p_ecc,
            "ecc_uncorr_dram_post": p_ud,
            "ecc_uncorr_sram_post": p_us,
            "remapped_fail_post": p_rf,
            "query_fallback": "nvidia-smi -q" if ph_fallback_q else "",
            "error": "; ".join(ph_errs),
        }
        for pe in ph_errs:
            report["errors"].append(pe)

    nvdec_pass = ("nvdec" not in groups_arg) or bool(report["nvdec"] and report["nvdec"]["ok"])
    nvjpg_pass = ("nvjpg_ofa" not in groups_arg) or bool(report["nvjpg"] and report["nvjpg"]["ok"])
    ofa_pass = ("nvjpg_ofa" not in groups_arg) or skip_ofa or bool(report["ofa"] and report["ofa"]["ok"])
    ecc_pass = ("ecc" not in groups_arg) or bool(report["ecc"] and report["ecc"]["ok"])
    report["ok"] = bool(
        report["dmesg_ok"]
        and report["new_xid_count"] == 0
        and report["post_health"]
        and report["post_health"].get("ok")
        and nvdec_pass
        and nvjpg_pass
        and ofa_pass
        and ecc_pass
        and len(report["errors"]) == 0
    )
finally:
    try:
        cu.cuDevicePrimaryCtxRelease_v2(cu_dev.value)
    except Exception:
        pass
    shutil.rmtree(tmpdir, ignore_errors=True)

emit_and_exit()
'''


# ------------------------------------------------------------------ guarded bench temp-driver shell wrapper

TEMP_DRIVER_WRAPPER_SH = r'''#!/bin/bash
set -uo pipefail

BDF="$1"
DRV_DIR="$2"
TEST_GROUPS="$3"
STREAMS="$4"
DUR="$5"
SKIP_OFA="$6"
ECC_GIB="$7"
ECC_PATS="$8"
ALLOW_ECC_DIS="$9"
CODECS="${10}"
B64_JPG="${11}"
PROBE_B64="${12}"
DIE_STAGE_DIR="${13:-}"
DIE_REF_SHA256="${14:-}"
DIE_EXPECT_ID="${15:-}"
DIE_PY="${16:-python3}"
DIE_TOOL_SHAS="${17:-}"

SYSFS_PCI="${CIMP_MEDIA_SYSFS_PCI:-/sys/bus/pci}"
PROC_MODULES="${CIMP_MEDIA_PROC_MODULES:-/proc/modules}"
PROC_CMDLINE="${CIMP_MEDIA_PROC_CMDLINE:-${CIMP_PROC_CMDLINE:-/proc/cmdline}}"
LOCK_FILE="${VFI_PICO_LOCK:-/run/lock/vfi-pico.lock}"
DIE_CLEANUP="${CIMP_MEDIA_DIE_STAGE_CLEANUP:-0}"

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
SLEEP_PID=""
OUTER_PRE_OK="false"
OUTER_PRE_FILE="$(mktemp /tmp/cimp-media-prexid.XXXXXX)"
chmod 600 "$OUTER_PRE_FILE" 2>/dev/null || true
LIVE_DIE_VERIFIED="false"
LIVE_DIE_SHA=""
REF_SNAP_SHA=""

emit_probe_err() {
  python3 -c 'import json,sys; print("__CIMP_MEDIA_PROBE_JSON__:" + json.dumps({"ok":False,"driver_not_loaded":True,"errors":[sys.argv[1]]}))' "$1" 2>/dev/null \
    || printf '__CIMP_MEDIA_PROBE_JSON__:{"ok":false,"driver_not_loaded":true,"errors":["wrapper preflight failed"]}\n'
}

read_override_norm() {
  local fpath="$1"
  local raw=""
  if [ ! -r "$fpath" ]; then
    return 1
  fi
  raw="$(cat "$fpath" 2>/dev/null)" || return 1
  raw="${raw%$'\r'}"
  if [ "$raw" = "(null)" ]; then
    raw=""
  fi
  printf '%s' "$raw"
  return 0
}

on_signal() {
  local rc="$1"
  SIGNAL_RC="$rc"
  if [ -n "$SLEEP_PID" ]; then
    kill "$SLEEP_PID" 2>/dev/null || true
  fi
  if [ "$IN_CRITICAL" -eq 1 ]; then
    return 0
  fi
  exit "$rc"
}

restore_stub() {
  local exit_rc=$?
  if [ "$RESTORE_RAN" -eq 1 ]; then
    return
  fi
  RESTORE_RAN=1
  trap '' INT TERM
  set +e
  if [ "$SIGNAL_RC" -ne 0 ] && [ "$exit_rc" -eq 0 ]; then
    exit_rc="$SIGNAL_RC"
  fi
  if [ -n "$SLEEP_PID" ]; then
    kill "$SLEEP_PID" 2>/dev/null || true
    wait "$SLEEP_PID" 2>/dev/null || true
  fi
  local err=""
  if [ "$LOADED_TEMP" -eq 1 ]; then
    if [ -e "${SYSFS_PCI}/drivers/nvidia/${BDF}" ]; then
      echo "${BDF}" > "${SYSFS_PCI}/drivers/nvidia/unbind" 2>/dev/null || err="${err} unbind_nvidia_failed"
    fi
    # Unload modules loaded by this invocation in reverse order, plus any newly-loaded nvidia* module not in PRE_MODS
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
    else
      err="${err} proc_modules_unreadable"
    fi
    # Restore ONLY this BDF to its exact original driver binding
    if [ "$ORIG_DRIVER" = "pci-stub" ]; then
      modprobe pci-stub 2>/dev/null || true
      if [ ! -e "${SYSFS_PCI}/drivers/pci-stub/${BDF}" ]; then
        echo "pci-stub" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} override_stub_failed"
        echo "${BDF}" > "${SYSFS_PCI}/drivers_probe" 2>/dev/null || err="${err} probe_stub_failed"
      fi
    fi
    # Restore exact original driver_override (cleared if empty/(null), else exact string e.g. pci-stub)
    if [ "$HAS_OVERRIDE_FILE" -eq 1 ]; then
      if [ -z "$ORIG_OVERRIDE" ]; then
        echo "" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} restore_override_failed"
      else
        printf '%s\n' "$ORIG_OVERRIDE" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || err="${err} restore_override_failed"
      fi
    fi
    # Re-wake PCI runtime PM + memory decode after rmmod nvidia so BAR0 stays readable on unbound 0x20b5
    if [ "$SYSFS_PCI" = "/sys/bus/pci" ]; then
      echo on > "${SYSFS_PCI}/devices/${BDF}/power/control" 2>/dev/null || true
      if [ "$(cat "${SYSFS_PCI}/devices/${BDF}/enable" 2>/dev/null || echo 0)" = "0" ]; then
        echo 1 > "${SYSFS_PCI}/devices/${BDF}/enable" 2>/dev/null || true
      fi
      setpci -s "${BDF}" COMMAND=0x0006:0x0006 2>/dev/null || true
    fi
  fi
  local bound=""
  if [ -L "${SYSFS_PCI}/devices/${BDF}/driver" ]; then
    bound="$(basename "$(readlink "${SYSFS_PCI}/devices/${BDF}/driver")")"
  fi
  local cur_override=""
  local override_ok=1
  if [ "$HAS_OVERRIDE_FILE" -eq 1 ]; then
    if cur_override="$(read_override_norm "${SYSFS_PCI}/devices/${BDF}/driver_override")"; then
      if [ "$ORIG_OVERRIDE_READ" -ne 1 ] || [ "$cur_override" != "$ORIG_OVERRIDE" ]; then
        override_ok=0
        err="${err} override_mismatch"
      fi
    else
      override_ok=0
      err="${err} read_override_failed"
    fi
  fi
  local nv_left=0
  if [ ! -r "$PROC_MODULES" ]; then
    nv_left=1
    err="${err} proc_modules_unreadable"
  elif awk '{print $1}' "$PROC_MODULES" 2>/dev/null | grep -Eq '^nvidia($|_)'; then
    nv_left=1
  fi
  local restored="false"
  if [ "$bound" = "$ORIG_DRIVER" ] && [ "$override_ok" -eq 1 ] && [ "$nv_left" -eq 0 ] && [ -z "$err" ]; then
    restored="true"
  fi
  # Outer post-restore dmesg Xid diff covering driver load, test, unload, and stub restore (fail-closed if baseline unreadable)
  python3 - "$OUTER_PRE_FILE" "$OUTER_PRE_OK" "$restored" "$bound" "$cur_override" "$ORIG_OVERRIDE" "$nv_left" "${err# }" "$LIVE_DIE_VERIFIED" "$LIVE_DIE_SHA" "$REF_SNAP_SHA" << 'RPY' || printf '__CIMP_MEDIA_RESTORE_JSON__:{"bound_driver":"%s","driver_restored":%s,"error":"%s","live_die_id_sha256":"%s","live_die_verified":%s,"nvidia_still_loaded":%s,"outer_dmesg_ok":false,"outer_new_xid_count":null,"outer_new_xids":[],"ref_snapshot_sha256":"%s"}\n' "$bound" "$restored" "${err# }" "$LIVE_DIE_SHA" "$LIVE_DIE_VERIFIED" "$([ "$nv_left" -eq 1 ] && echo true || echo false)" "$REF_SNAP_SHA"
import json, subprocess, sys
(
    pre_file, pre_ok_s, restored_s, bound, cur_ov, exp_ov,
    nv_left_s, rerr, die_v_s, die_sha, ref_sha,
) = sys.argv[1:12]
pre_ok = (pre_ok_s == "true")
pre_lines = []
if pre_ok:
    try:
        with open(pre_file, encoding="utf-8") as fh:
            pre_lines = [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
    except OSError:
        pre_ok = False
def _read_x():
    for cmd in (["dmesg"], ["dmesg", "--time-format", "iso"]):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                return True, [ln.strip() for ln in p.stdout.splitlines() if "NVRM: Xid" in ln]
        except (OSError, subprocess.SubprocessError):
            pass
    return False, []
post_ok, post_lines = _read_x()
outer_ok = bool(pre_ok and post_ok)
if outer_ok:
    if len(post_lines) >= len(pre_lines) and post_lines[:len(pre_lines)] == pre_lines:
        new_x = post_lines[len(pre_lines):]
    else:
        max_ov = min(len(pre_lines), len(post_lines))
        new_x = None
        for k in range(max_ov, 0, -1):
            if pre_lines[-k:] == post_lines[:k]:
                new_x = post_lines[k:]
                break
        if new_x is None:
            cnt = {}
            for ln in pre_lines:
                cnt[ln] = cnt.get(ln, 0) + 1
            new_x = []
            for ln in post_lines:
                if cnt.get(ln, 0) > 0:
                    cnt[ln] -= 1
                else:
                    new_x.append(ln)
else:
    new_x = []
obj = {
    "driver_restored": (restored_s == "true"),
    "bound_driver": bound,
    "driver_override": cur_ov,
    "expected_driver_override": exp_ov,
    "nvidia_still_loaded": (nv_left_s == "1"),
    "error": rerr,
    "outer_dmesg_ok": outer_ok,
    "outer_new_xid_count": len(new_x) if outer_ok else None,
    "outer_new_xids": new_x[:20],
    "live_die_verified": (die_v_s == "true"),
    "live_die_id_sha256": die_sha if (die_v_s == "true") else "",
    "ref_snapshot_sha256": ref_sha if (die_v_s == "true") else "",
}
print("__CIMP_MEDIA_RESTORE_JSON__:" + json.dumps(obj, sort_keys=True))
RPY
  rm -f "$OUTER_PRE_FILE" 2>/dev/null || true
  if [ "$DIE_CLEANUP" = "1" ] && [ -n "$DIE_STAGE_DIR" ]; then
    rm -rf "$DIE_STAGE_DIR" 2>/dev/null || true
  fi
  exit "$exit_rc"
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap restore_stub EXIT

# 1. Hard gate: Pico lock must be free and held continuously across preflight, die check, driver load, test, and restore
mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  emit_probe_err "REFUSED: /run/lock/vfi-pico.lock is busy"
  exit 1
fi

# 2. Hard gate: read /proc/modules FIRST with explicit error checking; refuse if unreadable or ANY nvidia* already loaded
if [ ! -r "$PROC_MODULES" ] || ! PRE_MODS="$(cat "$PROC_MODULES" 2>/dev/null)"; then
  emit_probe_err "REFUSED: ${PROC_MODULES} is unreadable; cannot confirm no nvidia modules are loaded"
  exit 1
fi
if printf '%s\n' "$PRE_MODS" | awk '{print $1}' | grep -Eq '^nvidia($|_)'; then
  emit_probe_err "REFUSED: nvidia kernel module already loaded on host; refusing temp-driver swap to protect other GPUs"
  exit 1
fi

# 3. Record exact starting driver binding and exact driver_override BEFORE mutating anything
if [ ! -d "${SYSFS_PCI}/devices/${BDF}" ]; then
  emit_probe_err "REFUSED: PCI device not found: ${BDF}"
  exit 1
fi
if [ -L "${SYSFS_PCI}/devices/${BDF}/driver" ]; then
  ORIG_DRIVER="$(basename "$(readlink "${SYSFS_PCI}/devices/${BDF}/driver")")"
fi
if [ "$ORIG_DRIVER" != "pci-stub" ] && [ -n "$ORIG_DRIVER" ]; then
  emit_probe_err "REFUSED: unexpected starting driver ${ORIG_DRIVER} (expected pci-stub or unbound)"
  exit 1
fi
if [ -e "${SYSFS_PCI}/devices/${BDF}/driver_override" ]; then
  HAS_OVERRIDE_FILE=1
  if ORIG_OVERRIDE="$(read_override_norm "${SYSFS_PCI}/devices/${BDF}/driver_override")"; then
    ORIG_OVERRIDE_READ=1
  else
    emit_probe_err "REFUSED: ${SYSFS_PCI}/devices/${BDF}/driver_override is unreadable"
    exit 1
  fi
fi

# 3b. Hard gate (BEFORE any sysfs mutation or taint stamp): check kernel /proc/cmdline module_blacklist=
CMDLINE_OUT="$(python3 - "${PROC_CMDLINE}" << 'CPY'
import sys
p = sys.argv[1]
try:
    raw = open(p, encoding="utf-8", errors="replace").read()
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
blocked = [m for m in ("nvidia", "nvidia_uvm") if m in bl]
if blocked:
    print(
        "REFUSED: kernel command line module_blacklist= blocks %s "
        "(the kernel refuses modprobe, modprobe --ignore-install, and insmod with Operation not permitted until reboot). "
        "Boot an entry that uses modprobe.blacklist= instead (for same-boot testing), or boot the normal NVIDIA driver entry."
        % ", ".join(blocked)
    )
    sys.exit(1)
print("CMDLINE_OK")
sys.exit(0)
CPY
)"
CMDLINE_RC=$?
if [ "$CMDLINE_RC" -ne 0 ] || [ "$CMDLINE_OUT" != "CMDLINE_OK" ]; then
  emit_probe_err "${CMDLINE_OUT:-REFUSED: kernel cmdline module_blacklist= preflight failed rc=${CMDLINE_RC}}"
  exit 1
fi

# 4. Hard gate (FAIL-CLOSED): verify GA100 DID, cold state (DSOV==1 EN_SW==0, or proven permanent RIR unlock on 10 GB 0x20f1), non-recovery BAR1
ORIG_VEN="$(cat "${SYSFS_PCI}/devices/${BDF}/vendor" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
ORIG_DID="$(cat "${SYSFS_PCI}/devices/${BDF}/device" 2>/dev/null | tr '[:upper:]' '[:lower:]')"

PRE_OUT="$(python3 - "${BDF}" "${ORIG_VEN}" "${ORIG_DID}" "${SYSFS_PCI}" << 'PY'
import fcntl, mmap, os, re, stat, struct, subprocess, sys, time
bdf, ven, did, sysfs_pci = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
if ven != "0x10de" or did not in ("0x20c2", "0x20b5", "0x20f1", "0x20f5"):
    print("REFUSED: unsupported PCI device %s:%s at %s" % (ven, did, bdf))
    sys.exit(1)
dev_path = os.path.join(sysfs_pci, "devices", bdf)
if sysfs_pci == "/sys/bus/pci":
    try:
        with open(os.path.join(dev_path, "power/control"), "w", encoding="utf-8") as _wf:
            _wf.write("on\n")
    except OSError:
        pass
    try:
        _en_p = os.path.join(dev_path, "enable")
        if os.path.exists(_en_p) and open(_en_p, encoding="utf-8").read().strip() == "0":
            with open(_en_p, "w", encoding="utf-8") as _wf:
                _wf.write("1\n")
    except OSError:
        pass
    try:
        subprocess.run(["setpci", "-s", bdf, "COMMAND=0x0006:0x0006"],
                       capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
res0 = os.path.join(dev_path, "resource0")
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
        print("REFUSED: card is NOT in cold boot state (DSOV=0x%x EN_SW=0x%x; require DSOV=0x1 EN_SW=0x0)" % (dsov, en_sw))
        sys.exit(1)
    if did != "0x20f1":
        print("REFUSED: 8 GB card (%s) is NOT in cold boot state (DSOV=0x0 EN_SW=0x0; live glitch hold or unverified state, 8 GB cards strictly require DSOV=0x1 EN_SW=0x0); cold-cycle first" % did)
        sys.exit(1)
    want_did = int(did, 16)
    burn_lock_fd = None
    try:
        if sysfs_pci == "/sys/bus/pci":
            blp = os.environ.get("VFI_BURN_LOCK", "/run/lock/vfi-burn.lock")
            if os.path.dirname(blp):
                os.makedirs(os.path.dirname(blp), exist_ok=True)
            burn_lock_fd = os.open(blp, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            if not stat.S_ISREG(os.fstat(burn_lock_fd).st_mode):
                print("REFUSED: burn lock path is not a regular file (%s)" % blp)
                sys.exit(1)
            try:
                fcntl.flock(burn_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("REFUSED: %s is busy; cannot verify permanent RIR state" % blp)
                sys.exit(1)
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
    finally:
        if burn_lock_fd is not None:
            try:
                os.close(burn_lock_fd)
            except OSError:
                pass
if did == "0x20b5":
    try:
        p = subprocess.run(["lspci", "-vv", "-s", bdf], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        print("REFUSED: lspci failed on 0x20b5 (%s)" % e)
        sys.exit(1)
    if p.returncode != 0:
        print("REFUSED: lspci rc=%d on 0x20b5" % p.returncode)
        sys.exit(1)
    m = re.search(r"Region 1:.*\[size=([0-9.]+)([MGT])\]", p.stdout or "")
    bar1 = None
    if m:
        v, u = float(m.group(1)), m.group(2)
        bar1 = v / 1024.0 if u == "M" else (v * 1024.0 if u == "T" else v)
    if bar1 is None or bar1 < 120.0:
        print("REFUSED: 0x20b5 is in A100 recovery mode (BAR1=%s GiB); flash A100 VBIOS + cold cycle first" % bar1)
        sys.exit(1)
print(pre_tag)
sys.exit(0)
PY
)"
PRE_RC=$?
if [ "$PRE_RC" -ne 0 ] || { [ "$PRE_OUT" != "PRE_OK" ] && [ "$PRE_OUT" != "PRE_OK_RIR" ]; }; then
  emit_probe_err "${PRE_OUT:-REFUSED: cold-state preflight failed rc=${PRE_RC}}"
  exit 1
fi

# 4b. Continuous single-lock live vfi_snap.py die-ID verification (BEFORE unbinding/loading nvidia)
if [ -n "$DIE_STAGE_DIR" ]; then
  DIE_OUT="$(python3 - "$DIE_STAGE_DIR" "$BDF" "$DIE_REF_SHA256" "$DIE_EXPECT_ID" "$DIE_PY" "$DIE_TOOL_SHAS" << 'DPY'
import hashlib, json, os, re, subprocess, sys

stage_dir, bdf, want_ref_sha, want_die_id, die_py, tool_shas_raw = sys.argv[1:7]
want_ref_sha = (want_ref_sha or "").strip().lower()
want_die_id = (want_die_id or "").strip().lower()
if not re.fullmatch(r"[0-9a-f]{64}", want_ref_sha):
    print("REFUSED: missing or invalid expected ref_snapshot SHA-256")
    sys.exit(1)
if not re.fullmatch(r"[0-9a-f]{16}", want_die_id):
    print("REFUSED: missing or invalid expected die_id_sha256")
    sys.exit(1)

req_files = ("vfi_snap.py", "vfi_common.py", "cardlock.py", "ref_snapshot.json")
file_bytes = {}
for fname in req_files:
    fpath = os.path.join(stage_dir, fname)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        print("REFUSED: staged die-check dependency missing: %s" % fname)
        sys.exit(1)
    try:
        with open(fpath, "rb") as fh:
            file_bytes[fname] = fh.read()
    except OSError as e:
        print("REFUSED: cannot read staged %s (%s)" % (fname, e))
        sys.exit(1)

if tool_shas_raw:
    want_tools = {}
    for item in tool_shas_raw.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            want_tools[k.strip()] = v.strip().lower()
    for fname in ("vfi_snap.py", "vfi_common.py", "cardlock.py"):
        wsha = want_tools.get(fname, "")
        gsha = hashlib.sha256(file_bytes[fname]).hexdigest().lower()
        if not wsha or gsha != wsha:
            print("REFUSED: staged %s SHA-256 mismatch" % fname)
            sys.exit(1)

got_ref_sha = hashlib.sha256(file_bytes["ref_snapshot.json"]).hexdigest().lower()
if got_ref_sha != want_ref_sha:
    print("REFUSED: staged ref_snapshot.json SHA-256 mismatch (%s != %s)" % (got_ref_sha, want_ref_sha))
    sys.exit(1)

try:
    obj = json.loads(file_bytes["ref_snapshot.json"].decode("utf-8"))
except (UnicodeDecodeError, ValueError) as e:
    print("REFUSED: staged ref_snapshot.json invalid JSON (%s)" % e)
    sys.exit(1)
if not isinstance(obj, dict):
    print("REFUSED: staged ref_snapshot.json is not a JSON object")
    sys.exit(1)

def _word(v):
    return (int(v, 0) if isinstance(v, str) else int(v)) & 0xFFFFFFFF

ff = obj.get("ff_rows")
rows = obj.get("rows")
ff_words = rows_words = None
try:
    if ff is not None:
        if not isinstance(ff, dict):
            raise ValueError("ff_rows not dict")
        ff_words = [_word(ff[str(r)]) for r in range(8, 16)]
    if isinstance(rows, list) and len(rows) >= 16:
        rows_words = [_word(rows[r]) for r in range(8, 16)]
except (KeyError, TypeError, ValueError) as e:
    print("REFUSED: staged ref_snapshot.json missing fuse rows 8..15 (%s)" % e)
    sys.exit(1)
if ff_words is None:
    if rows_words is None or obj.get("rows_match") is not True:
        print("REFUSED: staged ref_snapshot.json lacks verified rows 8..15")
        sys.exit(1)
    words = rows_words
else:
    if rows_words is not None and rows_words != ff_words:
        print("REFUSED: staged ref_snapshot.json ff_rows/rows disagree on rows 8..15")
        sys.exit(1)
    words = ff_words
got_die_id = hashlib.sha256((",".join("%08x" % v for v in words)).encode("utf-8")).hexdigest()[:16]
if got_die_id != want_die_id:
    print("REFUSED: staged ref_snapshot.json die_id_sha256 mismatch (%s != %s)" % (got_die_id, want_die_id))
    sys.exit(1)

snap_out = os.path.join(stage_dir, "snaps")
os.makedirs(snap_out, mode=0o700, exist_ok=True)
cmd = [
    die_py or "python3", "-E", "-s",
    os.path.join(stage_dir, "vfi_snap.py"),
    "--bdf", bdf,
    "--die-id", os.path.join(stage_dir, "ref_snapshot.json"),
    "--outdir", snap_out,
    "--label", "media-die",
]
try:
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
except (OSError, subprocess.SubprocessError) as e:
    print("REFUSED: vfi_snap.py execution failed (%s)" % e)
    sys.exit(1)
if p.returncode != 0:
    detail = (p.stderr or p.stdout or "").strip().splitlines()
    tail = detail[-1][:160] if detail else ("rc=%d" % p.returncode)
    print("REFUSED: live bench die-ID check failed (rc=%d): %s" % (p.returncode, tail))
    sys.exit(1)
if "die ID (fuse rows 8-15): match" not in (p.stdout or ""):
    print("REFUSED: vfi_snap.py did not report die ID match")
    sys.exit(1)
print("DIE_OK")
sys.exit(0)
DPY
)"
  DIE_RC=$?
  if [ "$DIE_RC" -ne 0 ] || [ "$DIE_OUT" != "DIE_OK" ]; then
    emit_probe_err "${DIE_OUT:-REFUSED: live bench die-ID check failed rc=${DIE_RC}}"
    exit 1
  fi
  LIVE_DIE_VERIFIED="true"
  LIVE_DIE_SHA="$DIE_EXPECT_ID"
  REF_SNAP_SHA="$DIE_REF_SHA256"
fi

# 5. Capture outer dmesg Xid baseline BEFORE any sysfs/driver mutation (fail-closed if dmesg fails or unreadable)
DMESG_PRE_OUT="$(python3 - "$OUTER_PRE_FILE" << 'MPY'
import subprocess, sys
out_path = sys.argv[1]
ok = False
lines = []
for cmd in (["dmesg"], ["dmesg", "--time-format", "iso"]):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if p.returncode == 0:
            ok = True
            lines = [ln.strip() for ln in p.stdout.splitlines() if "NVRM: Xid" in ln]
            break
    except (OSError, subprocess.SubprocessError):
        pass
if not ok:
    print("REFUSED: outer dmesg baseline capture failed before driver load")
    sys.exit(1)
try:
    with open(out_path, "w", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(ln + "\n")
    with open(out_path, "r", encoding="utf-8") as fh:
        fh.read()
except OSError as e:
    print("REFUSED: outer dmesg baseline file unreadable (%s)" % e)
    sys.exit(1)
print("DMESG_PRE_OK")
sys.exit(0)
MPY
)"
DMESG_PRE_RC=$?
if [ "$DMESG_PRE_RC" -ne 0 ] || [ "$DMESG_PRE_OUT" != "DMESG_PRE_OK" ]; then
  emit_probe_err "${DMESG_PRE_OUT:-REFUSED: outer dmesg baseline capture failed}"
  exit 1
fi
OUTER_PRE_OK="true"

# 6. Verify driver modules exist and detect /bin/false or /bin/true install overrides BEFORE mutating sysfs or tainting
NV_IGNORE_INSTALL=0
UVM_IGNORE_INSTALL=0
if [ "$DRV_DIR" = "system" ]; then
  MOD_CHK_OUT="$(python3 - << 'MODPY'
import subprocess, sys
block_cmds = {"/bin/false", "/usr/bin/false", "false", "/bin/true", "/usr/bin/true", "true"}
flags = []
for mod in ("nvidia", "nvidia_uvm"):
    try:
        p = subprocess.run(["modprobe", "--show-depends", mod], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        print("REFUSED: modprobe --show-depends %s failed (%s)" % (mod, e))
        sys.exit(1)
    if p.returncode != 0:
        print("REFUSED: system %s kernel module not installed" % mod)
        sys.exit(1)
    lines = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    ign = "0"
    if lines and lines[-1].startswith("install "):
        cmd_s = lines[-1][len("install "):].strip()
        if cmd_s in block_cmds:
            try:
                p2 = subprocess.run(["modprobe", "--ignore-install", "--show-depends", mod], capture_output=True, text=True, timeout=5)
            except (OSError, subprocess.SubprocessError) as e:
                print("REFUSED: modprobe --ignore-install --show-depends %s failed (%s)" % (mod, e))
                sys.exit(1)
            lines2 = [ln.strip() for ln in (p2.stdout or "").splitlines() if ln.strip()]
            if p2.returncode != 0 or (lines2 and lines2[-1].startswith("install ")):
                print("REFUSED: system %s kernel module not installed (install %s override present)" % (mod, cmd_s))
                sys.exit(1)
            ign = "1"
    flags.append(ign)
print("MOD_OK %s %s" % (flags[0], flags[1]))
sys.exit(0)
MODPY
)"
  MOD_CHK_RC=$?
  if [ "$MOD_CHK_RC" -ne 0 ] || [[ "$MOD_CHK_OUT" != MOD_OK\ * ]]; then
    emit_probe_err "${MOD_CHK_OUT:-REFUSED: system nvidia/nvidia_uvm kernel module preflight failed}"
    exit 1
  fi
  read -r _ _nv_ign _uvm_ign <<< "$MOD_CHK_OUT"
  NV_IGNORE_INSTALL="${_nv_ign:-0}"
  UVM_IGNORE_INSTALL="${_uvm_ign:-0}"
else
  if [ ! -f "${DRV_DIR}/nvidia.ko" ] || [ ! -f "${DRV_DIR}/nvidia-uvm.ko" ]; then
    emit_probe_err "REFUSED: nvidia.ko / nvidia-uvm.ko missing in ${DRV_DIR}"
    exit 1
  fi
fi

# 7. Unbind ONLY this BDF and load temporary driver modules (signal-protected critical section)
IN_CRITICAL=1
if [ "$SIGNAL_RC" -ne 0 ]; then
  IN_CRITICAL=0
  exit "$SIGNAL_RC"
fi
LOADED_TEMP=1
if [ -e "${SYSFS_PCI}/drivers/pci-stub/${BDF}" ]; then
  echo "${BDF}" > "${SYSFS_PCI}/drivers/pci-stub/unbind" || {
    IN_CRITICAL=0
    emit_probe_err "failed to unbind pci-stub"
    exit 1
  }
fi
if [ "$SYSFS_PCI" = "/sys/bus/pci" ] || [ -n "${CIMP_TEMP_DRIVER_TAINT_FILE:-}" ]; then
  _TAINT_F="${CIMP_TEMP_DRIVER_TAINT_FILE:-/run/cimp-temp-driver-tainted.boot_id}"
  _CUR_BID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
  [ -n "$_CUR_BID" ] && [ ! -L "$_TAINT_F" ] && printf '%s\n' "$_CUR_BID" > "$_TAINT_F" 2>/dev/null || true
fi
modprobe ecc 2>/dev/null || true
if [ "$DRV_DIR" = "system" ]; then
  LOADED_MODS+=("nvidia")
  if [ "$NV_IGNORE_INSTALL" = "1" ]; then
    modprobe --ignore-install nvidia || {
      IN_CRITICAL=0
      emit_probe_err "modprobe --ignore-install nvidia failed"
      exit 1
    }
  else
    modprobe nvidia || {
      IN_CRITICAL=0
      emit_probe_err "modprobe nvidia failed"
      exit 1
    }
  fi
  LOADED_MODS+=("nvidia_uvm")
  if [ "$UVM_IGNORE_INSTALL" = "1" ]; then
    modprobe --ignore-install nvidia_uvm || {
      IN_CRITICAL=0
      emit_probe_err "modprobe --ignore-install nvidia_uvm failed"
      exit 1
    }
  else
    modprobe nvidia_uvm || {
      IN_CRITICAL=0
      emit_probe_err "modprobe nvidia_uvm failed"
      exit 1
    }
  fi
else
  LOADED_MODS+=("nvidia")
  if [ "$ORIG_DID" = "0x20c2" ]; then
    insmod "${DRV_DIR}/nvidia.ko" \
      NVreg_RegistryDwords="RmForceEnableGen2=1;CmpFbGeometry=1" \
      NVreg_RegistryDwordsPerDevice="pci=${BDF};RMPcieLinkSpeed=0x5" || {
      IN_CRITICAL=0
      emit_probe_err "insmod nvidia.ko (CMP) failed"
      exit 1
    }
  else
    insmod "${DRV_DIR}/nvidia.ko" || {
      IN_CRITICAL=0
      emit_probe_err "insmod nvidia.ko failed"
      exit 1
    }
  fi
  LOADED_MODS+=("nvidia_uvm")
  insmod "${DRV_DIR}/nvidia-uvm.ko" || {
    IN_CRITICAL=0
    emit_probe_err "insmod nvidia-uvm.ko failed"
    exit 1
  }
fi
IN_CRITICAL=0
if [ "$SIGNAL_RC" -ne 0 ]; then
  exit "$SIGNAL_RC"
fi
sleep 2 &
SLEEP_PID=$!
wait "$SLEEP_PID" || exit $?
SLEEP_PID=""
if [ "$SIGNAL_RC" -ne 0 ]; then
  exit "$SIGNAL_RC"
fi
if [ ! -e "${SYSFS_PCI}/drivers/nvidia/${BDF}" ]; then
  IN_CRITICAL=1
  echo "nvidia" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || true
  echo "${BDF}" > "${SYSFS_PCI}/drivers_probe" 2>/dev/null || true
  echo "" > "${SYSFS_PCI}/devices/${BDF}/driver_override" 2>/dev/null || true
  IN_CRITICAL=0
  if [ "$SIGNAL_RC" -ne 0 ]; then
    exit "$SIGNAL_RC"
  fi
fi
[ -e /dev/nvidia0 ] || /sbin/ub-device-create 2>/dev/null || true

# 8. Run userspace media + ECC probe against the exact BDF (using TEST_GROUPS, never bash $GROUPS!)
PROBE_PY="$(python3 -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$PROBE_B64")"
python3 -c "$PROBE_PY" "$TEST_GROUPS" "$BDF" "$STREAMS" "$DUR" "$SKIP_OFA" "$ECC_GIB" "$ECC_PATS" "$ALLOW_ECC_DIS" "$CODECS" "$B64_JPG"
'''


# ------------------------------------------------------------------ strict fail-closed evaluator

def _is_real_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))


def _is_na_telemetry(val) -> bool:
    return str(val or "").strip().lower() in ("n/a", "[n/a]", "not supported", "[not supported]")


def _is_cmp_did(did: str) -> bool:
    return str(did or "").strip().lower() in CMP_FIRMWARE_DIDS


def _is_healthy_remapped_fail(val, pci_did: str = "") -> bool:
    s = str(val or "").strip().lower()
    if s in ("no", "0"):
        return True
    if _is_cmp_did(pci_did) and _is_na_telemetry(val):
        return True
    return False


def _parse_uint_str(val) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    s = str(val).strip()
    if re.fullmatch(r"[0-9]+", s):
        return int(s)
    return None


def _is_negative_int_str(val) -> bool:
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, int):
        return val < 0
    return bool(re.fullmatch(r"-[0-9]+", str(val).strip()))


def ofa_signed_displacement_error(shift, median) -> float:
    """Return Euclidean error in pixels strictly against the expected signed (dx, dy) displacement."""
    if not (
        isinstance(shift, (list, tuple)) and len(shift) == 2
        and isinstance(median, (list, tuple)) and len(median) == 2
    ):
        return float("nan")
    sx, sy = shift
    mx, my = median
    if not all(_is_finite_num(v) for v in (sx, sy, mx, my)):
        return float("nan")
    return round(math.hypot(float(mx) - float(sx), float(my) - float(sy)), 4)


def evaluate_media_test_report(
    data: dict,
    groups: list[str] | tuple[str, ...] | str = DEFAULT_MEDIA_GROUPS,
    *,
    require_ofa: bool = True,
    allow_ecc_disabled: bool = False,
    expect_bdf: str = "",
    expect_min_nvdec: int = 1,
    required_codecs: list[str] | tuple[str, ...] | None = None,
    expect_ecc_gib: int = 0,
    expect_ecc_patterns: int = 0,
    temp_driver_used: bool = False,
) -> tuple[bool, list[str]]:
    """Fail-closed evaluation of a media/ECC functional test probe JSON report."""
    errs: list[str] = []
    try:
        want_groups = parse_groups(groups)
    except ValueError as e:
        return False, [str(e)]

    want_codecs = parse_codecs(required_codecs) if required_codecs is not None else list(DEFAULT_NVDEC_CODECS)

    if not isinstance(data, dict):
        return False, ["media test report is not a JSON object"]

    if data.get("driver_not_loaded"):
        errs.append("nvidia driver is not loaded on target host (driver_not_loaded)")

    top_errs = data.get("errors")
    if isinstance(top_errs, list):
        for e in top_errs:
            s = str(e).strip()
            if s and s not in errs:
                errs.append(s)

    if temp_driver_used:
        if data.get("driver_restored") is not True:
            errs.append(
                "temporary driver restore check failed (driver_restored=%r; bound_driver=%r; nvidia_still_loaded=%r)"
                % (data.get("driver_restored"), data.get("bound_driver"), data.get("nvidia_still_loaded"))
            )
        if data.get("outer_dmesg_ok") is not True:
            errs.append("outer_dmesg_ok is not True across temp-driver load/restore")
        onx = data.get("outer_new_xid_count")
        if not _is_real_int(onx) or onx != 0:
            errs.append("outer_new_xid_count=%r != 0 across temp-driver load/restore" % (onx,))

    if data.get("driver_not_loaded"):
        return False, errs

    if data.get("ok") is not True:
        errs.append("report top-level ok=%r is not True" % (data.get("ok"),))

    gpu = data.get("gpu")
    if not isinstance(gpu, dict) or not gpu:
        errs.append("missing gpu metadata in media test report")
        return False, errs

    got_did = str(gpu.get("pci_device_id") or "").strip().lower()
    if got_did not in ALLOWED_GA100_DIDS:
        errs.append("pci_device_id=%r is not a supported GA100 device (%s)" % (got_did, ", ".join(ALLOWED_GA100_DIDS)))

    got_bdf = str(gpu.get("bdf") or "").strip().lower()
    got_cu_bdf = str(gpu.get("cuda_bdf") or "").strip().lower()
    if not got_bdf:
        errs.append("missing gpu.bdf")
    if not got_cu_bdf:
        errs.append("missing gpu.cuda_bdf (CUDA PCI Bus ID verification required)")
    elif got_bdf and got_cu_bdf != got_bdf:
        errs.append("CUDA PCI Bus ID %s != nvidia-smi BDF %s" % (got_cu_bdf, got_bdf))
    if expect_bdf:
        want_bdf = ca.normalize_bdf(expect_bdf)
        if got_bdf != want_bdf:
            errs.append("gpu.bdf=%s != expected %s" % (got_bdf, want_bdf))

    if data.get("dmesg_ok") is not True:
        errs.append("dmesg_ok is not True (cannot confirm zero NVRM Xids)")
    nx = data.get("new_xid_count")
    if not _is_real_int(nx) or nx != 0:
        errs.append("new_xid_count=%r != 0" % (nx,))

    ph = data.get("post_health")
    ph_ecc = ""
    if not isinstance(ph, dict) or ph.get("ok") is not True:
        errs.append("post-test GPU health check failed (%s)" % ((ph or {}).get("error") if isinstance(ph, dict) else "missing"))
    else:
        ph_bdf = str(ph.get("bdf") or "").strip().lower()
        if not ph_bdf or (got_bdf and ph_bdf != got_bdf):
            errs.append("post_health.bdf=%r != gpu.bdf=%r" % (ph_bdf, got_bdf))
        ph_ecc = str(ph.get("ecc_current") or "").strip().lower()
        ph_ecc_na_ok = bool(_is_cmp_did(got_did) and _is_na_telemetry(ph.get("ecc_current")))
        if ph_ecc not in ("enabled", "disabled") and not ph_ecc_na_ok:
            errs.append("post_health.ecc_current=%r invalid (expected Enabled or Disabled)" % (ph.get("ecc_current"),))
        ud_raw = ph.get("ecc_uncorr_dram_post") if "ecc_uncorr_dram_post" in ph else ph.get("ecc_uncorr_dram")
        us_raw = ph.get("ecc_uncorr_sram_post") if "ecc_uncorr_sram_post" in ph else ph.get("ecc_uncorr_sram")
        rf_raw = ph.get("remapped_fail_post") if "remapped_fail_post" in ph else ph.get("remapped_fail")
        ud_i = _parse_uint_str(ud_raw)
        us_i = _parse_uint_str(us_raw)
        if _is_negative_int_str(ud_raw) or (ud_i is not None and ud_i != 0):
            errs.append("post_health.ecc_uncorr_dram_post=%r != 0" % (ud_raw,))
        if _is_negative_int_str(us_raw) or (us_i is not None and us_i != 0):
            errs.append("post_health.ecc_uncorr_sram_post=%r != 0" % (us_raw,))
        if ph_ecc == "enabled":
            if ud_i is None:
                errs.append("post_health.ecc_uncorr_dram_post=%r unreadable while ECC Enabled" % (ud_raw,))
            if us_i is None:
                errs.append("post_health.ecc_uncorr_sram_post=%r unreadable while ECC Enabled" % (us_raw,))
            if not _is_healthy_remapped_fail(rf_raw, got_did):
                errs.append(
                    "post_health.remapped_fail_post=%r (expected %s)"
                    % (rf_raw, "No/0 or N/A on CMP" if _is_cmp_did(got_did) else "No/0")
                )
        elif str(rf_raw or "").strip().lower() in ("yes", "1", "true"):
            errs.append("post_health.remapped_fail_post=%r" % (rf_raw,))

    if "nvdec" in want_groups:
        nv = data.get("nvdec")
        min_eng = max(1, int(expect_min_nvdec))
        if not isinstance(nv, dict):
            errs.append("nvdec test section missing")
        else:
            if nv.get("cuvid_loaded") is not True:
                errs.append("nvdec: libnvcuvid not loaded")
            if nv.get("h264_supported") is not True:
                errs.append("nvdec: H264 hardware decode not supported by cuvidGetDecoderCaps")
            n_eng = nv.get("num_nvdecs")
            if not _is_real_int(n_eng) or n_eng < min_eng:
                errs.append("nvdec: num_nvdecs=%r < required %d" % (n_eng, min_eng))
            decs = nv.get("decodes")
            ok_codecs: set[str] = set()
            if not isinstance(decs, list) or len(decs) < 1:
                errs.append("nvdec: no decoded video streams recorded")
            else:
                for d in decs:
                    if not isinstance(d, dict):
                        errs.append("nvdec: malformed decode entry")
                        continue
                    codec = str(d.get("codec") or "?").strip().lower()
                    fe = d.get("frames_expected")
                    fd = d.get("frames_decoded")
                    if d.get("bit_exact") is not True or not _is_real_int(fe) or not _is_real_int(fd) or fe <= 0 or fd != fe:
                        errs.append("nvdec: %s decode failed (bit_exact=%r, frames=%r/%r)" % (codec, d.get("bit_exact"), fd, fe))
                    else:
                        ok_codecs.add(codec)
                for req_c in want_codecs:
                    if req_c not in ok_codecs:
                        errs.append("nvdec: required codec %s missing or did not pass bit-exact decode" % req_c)
            conc = nv.get("concurrent")
            if not isinstance(conc, dict) or conc.get("ok") is not True:
                errs.append("nvdec: concurrent multi-stream decode failed")
            else:
                ct, cp_n, cfr = conc.get("total"), conc.get("passed"), conc.get("frames_decoded")
                if not _is_real_int(ct) or not _is_real_int(cp_n) or ct < min_eng or cp_n != ct:
                    errs.append("nvdec: concurrent passed=%r total=%r (require >= %d)" % (cp_n, ct, min_eng))
                if not _is_real_int(cfr) or cfr <= 0:
                    errs.append("nvdec: concurrent frames_decoded=%r must be > 0" % (cfr,))
            if nv.get("ok") is not True:
                errs.append("nvdec: overall nvdec.ok is not True")

    if "nvjpg_ofa" in want_groups:
        jp = data.get("nvjpg")
        if not isinstance(jp, dict):
            errs.append("nvjpg test section missing")
        else:
            if jp.get("lib_loaded") is not True:
                errs.append("nvjpg: libnvjpeg not loaded")
            if jp.get("hw_backend_ok") is not True:
                errs.append("nvjpg: NVJPEG_BACKEND_HARDWARE unavailable (rc=%r)" % (jp.get("hw_backend_rc"),))
            cases = jp.get("cases")
            if not isinstance(cases, list) or len(cases) < 1:
                errs.append("nvjpg: no JPEG decode cases recorded")
            else:
                for c in cases:
                    if not isinstance(c, dict):
                        errs.append("nvjpg: malformed case entry")
                        continue
                    cname = str(c.get("name") or "?")
                    md = c.get("max_diff")
                    mae = c.get("mae")
                    w0, h0, it = c.get("width"), c.get("height"), c.get("iters")
                    if (
                        c.get("ok") is not True
                        or c.get("non_flat") is not True
                        or not _is_real_int(w0) or w0 <= 0
                        or not _is_real_int(h0) or h0 <= 0
                        or not _is_real_int(it) or it <= 0
                        or not _is_real_int(md) or md > 2
                        or not _is_finite_num(mae) or float(mae) >= 0.5
                    ):
                        errs.append("nvjpg: %s failed (ok=%r %rx%r iters=%r max_diff=%r mae=%r non_flat=%r)" % (
                            cname, c.get("ok"), w0, h0, it, md, mae, c.get("non_flat")
                        ))
            if jp.get("ok") is not True:
                errs.append("nvjpg: overall nvjpg.ok is not True")

        if require_ofa:
            of = data.get("ofa")
            if not isinstance(of, dict):
                errs.append("ofa test section missing (pass --skip-ofa only if OFA is intentionally excluded)")
            elif of.get("skipped") is True:
                errs.append("ofa was skipped while require_ofa=True")
            else:
                if of.get("lib_loaded") is not True:
                    errs.append("ofa: libnvidia-opticalflow.so.1 not loaded")
                ocases = of.get("cases")
                if not isinstance(ocases, list) or len(ocases) < 1:
                    errs.append("ofa: no optical-flow shift cases recorded")
                else:
                    for c in ocases:
                        if not isinstance(c, dict):
                            errs.append("ofa: malformed case entry")
                            continue
                        epx = c.get("err_px")
                        sh = c.get("shift")
                        med = c.get("median")
                        signed_err = ofa_signed_displacement_error(sh, med)
                        if (
                            c.get("ok") is not True
                            or not _is_finite_num(epx)
                            or float(epx) > 1.0
                            or not _is_finite_num(signed_err)
                            or signed_err > 1.0
                        ):
                            errs.append(
                                "ofa: shift %r failed (ok=%r median=%r err_px=%r signed_err=%r)"
                                % (sh, c.get("ok"), med, epx, signed_err)
                            )
                if of.get("ok") is not True:
                    errs.append("ofa: overall ofa.ok is not True")

    if "ecc" in want_groups:
        ec = data.get("ecc")
        if not isinstance(ec, dict):
            errs.append("ecc test section missing")
        else:
            if ec.get("ecc_pre_ok") is not True or ec.get("ecc_post_ok") is not True:
                errs.append("ecc: pre/post ECC telemetry incomplete (pre=%r post=%r)" % (ec.get("ecc_pre_ok"), ec.get("ecc_post_ok")))
            pre_d = ec.get("pre") if isinstance(ec.get("pre"), dict) else {}
            post_d = ec.get("post") if isinstance(ec.get("post"), dict) else {}
            pre_mode = str(pre_d.get("ecc_current") or "").strip().lower()
            post_mode = str(post_d.get("ecc_current") or "").strip().lower()
            top_pre_mode = str(ec.get("ecc_current") or "").strip().lower()
            top_post_mode = str(ec.get("ecc_post_current") or "").strip().lower()
            if top_pre_mode and pre_mode and top_pre_mode != pre_mode:
                errs.append("ecc: ecc_current (%r) disagrees with pre.ecc_current (%r)" % (ec.get("ecc_current"), pre_d.get("ecc_current")))
            if top_post_mode and post_mode and top_post_mode != post_mode:
                errs.append("ecc: ecc_post_current (%r) disagrees with post.ecc_current (%r)" % (ec.get("ecc_post_current"), post_d.get("ecc_current")))
            pre_cmp_na = bool(_is_cmp_did(got_did) and _is_na_telemetry(pre_d.get("ecc_current")))
            post_cmp_na = bool(_is_cmp_did(got_did) and _is_na_telemetry(post_d.get("ecc_current")))
            if pre_mode == "enabled" and post_mode == "enabled":
                exp_final_ecc = "enabled"
                b0_ecc = ec.get("bar0_hw_ecc")
                if isinstance(b0_ecc, dict) and b0_ecc.get("sampled") is True:
                    fbpa_live = b0_ecc.get("fbpa_live_count")
                    fbpa_en_cnt = b0_ecc.get("fbpa_enabled_count")
                    fbpa_dis_u = b0_ecc.get("fbpa_disabled_units")
                    fbpa_counts_ok = True
                    if fbpa_live is not None:
                        if isinstance(fbpa_live, bool) or not isinstance(fbpa_live, int) or fbpa_live < 1:
                            fbpa_counts_ok = False
                    if fbpa_en_cnt is not None:
                        if isinstance(fbpa_en_cnt, bool) or not isinstance(fbpa_en_cnt, int) or (fbpa_live is not None and fbpa_en_cnt != fbpa_live):
                            fbpa_counts_ok = False
                    if fbpa_dis_u is not None:
                        if not isinstance(fbpa_dis_u, list) or len(fbpa_dis_u) > 0:
                            fbpa_counts_ok = False
                    if (
                        b0_ecc.get("ecc_dram_enabled") is not True
                        or b0_ecc.get("fbpa_master_en") is not True
                        or b0_ecc.get("hw_ecc_active") is not True
                        or not fbpa_counts_ok
                    ):
                        errs.append(
                            "ecc: BAR0 HW ECC mismatch while NVML reports Enabled (FEATURE_READOUT=%r DRAM=%r, FBPA_ECC_CTRL=%r MASTER_EN=%r, live=%r/%r)"
                            % (
                                b0_ecc.get("feature_readout"),
                                b0_ecc.get("ecc_dram_enabled"),
                                b0_ecc.get("fbpa_ecc_ctrl"),
                                b0_ecc.get("fbpa_master_en"),
                                fbpa_en_cnt,
                                fbpa_live,
                            )
                        )
                elif _is_cmp_did(got_did):
                    b0_why = (b0_ecc.get("reason") if isinstance(b0_ecc, dict) else "bar0_hw_ecc_missing") or "unsampled"
                    errs.append(
                        "ecc: BAR0 HW ECC verification required on CMP %s while NVML reports Enabled (%s)"
                        % (got_did, b0_why)
                    )
            elif allow_ecc_disabled and (
                (pre_mode == "disabled" and post_mode == "disabled")
                or (pre_cmp_na and post_cmp_na and pre_mode == post_mode)
            ):
                exp_final_ecc = post_mode
            else:
                exp_final_ecc = ""
                errs.append(
                    "ecc: invalid ECC mode pre=%r post=%r (expected %s)"
                    % (
                        pre_mode or "missing",
                        post_mode or "missing",
                        "enabled/enabled or disabled/disabled" + (" (or N/A on CMP)" if _is_cmp_did(got_did) else "")
                        if allow_ecc_disabled else "enabled/enabled",
                    )
                )
            if exp_final_ecc and isinstance(ph, dict) and ph_ecc != exp_final_ecc:
                errs.append(
                    "ecc: post_health.ecc_current=%r != expected sweep mode %r"
                    % (ph.get("ecc_current"), exp_final_ecc)
                )
            sw = ec.get("sweep")
            if not isinstance(sw, dict):
                errs.append("ecc: HBM2e memory sweep missing")
            else:
                gb = sw.get("gib_per_pattern")
                ps = sw.get("patterns")
                tot = sw.get("total_gib")
                dt = sw.get("elapsed_s")
                bw = sw.get("bandwidth_gibs")
                vs = sw.get("verify_slices")
                vm = sw.get("verify_mismatches")
                if not _is_real_int(gb) or gb <= 0:
                    errs.append("ecc: sweep.gib_per_pattern=%r invalid" % (gb,))
                elif expect_ecc_gib > 0 and gb != expect_ecc_gib:
                    errs.append("ecc: sweep.gib_per_pattern=%d != requested %d" % (gb, expect_ecc_gib))
                if not _is_real_int(ps) or ps <= 0:
                    errs.append("ecc: sweep.patterns=%r invalid" % (ps,))
                elif expect_ecc_patterns > 0 and ps != expect_ecc_patterns:
                    errs.append("ecc: sweep.patterns=%d != requested %d" % (ps, expect_ecc_patterns))
                if not _is_real_int(tot) or tot <= 0:
                    errs.append("ecc: sweep.total_gib=%r invalid" % (tot,))
                elif _is_real_int(gb) and _is_real_int(ps) and tot != gb * ps:
                    errs.append("ecc: sweep.total_gib=%d != %d * %d" % (tot, gb, ps))
                if not _is_finite_num(dt) or float(dt) <= 0:
                    errs.append("ecc: sweep.elapsed_s=%r invalid" % (dt,))
                if not _is_finite_num(bw) or float(bw) <= 0:
                    errs.append("ecc: sweep.bandwidth_gibs=%r invalid" % (bw,))
                min_slices = (ps * 3) if (_is_real_int(ps) and ps > 0) else 3
                if not _is_real_int(vs) or vs < min_slices:
                    errs.append("ecc: sweep.verify_slices=%r < required %d" % (vs, min_slices))
                if not _is_real_int(vm) or vm != 0:
                    errs.append("ecc: sweep.verify_mismatches=%r != 0" % (vm,))
            if pre_mode == "enabled" and post_mode == "enabled":
                for k in ("uncorr_dram", "uncorr_sram"):
                    v1_raw, v2_raw = pre_d.get(k), post_d.get(k)
                    v1, v2 = _parse_uint_str(v1_raw), _parse_uint_str(v2_raw)
                    if v1 is None or v1 != 0:
                        errs.append("ecc: pre.%s=%r != 0" % (k, v1_raw))
                    if v2 is None or v2 != 0:
                        errs.append("ecc: post.%s=%r != 0" % (k, v2_raw))
                for k in ("corr_dram", "corr_sram"):
                    v1_raw, v2_raw = pre_d.get(k), post_d.get(k)
                    v1, v2 = _parse_uint_str(v1_raw), _parse_uint_str(v2_raw)
                    if v1 is None or v2 is None:
                        errs.append("ecc: counter %s unreadable (pre=%r post=%r)" % (k, v1_raw, v2_raw))
                    elif v2 > v1:
                        errs.append("ecc: %s increased during sweep (%d -> %d)" % (k, v1, v2))
                    elif v2 < v1:
                        errs.append("ecc: %s decreased during sweep (%d -> %d)" % (k, v1, v2))
            else:
                for k in ("uncorr_dram", "uncorr_sram"):
                    for side, sd in (("pre", pre_d), ("post", post_d)):
                        vr = sd.get(k)
                        vi = _parse_uint_str(vr)
                        if _is_negative_int_str(vr) or (vi is not None and vi != 0):
                            errs.append("ecc: %s.%s=%r != 0" % (side, k, vr))
            for k in ("uncorr_dram", "uncorr_sram", "corr_dram", "corr_sram", "remapped_uncorr", "remapped_corr"):
                v1 = _parse_uint_str(pre_d.get(k))
                v2 = _parse_uint_str(post_d.get(k))
                if v1 is not None and v2 is not None:
                    if v2 < v1:
                        errs.append("ecc: %s decreased during sweep (%d -> %d)" % (k, v1, v2))
                    elif k == "remapped_uncorr" and v2 > v1:
                        errs.append("ecc: %s increased during sweep (%d -> %d)" % (k, v1, v2))
            if not _is_healthy_remapped_fail(pre_d.get("remapped_fail"), got_did):
                errs.append(
                    "ecc: pre.remapped_fail=%r (expected %s)"
                    % (pre_d.get("remapped_fail"), "No/0 or N/A on CMP" if _is_cmp_did(got_did) else "No/0")
                )
            if not _is_healthy_remapped_fail(post_d.get("remapped_fail"), got_did):
                errs.append(
                    "ecc: post.remapped_fail=%r (expected %s)"
                    % (post_d.get("remapped_fail"), "No/0 or N/A on CMP" if _is_cmp_did(got_did) else "No/0")
                )
            if ec.get("ok") is not True:
                errs.append("ecc: overall ecc.ok is not True")

    return len(errs) == 0, errs


# ------------------------------------------------------------------ private 0600 receipt persistence

def save_media_test_receipt(
    out_dir: str | Path,
    card_label: str,
    groups: list[str],
    passed: bool,
    errors: list[str],
    report: dict,
    *,
    die_id_sha256: str = "",
    live_die_verified: bool = False,
    plan_sha256: str = "",
    target: str = "bench",
    temp_driver_used: bool = False,
    explicit_path: str | Path | None = None,
) -> tuple[str, str]:
    """Atomically write a private mode-0600 JSON receipt and return (path, sha256)."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    safe_card = re.sub(r"[^A-Za-z0-9._-]+", "-", (card_label or "card").strip()).strip("-") or "card"
    if explicit_path:
        dest = Path(os.path.abspath(os.path.expanduser(str(explicit_path))))
    else:
        base = Path(os.path.abspath(os.path.expanduser(str(out_dir or "."))))
        dest = base / ("media-test-%s-%s.json" % (safe_card, stamp))
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "cimp-media-test-v1",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "card": card_label or "",
        "live_die_verified": bool(live_die_verified),
        "die_id_sha256": (die_id_sha256 or "").strip().lower() if live_die_verified else "",
        "plan_sha256": (plan_sha256 or "").strip().lower(),
        "target": target,
        "temp_driver_used": bool(temp_driver_used),
        "groups": list(groups),
        "pass": bool(passed),
        "errors": list(errors),
        "report": report,
    }
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    tmp = dest.parent / (".%s.tmp.%d" % (dest.name, os.getpid()))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(dest))
    ca._sync_dir(dest.parent)
    return str(dest), digest


# ------------------------------------------------------------------ transport & live bench die-ID auth helpers

def _extract_sentinel_json(stdout: str, sentinel: str) -> dict | None:
    for ln in reversed((stdout or "").splitlines()):
        s = ln.strip()
        if s.startswith(sentinel):
            try:
                obj = json.loads(s[len(sentinel):])
                if isinstance(obj, dict):
                    return obj
            except ValueError:
                return None
    return None


def _run_ssh_host(host: str, remote_cmd: str, timeout: int = 240) -> tuple[int, str, str]:
    h = validate_host_arg(host)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", h, remote_cmd]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "", str(e)



# ------------------------------------------------------------------ automatic static ffmpeg fetch & remote staging

def default_ffmpeg_cache_dir() -> Path:
    """Return the controller-side cache directory for the verified static ffmpeg binary."""
    env_dir = os.environ.get("CIMP_FFMPEG_CACHE_DIR", "").strip()
    if env_dir:
        return Path(os.path.abspath(os.path.expanduser(env_dir)))
    return Path(os.path.abspath(os.path.expanduser("~/.config/cimp/tools/ffmpeg")))


def find_local_ffmpeg(cache_dir: str | Path | None = None) -> str:
    """Find an executable ffmpeg binary on this machine (env, PATH, /opt/cimp-tools, or CiMP cache)."""
    env_ff = os.environ.get("CIMP_FFMPEG_BIN", "").strip()
    if env_ff and os.path.isfile(env_ff) and os.access(env_ff, os.X_OK):
        return env_ff
    path_ff = shutil.which("ffmpeg") or ""
    if path_ff:
        return path_ff
    cdir = Path(cache_dir) if cache_dir is not None else default_ffmpeg_cache_dir()
    for cand in ("/opt/cimp-tools/ffmpeg", str(cdir / "ffmpeg")):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


def _validate_download_url(url: str, *, allow_file: bool = False) -> str:
    s = str(url or "").strip()
    if not s:
        raise ValueError("empty download URL")
    parsed = urllib.parse.urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme == "https":
        if not parsed.netloc:
            raise ValueError("invalid HTTPS URL: %r" % (s,))
        return s
    if allow_file and scheme == "file":
        return s
    raise ValueError("REFUSED: only https:// URLs are allowed for automatic ffmpeg download (got %r)" % (s,))


def parse_checksums_sha256(text: str, filename: str) -> str:
    """Extract the 64-hex lowercase SHA-256 digest matching exact filename from a checksums.sha256 manifest."""
    want = os.path.basename(str(filename or "").strip())
    if not want:
        raise ValueError("empty archive filename for checksum lookup")
    for raw_ln in (text or "").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].strip().lower(), parts[1].strip().lstrip("*")
        if os.path.basename(name) == want:
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("malformed SHA-256 digest %r for %s" % (digest, want))
            return digest
    raise ValueError("SHA-256 entry for %r not found in checksums manifest" % (want,))


def select_latest_btbn_archive(text: str) -> tuple[str, str]:
    """Select the newest static Linux x86_64 GPL ffmpeg archive (name, sha256) from a BtbN checksums.sha256 manifest."""
    release_cands: list[tuple[tuple[int, int], str, str]] = []
    master_cand: tuple[str, str] | None = None
    for raw_ln in (text or "").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].strip().lower(), os.path.basename(parts[1].strip().lstrip("*"))
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            continue
        m = re.fullmatch(r"ffmpeg-n(\d+)\.(\d+)-latest-linux64-gpl-\d+\.\d+\.tar\.xz", name)
        if m:
            release_cands.append(((int(m.group(1)), int(m.group(2))), name, digest))
        elif name == "ffmpeg-master-latest-linux64-gpl.tar.xz":
            master_cand = (name, digest)
    if release_cands:
        release_cands.sort(key=lambda item: item[0])
        _ver, best_name, best_sha = release_cands[-1]
        return best_name, best_sha
    if master_cand is not None:
        return master_cand
    raise ValueError("no static Linux x86_64 GPL ffmpeg archive found in checksums manifest")


def _download_bounded(url: str, dest_path: Path, *, max_bytes: int, timeout: int = 180) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": "cimp-media/2.2"})
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest_path, "wb") as out_fh:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("download exceeded maximum allowed size (%d bytes)" % max_bytes)
            out_fh.write(chunk)
    return total


def extract_ffmpeg_from_archive(
    archive_path: str | Path,
    dest_dir: str | Path | None = None,
    *,
    expected_archive_sha256: str = "",
    archive_url: str = "",
) -> dict:
    """Verify archive SHA-256, safely extract bin/ffmpeg only, verify ELF header, and install atomically."""
    arch = Path(os.path.abspath(os.path.expanduser(str(archive_path))))
    if not arch.is_file():
        raise ValueError("ffmpeg archive not found: %s" % arch)
    want_sha = str(expected_archive_sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want_sha):
        raise ValueError("REFUSED: valid 64-hex expected_archive_sha256 is required before extracting ffmpeg")
    got_arch_sha = ca.sha256_file(str(arch)).lower()
    if got_arch_sha != want_sha:
        raise ValueError(
            "REFUSED: ffmpeg archive SHA-256 mismatch (got %s, expected %s)" % (got_arch_sha, want_sha)
        )

    cdir = Path(os.path.abspath(os.path.expanduser(str(dest_dir)))) if dest_dir is not None else default_ffmpeg_cache_dir()
    cdir.mkdir(parents=True, exist_ok=True)

    target_bin = cdir / "ffmpeg"
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".ffmpeg.tmp.", dir=str(cdir))
    os.close(tmp_fd)
    tmp_p = Path(tmp_name)
    try:
        matched_member = None
        with tarfile.open(str(arch), mode="r:xz") as tf:
            for mem in tf.getmembers():
                nm = mem.name.replace("\\", "/")
                if nm.startswith("/") or ".." in Path(nm).parts:
                    raise ValueError("REFUSED: unsafe tar member path %r in ffmpeg archive" % (mem.name,))
                parts = [pt for pt in Path(nm).parts if pt not in ("", ".")]
                is_bin = (
                    (len(parts) >= 2 and parts[-2] == "bin" and parts[-1] == "ffmpeg")
                    or (len(parts) == 1 and parts[0] == "ffmpeg")
                )
                if not is_bin:
                    continue
                if not mem.isreg():
                    raise ValueError("REFUSED: ffmpeg member %r is not a regular file" % (mem.name,))
                if mem.size < 1024 or mem.size > FFMPEG_MAX_BINARY_BYTES:
                    raise ValueError("REFUSED: ffmpeg binary size %d out of allowed bounds" % mem.size)
                if matched_member is not None:
                    raise ValueError("REFUSED: multiple ffmpeg binaries found in archive")
                matched_member = mem
            if matched_member is None:
                raise ValueError("REFUSED: bin/ffmpeg not found in archive")
            src_fh = tf.extractfile(matched_member)
            if src_fh is None:
                raise ValueError("REFUSED: failed to read bin/ffmpeg from archive")
            h = hashlib.sha256()
            written = 0
            first4 = b""
            with open(tmp_p, "wb") as out_fh:
                while True:
                    buf = src_fh.read(1 << 20)
                    if not buf:
                        break
                    if len(first4) < 4:
                        first4 += buf[: 4 - len(first4)]
                    written += len(buf)
                    if written > FFMPEG_MAX_BINARY_BYTES:
                        raise ValueError("REFUSED: extracted ffmpeg binary exceeded max size")
                    h.update(buf)
                    out_fh.write(buf)
            if first4 != b"\x7fELF":
                raise ValueError("REFUSED: extracted ffmpeg is not an ELF binary")
        os.chmod(tmp_p, 0o755)
        os.replace(tmp_p, target_bin)
        bin_sha = h.hexdigest().lower()
        ver_line = ""
        if platform.system().lower() == "linux" and platform.machine().lower() in ("x86_64", "amd64"):
            try:
                pv = subprocess.run([str(target_bin), "-hide_banner", "-version"], capture_output=True, text=True, timeout=15)
                if pv.returncode == 0 and pv.stdout.strip():
                    ver_line = pv.stdout.strip().splitlines()[0]
            except (OSError, subprocess.SubprocessError):
                pass
        meta = {
            "path": str(target_bin),
            "sha256": bin_sha,
            "size": written,
            "archive_sha256": got_arch_sha,
            "source_url": archive_url,
            "version": ver_line,
            "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        meta_fd, meta_tmp = tempfile.mkstemp(prefix=".ffmpeg.meta.", dir=str(cdir))
        try:
            with os.fdopen(meta_fd, "w", encoding="utf-8") as mfh:
                json.dump(meta, mfh, indent=2, sort_keys=True)
                mfh.write("\n")
            os.chmod(meta_tmp, 0o644)
            os.replace(meta_tmp, cdir / "ffmpeg.json")
        except OSError:
            try:
                os.unlink(meta_tmp)
            except OSError:
                pass
        return meta
    except Exception:
        try:
            tmp_p.unlink()
        except OSError:
            pass
        raise


def ensure_ffmpeg(
    *,
    cache_dir: str | Path | None = None,
    url: str = "",
    checksums_url: str = "",
    expected_sha256: str = "",
    force: bool = False,
    timeout: int = 180,
    log=None,
) -> dict:
    """Return a verified local static ffmpeg binary, downloading and SHA-256-verifying it if needed."""
    _log = log or (lambda _m: None)
    cdir = Path(os.path.abspath(os.path.expanduser(str(cache_dir)))) if cache_dir is not None else default_ffmpeg_cache_dir()
    cached_bin = cdir / "ffmpeg"
    if not force and cached_bin.is_file() and os.access(str(cached_bin), os.X_OK):
        meta_p = cdir / "ffmpeg.json"
        meta = {}
        if meta_p.is_file():
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
        return {
            "path": str(cached_bin),
            "sha256": meta.get("sha256") or ca.sha256_file(str(cached_bin)).lower(),
            "size": cached_bin.stat().st_size,
            "cached": True,
            "source_url": meta.get("source_url", ""),
            "version": meta.get("version", ""),
        }

    custom_url = (url or os.environ.get("CIMP_FFMPEG_URL", "")).strip()
    want_sha = (expected_sha256 or os.environ.get("CIMP_FFMPEG_SHA256", "")).strip().lower()
    cdir.mkdir(parents=True, exist_ok=True)

    if not custom_url:
        cs_url = (checksums_url or os.environ.get("CIMP_FFMPEG_CHECKSUMS_URL", "") or FFMPEG_DEFAULT_CHECKSUMS_URL).strip()
        _validate_download_url(cs_url, allow_file=cs_url.lower().startswith("file://"))
        _log("Fetching ffmpeg manifest from %s..." % cs_url)
        req_cs = urllib.request.Request(cs_url, headers={"User-Agent": "cimp-media/2.2"})
        with urllib.request.urlopen(req_cs, timeout=min(timeout, 60)) as resp_cs:
            cs_bytes = resp_cs.read(512 * 1024)
        arch_name, manifest_sha = select_latest_btbn_archive(cs_bytes.decode("utf-8", errors="replace"))
        dl_url = cs_url.rsplit("/", 1)[0] + "/" + arch_name
        _validate_download_url(dl_url, allow_file=dl_url.lower().startswith("file://"))
        if not want_sha:
            want_sha = manifest_sha
    else:
        dl_url = custom_url
        _validate_download_url(dl_url, allow_file=dl_url.lower().startswith("file://"))
        arch_name = os.path.basename(urllib.parse.urlparse(dl_url).path)
        if not arch_name:
            raise ValueError("cannot determine archive filename from URL: %r" % (dl_url,))
        if not want_sha:
            cs_url = (checksums_url or os.environ.get("CIMP_FFMPEG_CHECKSUMS_URL", "")).strip()
            if not cs_url:
                cs_url = dl_url.rsplit("/", 1)[0] + "/checksums.sha256"
            _validate_download_url(cs_url, allow_file=cs_url.lower().startswith("file://"))
            _log("Fetching ffmpeg manifest from %s..." % cs_url)
            req_cs = urllib.request.Request(cs_url, headers={"User-Agent": "cimp-media/2.2"})
            with urllib.request.urlopen(req_cs, timeout=min(timeout, 60)) as resp_cs:
                cs_bytes = resp_cs.read(512 * 1024)
            want_sha = parse_checksums_sha256(cs_bytes.decode("utf-8", errors="replace"), arch_name)

    fd_a, tmp_arch_s = tempfile.mkstemp(prefix=".ffmpeg-arch.", suffix=".tar.xz", dir=str(cdir))
    os.close(fd_a)
    tmp_arch = Path(tmp_arch_s)
    try:
        _log("Downloading static CUDA-capable ffmpeg (%s)..." % arch_name)
        _download_bounded(dl_url, tmp_arch, max_bytes=FFMPEG_MAX_ARCHIVE_BYTES, timeout=timeout)
        _log("Verifying SHA-256 and extracting static ffmpeg binary...")
        res = extract_ffmpeg_from_archive(
            tmp_arch,
            dest_dir=cdir,
            expected_archive_sha256=want_sha,
            archive_url=dl_url,
        )
        res["cached"] = False
        _log("Cached verified static ffmpeg at %s (%s MiB)" % (res["path"], round(res["size"] / (1024 * 1024), 1)))
        return res
    finally:
        try:
            tmp_arch.unlink()
        except OSError:
            pass


def _stage_ffmpeg_ssh_cmd(ssh_prefix: list[str], env: dict | None, local_bin: str | Path, *, log=None) -> tuple[bool, str, str]:
    """Push a verified x86_64 static ffmpeg binary over SSH to /opt/cimp-tools/ffmpeg (or ~/.config/cimp/tools/ffmpeg/ffmpeg)."""
    _log = log or (lambda _m: None)
    lp = Path(str(local_bin))
    if not lp.is_file():
        return False, "", "local ffmpeg binary not found: %s" % lp
    want_sha = ca.sha256_file(str(lp)).lower()
    remote_sh = (
        "set -euo pipefail; "
        "OS=$(uname -s); ARCH=$(uname -m); "
        "if [ \"$OS\" != Linux ] || [ \"$ARCH\" != x86_64 ]; then "
        "  echo \"UNSUPPORTED_PLATFORM:$OS/$ARCH\" >&2; exit 2; "
        "fi; "
        "if [ -w /opt ] || ([ -d /opt/cimp-tools ] && [ -w /opt/cimp-tools ]); then "
        "  DEST_DIR=/opt/cimp-tools; "
        "else "
        "  DEST_DIR=\"$HOME/.config/cimp/tools/ffmpeg\"; "
        "fi; "
        "mkdir -p \"$DEST_DIR\"; "
        "TMP=$(mktemp \"$DEST_DIR/.ffmpeg.stage.XXXXXX\"); "
        "trap 'rm -f \"$TMP\"' ERR EXIT; "
        "cat > \"$TMP\"; "
        "GOT=$(sha256sum \"$TMP\" | awk '{print $1}'); "
        "if [ \"$GOT\" != %s ]; then "
        "  echo \"SHA_MISMATCH:$GOT\" >&2; exit 3; "
        "fi; "
        "chmod 755 \"$TMP\"; "
        "mv -f \"$TMP\" \"$DEST_DIR/ffmpeg\"; "
        "trap - ERR EXIT; "
        "printf '%%s\\n' \"$DEST_DIR/ffmpeg\""
    ) % shlex.quote(want_sha)
    _log("Staging verified static ffmpeg to remote target (%s MiB)..." % round(lp.stat().st_size / (1024 * 1024), 1))
    try:
        with open(lp, "rb") as fh:
            p = subprocess.run(
                ssh_prefix + [remote_sh],
                env=env,
                stdin=fh,
                capture_output=True,
                timeout=240,
            )
    except (OSError, subprocess.SubprocessError) as e:
        return False, "", "ffmpeg SSH staging failed: %s" % e
    out_s = (p.stdout or b"").decode("utf-8", errors="replace").strip()
    err_s = (p.stderr or b"").decode("utf-8", errors="replace").strip()
    if p.returncode != 0 or not out_s:
        return False, "", err_s or out_s or ("rc=%d" % p.returncode)
    remote_path = out_s.splitlines()[-1].strip()
    _log("Staged static ffmpeg at %s (sha256=%s...)" % (remote_path, want_sha[:12]))
    return True, remote_path, ""


def stage_ffmpeg_to_bench(batch_b: list[str], env_b: dict, local_bin: str | Path, *, log=None) -> tuple[bool, str, str]:
    return _stage_ffmpeg_ssh_cmd(["ssh"] + list(batch_b) + ["cimp-bench"], env_b, local_bin, log=log)


def stage_ffmpeg_to_host(host: str, local_bin: str | Path, *, log=None) -> tuple[bool, str, str]:
    clean_host = validate_host_arg(host)
    return _stage_ffmpeg_ssh_cmd(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", clean_host],
        None,
        local_bin,
        log=log,
    )


def _auto_fetch_disabled() -> bool:
    return os.environ.get("CIMP_NO_FETCH_FFMPEG", "").strip().lower() in ("1", "true", "yes")


def _prompt_cli_fetch_ffmpeg(target_desc: str, is_remote: bool) -> bool:
    dest_note = (
        "stage to %s (/opt/cimp-tools/ffmpeg or ~/.config/cimp/tools/ffmpeg/ffmpeg)" % target_desc
        if is_remote else "cache in ~/.config/cimp/tools/ffmpeg/ffmpeg"
    )
    print(
        "ffmpeg is not installed on %s (required for NVDEC bit-exact decode)." % target_desc,
        file=sys.stderr,
    )
    print(
        "Download static Linux x86_64 GPL ffmpeg (~62 MB) from GitHub (BtbN/FFmpeg-Builds, "
        "integrity-checked against upstream checksums.sha256) and %s? [y/N]: " % dest_note,
        end="",
        flush=True,
        file=sys.stderr,
    )
    try:
        ans = input()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans.strip().lower() in ("y", "yes")


def _resolve_ffmpeg_fetch_consent(
    target_desc: str,
    *,
    is_remote: bool,
    host_arg: str = "",
    auto_fetch_ffmpeg: bool = False,
    confirm_fetch_ffmpeg=None,
    log=None,
) -> bool:
    _log = log or (lambda _m: None)
    if _auto_fetch_disabled():
        return False
    if auto_fetch_ffmpeg:
        return True
    if confirm_fetch_ffmpeg is not None:
        return bool(confirm_fetch_ffmpeg(target_desc, is_remote))
    if host_arg:
        cmd_hint = "./cimp media fetch-ffmpeg --push-host %s" % shlex.quote(host_arg)
    elif is_remote:
        cmd_hint = "./cimp media fetch-ffmpeg --push-bench"
    else:
        cmd_hint = "./cimp media fetch-ffmpeg"
    _log(
        "ffmpeg not found on %s; run `%s` (or re-run with `--fetch-ffmpeg`) to download static CUDA ffmpeg (~62 MB from GitHub BtbN/FFmpeg-Builds)."
        % (target_desc, cmd_hint)
    )
    return False


def probe_target_driver_state(
    cimp_mod=None,
    profile: str = "default",
    *,
    eff: dict | None = None,
    cards: dict | None = None,
    bdf: str = "",
    local: bool = False,
    host: str = "",
    extra_driver_dirs: tuple[str, ...] = DEFAULT_STAGED_DRIVER_DIRS,
) -> dict:
    """Read-only check of GPU driver binding, DSOV/EN_SW, loaded nvidia modules, and staged driver dirs."""
    norm_bdf = ca.normalize_bdf(bdf) if bdf else ""
    args = [norm_bdf] + list(extra_driver_dirs)
    if local:
        try:
            p = subprocess.run(
                [sys.executable, "-c", DRIVER_STATE_PY] + args,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
            )
            if p.returncode == 0 and p.stdout.strip():
                return json.loads(p.stdout.strip().splitlines()[-1])
            return {"ok": False, "error": (p.stderr or p.stdout or "rc=%d" % p.returncode).strip()}
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            return {"ok": False, "error": str(e)}

    py_cmd = "python3 -c %s %s" % (shlex.quote(DRIVER_STATE_PY), " ".join(shlex.quote(a) for a in args))
    if host:
        rc, out, err = _run_ssh_host(host, py_cmd, timeout=25)
    else:
        if cimp_mod is None:
            return {"ok": False, "error": "bench driver probe requires cimp profile context (or --local / --host)"}
        if eff is None or cards is None:
            eff, _src, cards = cimp_mod.resolve(profile)
        _gen, env, batch = cimp_mod.bench_env(profile, eff, cards)
        try:
            p = subprocess.run(
                ["ssh"] + batch + ["cimp-bench", py_cmd],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25,
            )
            rc, out, err = p.returncode, p.stdout, p.stderr
        except (OSError, subprocess.SubprocessError) as e:
            return {"ok": False, "error": str(e)}
    if rc != 0 or not out.strip():
        return {"ok": False, "error": (err or out or "ssh rc=%d" % rc).strip()}
    try:
        return json.loads(out.strip().splitlines()[-1])
    except ValueError as e:
        return {"ok": False, "error": "malformed driver state JSON: %s" % e}


DIE_CHECK_PINNED_DEPS: tuple[str, ...] = (
    "tools/vfi_snap.py",
    "tools/vfi_common.py",
    "tools/cardlock.py",
)


def _parse_ref_snapshot_bytes(snapshot_path: str) -> tuple[bytes, str, str]:
    """Read snapshot_path ONCE into memory and return (ref_bytes, ref_sha256, ref_die_id_sha256)."""
    p = Path(str(snapshot_path or "").strip())
    if not str(p) or not p.is_file():
        raise ValueError("reference snapshot not found: %r" % (snapshot_path,))
    ref_bytes = p.read_bytes()
    ref_sha256 = hashlib.sha256(ref_bytes).hexdigest().lower()
    try:
        obj = json.loads(ref_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError("reference snapshot is not valid JSON: %s" % e) from e
    if not isinstance(obj, dict):
        raise ValueError("reference snapshot is not a JSON object")

    def _word(v):
        return (int(v, 0) if isinstance(v, str) else int(v)) & 0xFFFFFFFF

    ff = obj.get("ff_rows")
    rows = obj.get("rows")
    ff_words = rows_words = None
    try:
        if ff is not None:
            if not isinstance(ff, dict):
                raise ValueError("ff_rows is not a dict")
            ff_words = [_word(ff[str(r)]) for r in range(8, 16)]
        if isinstance(rows, list) and len(rows) >= 16:
            rows_words = [_word(rows[r]) for r in range(8, 16)]
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError("reference snapshot lacks valid fuse rows 8..15: %s" % e) from e
    if ff_words is None:
        if rows_words is None or obj.get("rows_match") is not True:
            raise ValueError("reference snapshot has no verified die_id_sha256")
        words = rows_words
    else:
        if rows_words is not None and rows_words != ff_words:
            raise ValueError("reference snapshot ff_rows and rows disagree on fuse rows 8..15")
        words = ff_words
    material = ",".join("%08x" % v for v in words).encode("utf-8")
    die_sha = hashlib.sha256(material).hexdigest()[:16]
    return ref_bytes, ref_sha256, die_sha


def _build_pinned_die_stage_bundle(
    snapshot_path: str,
    *,
    repo_root: str | None = None,
) -> tuple[bytes, str, str, dict[str, str]]:
    """Read snapshot_path and all 3 pinned tools ONCE, verify FROZEN_CORE_SHA256, and pack one atomic tar.gz."""
    root = repo_root or os.path.dirname(TOOLS_DIR)
    if not cb.verify_core_pin(repo_root=root, log=lambda _m: None):
        raise ValueError("core pin verification failed for pinned die-check tools")
    ref_bytes, ref_sha256, ref_die_sha = _parse_ref_snapshot_bytes(snapshot_path)
    pinned_bytes: dict[str, bytes] = {}
    pinned_shas: dict[str, str] = {}
    for rel in DIE_CHECK_PINNED_DEPS:
        want = cb.FROZEN_CORE_SHA256.get(rel, "").strip().lower()
        fpath = Path(root) / rel
        if not want or not fpath.is_file():
            raise ValueError("pinned dependency missing: %s" % rel)
        raw = fpath.read_bytes()
        got = hashlib.sha256(raw).hexdigest().lower()
        if got != want:
            raise ValueError("pinned dependency SHA-256 mismatch: %s" % rel)
        bname = os.path.basename(rel)
        pinned_bytes[bname] = raw
        pinned_shas[bname] = got
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, raw_b in (
            ("vfi_snap.py", pinned_bytes["vfi_snap.py"]),
            ("vfi_common.py", pinned_bytes["vfi_common.py"]),
            ("cardlock.py", pinned_bytes["cardlock.py"]),
            ("ref_snapshot.json", ref_bytes),
        ):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(raw_b)
            ti.mode = 0o600
            tf.addfile(ti, io.BytesIO(raw_b))
    return buf.getvalue(), ref_sha256, ref_die_sha, pinned_shas


def _stage_die_bundle_atomic(
    batch: list[str],
    env: dict,
    tar_bytes: bytes,
) -> tuple[bool, str, str]:
    """Extract the verified tar.gz bundle into a fresh private 0700 staging dir on the bench in ONE atomic SSH call."""
    remote_cmd = (
        'set -e; '
        'd=$(mktemp -d /tmp/cimp-media-die.XXXXXX); '
        'chmod 700 "$d"; '
        'tar -xzf - -C "$d"; '
        'printf "%s\n" "$d"'
    )
    try:
        p = subprocess.run(
            ["ssh"] + batch + ["cimp-bench", remote_cmd],
            env=env, input=tar_bytes, capture_output=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return False, "", "atomic die-bundle transfer failed: %s" % e
    if p.returncode != 0:
        err_s = (p.stderr or p.stdout or b"").decode("utf-8", errors="replace").strip()[:160]
        return False, "", "atomic die-bundle transfer failed (rc=%d): %s" % (p.returncode, err_s)
    rdir = (p.stdout or b"").decode("utf-8", errors="replace").strip().splitlines()
    stage_dir = rdir[-1].strip() if rdir else ""
    if not stage_dir.startswith("/tmp/cimp-media-die."):
        return False, "", "unexpected remote staging dir %r" % (stage_dir,)
    return True, stage_dir, ""


def _check_temp_driver_controller_gates(
    cimp_mod,
    profile: str,
    card_label: str,
    eff: dict | None = None,
    live_macs: list[str] | None = None,
) -> tuple[bool, str]:
    """Refuse guarded temp-driver load if bench is armed, has verify_required, conflict, or corrupt burnstate."""
    bs = cp.load_burnstate(cimp_mod, profile, card_label, cfg=eff, live_macs=live_macs)
    armed = (bs.get("armed_boot_id") or "").strip()
    if armed == "__corrupt__":
        return False, "REFUSED: corrupt burnstate detected; resolve before loading any GPU driver"
    if armed == "__conflict__":
        return False, "REFUSED: bench identity conflict detected; run ./cimp burnstate rebind first"
    if armed == "__unsupported_format__":
        return False, "REFUSED: unsupported burnstate format; cannot load GPU driver"
    if armed:
        return False, "REFUSED: bench is currently armed (glitched/OTP state); cold cycle first"
    vr = cp.get_verify_required(cimp_mod, profile, card_label, cfg=eff, live_macs=live_macs)
    if vr is not None:
        return False, "REFUSED: cold verify_required is still owed; run Stage 7 [V] Cold Verify first"
    return True, ""


def run_media_test(
    cimp_mod=None,
    profile: str = "default",
    *,
    card_label: str = "",
    groups: list[str] | tuple[str, ...] | str = DEFAULT_MEDIA_GROUPS,
    codecs: list[str] | tuple[str, ...] | str | None = None,
    bdf: str = "",
    local: bool = False,
    host: str = "",
    temp_driver: bool = False,
    driver_dir: str = "",
    skip_ofa: bool = False,
    streams: int = 0,
    duration: float = 2.0,
    ecc_gib: int = 0,
    ecc_patterns: int = 4,
    allow_ecc_disabled: bool = False,
    expect_min_nvdec: int = 1,
    auto_fetch_ffmpeg: bool = False,
    confirm_fetch_ffmpeg=None,
    ffmpeg_url: str = "",
    mock_json: str = "",
    eff: dict | None = None,
    cards: dict | None = None,
    snapshot_path: str = "",
    plan_sha256: str = "",
    save_receipt_dir: str = "",
    explicit_receipt_path: str = "",
    log=None,
) -> dict:
    """Execute functional media/ECC test and return evaluated result dict."""
    _log = log or (lambda _m: None)
    want_groups = parse_groups(groups)
    want_codecs = parse_codecs(codecs) if codecs is not None else list(DEFAULT_NVDEC_CODECS)
    norm_bdf = ca.normalize_bdf(bdf) if bdf else ""
    clean_drv_dir = validate_driver_dir(driver_dir) if driver_dir else ""
    if local and host:
        raise ValueError("REFUSED: specify only one of --local or --host")
    if clean_drv_dir and not temp_driver:
        raise ValueError("REFUSED: --driver-dir requires explicit --temp-driver opt-in")
    dur = max(1.0, min(float(duration or 2.0), 10.0))
    min_nvdec_i = max(1, int(expect_min_nvdec or 1))
    streams_i = max(0, min(int(streams or 0), 16))
    if streams_i == 0 and min_nvdec_i > 1:
        streams_i = min_nvdec_i
    ecc_gib_i = max(0, min(int(ecc_gib or 0), 80))
    ecc_pats_i = max(1, min(int(ecc_patterns or 4), 6))
    used_temp_driver = False
    live_die_verified = False
    live_die_sha = ""
    transport_err = ""
    target_desc = "mock" if mock_json else ("local" if local else (host or ("bench:%s" % profile)))

    need_ffmpeg_check = bool(("nvdec" in want_groups) and not mock_json and not _auto_fetch_disabled())
    if mock_json:
        with open(mock_json, encoding="utf-8") as fh:
            data = json.load(fh)
        used_temp_driver = bool(temp_driver)
    else:
        probe_args = [
            ",".join(want_groups),
            norm_bdf,
            str(streams_i),
            "%.2f" % dur,
            "1" if skip_ofa else "0",
            str(ecc_gib_i),
            str(ecc_pats_i),
            "1" if allow_ecc_disabled else "0",
            ",".join(want_codecs),
            EMBEDDED_TEST_JPEG_B64,
        ]
        if local:
            if temp_driver:
                raise ValueError("REFUSED: --temp-driver is only supported on a configured bench profile, not --local")
            if need_ffmpeg_check and not find_local_ffmpeg():
                if _resolve_ffmpeg_fetch_consent(
                    "local",
                    is_remote=False,
                    auto_fetch_ffmpeg=bool(auto_fetch_ffmpeg),
                    confirm_fetch_ffmpeg=confirm_fetch_ffmpeg,
                    log=_log,
                ):
                    try:
                        ensure_ffmpeg(url=ffmpeg_url, log=_log)
                    except (OSError, ValueError, urllib.error.URLError, tarfile.TarError, lzma.LZMAError) as e:
                        _log("Warning: ffmpeg download failed (%s); continuing to probe" % e)
            _log("Running local media/ECC functional test (%s)..." % ", ".join(want_groups))
            p = subprocess.run(
                [sys.executable, "-c", MEDIA_PROBE_PY] + probe_args,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300,
            )
            data = _extract_sentinel_json(p.stdout, PROBE_SENTINEL)
            if p.returncode != 0:
                transport_err = "local probe exited rc=%d: %s" % (p.returncode, (p.stderr or p.stdout).strip()[:200])
            if data is None:
                data = {"ok": False, "errors": [transport_err or "local probe produced no report"]}
        elif host:
            if temp_driver:
                raise ValueError("REFUSED: --temp-driver is only supported on a configured bench profile, not --host")
            if need_ffmpeg_check:
                rc_ff, _, _ = _run_ssh_host(
                    host,
                    "command -v ffmpeg >/dev/null 2>&1 || [ -x /opt/cimp-tools/ffmpeg ] || [ -x \"$HOME/.config/cimp/tools/ffmpeg/ffmpeg\" ]",
                    timeout=20,
                )
                if rc_ff != 0 and _resolve_ffmpeg_fetch_consent(
                    host,
                    is_remote=True,
                    host_arg=host,
                    auto_fetch_ffmpeg=bool(auto_fetch_ffmpeg),
                    confirm_fetch_ffmpeg=confirm_fetch_ffmpeg,
                    log=_log,
                ):
                    try:
                        ff_meta = ensure_ffmpeg(url=ffmpeg_url, log=_log)
                        ok_st_ff, _rpath, why_st_ff = stage_ffmpeg_to_host(host, ff_meta["path"], log=_log)
                        if not ok_st_ff:
                            _log("Warning: failed to stage ffmpeg to %s (%s)" % (host, why_st_ff))
                    except (OSError, ValueError, urllib.error.URLError, tarfile.TarError, lzma.LZMAError) as e:
                        _log("Warning: ffmpeg download failed (%s); continuing to probe" % e)
            _log("Running remote media/ECC functional test on %s (%s)..." % (host, ", ".join(want_groups)))
            py_cmd = "python3 -c %s %s" % (
                shlex.quote(MEDIA_PROBE_PY),
                " ".join(shlex.quote(a) for a in probe_args),
            )
            rc, out, err = _run_ssh_host(host, py_cmd, timeout=300)
            data = _extract_sentinel_json(out, PROBE_SENTINEL)
            if rc != 0:
                transport_err = "remote probe on %s exited rc=%d: %s" % (host, rc, (err or out).strip()[:200])
            if data is None:
                data = {"ok": False, "errors": [transport_err or "remote probe produced no report"]}
        else:
            if cimp_mod is None:
                raise ValueError("bench test requires cimp profile context (or pass --local / --host / --mock-json)")
            if eff is None or cards is None:
                eff, _src, cards = cimp_mod.resolve(profile)
            _gen_b, env_b, batch_b = cimp_mod.bench_env(profile, eff, cards)
            gate_live_macs: list[str] = []
            gate_refused = ""
            if temp_driver:
                # Fail-closed live physical-NIC identity & owed-state gate BEFORE taking lock, checking burnstate, or touching bench
                try:
                    gate = cp.enforce_bench_gate(
                        cimp_mod, profile, eff,
                        allow_cached=False,
                        require_reach=True,
                        action="media-test",
                        card_label=card_label or (eff.get("card") or ""),
                        env=env_b,
                        batch=batch_b,
                        cards=cards,
                        check_owed=True,
                        check_armed=True,
                        check_verify=True,
                        check_suspect=True,
                        check_replan=False,
                        check_extended=True,
                        check_media_owed=False,
                    )
                except cp.BenchIdentityConflictError as e:
                    gate = {"ok": False, "error": str(e), "live_macs": []}
                if isinstance(gate, dict) and gate.get("ok") is True:
                    gate_live_macs = [str(m).strip().lower() for m in (gate.get("live_macs") or []) if str(m).strip()]
                if not isinstance(gate, dict) or gate.get("ok") is not True or not gate_live_macs:
                    gate_refused = (
                        (gate.get("error") if isinstance(gate, dict) else "")
                        or "REFUSED: live bench identity gate failed (missing live_macs)"
                    )
            if gate_refused:
                data = {"ok": False, "driver_not_loaded": True, "errors": [gate_refused]}
            else:
                ds = probe_target_driver_state(cimp_mod, profile, eff=eff, cards=cards, bdf=norm_bdf)
                if not ds.get("ok"):
                    data = {"ok": False, "driver_not_loaded": True, "driver_state": ds, "errors": [ds.get("error") or "bench driver probe failed"]}
                else:
                    live_bdf = ds.get("bdf") or norm_bdf
                    bound = str(ds.get("bound_driver") or "")
                    nv_loaded = bool(ds.get("nvidia_loaded")) and (bound == "nvidia")
                    def _maybe_stage_bench_ffmpeg() -> None:
                        if need_ffmpeg_check and ("ffmpeg_path" in ds) and not str(ds.get("ffmpeg_path") or "").strip():
                            bench_label = str(eff.get("bench_host") or ("bench:%s" % profile))
                            if _resolve_ffmpeg_fetch_consent(
                                bench_label,
                                is_remote=True,
                                auto_fetch_ffmpeg=bool(auto_fetch_ffmpeg),
                                confirm_fetch_ffmpeg=confirm_fetch_ffmpeg,
                                log=_log,
                            ):
                                try:
                                    ff_meta = ensure_ffmpeg(url=ffmpeg_url, log=_log)
                                    ok_st_ff, r_ff, why_st_ff = stage_ffmpeg_to_bench(batch_b, env_b, ff_meta["path"], log=_log)
                                    if ok_st_ff:
                                        ds["ffmpeg_path"] = r_ff
                                    else:
                                        _log("Warning: failed to stage ffmpeg to bench (%s)" % why_st_ff)
                                except (OSError, ValueError, urllib.error.URLError, tarfile.TarError, lzma.LZMAError) as e:
                                    _log("Warning: ffmpeg download failed (%s); continuing to probe" % e)
                    if not nv_loaded and not temp_driver:
                        bl_mods = list(ds.get("cmdline_module_blacklist") or [])
                        if bl_mods:
                            hint = (
                                "Bench GPU %s (%s) is bound to %r (nvidia driver not loaded). %s"
                                % (
                                    live_bdf,
                                    ds.get("pci_did") or "?",
                                    bound or "none",
                                    ds.get("cmdline_blacklist_error")
                                    or format_module_blacklist_error(bl_mods, temp_driver=False),
                                )
                            )
                        else:
                            hint = (
                                "Bench GPU %s (%s) is bound to %r (nvidia driver not loaded). "
                                "Either test on a host with nvidia loaded (--host user@host / --local), "
                                "boot a normal NVIDIA kernel, or pass --temp-driver%s."
                                % (
                                    live_bdf,
                                    ds.get("pci_did") or "?",
                                    bound or "none",
                                    (" --driver-dir %s" % ds["staged_driver_dir"]) if ds.get("staged_driver_dir") else "",
                                )
                            )
                        data = {
                            "ok": False,
                            "driver_not_loaded": True,
                            "driver_state": ds,
                            "errors": [hint],
                        }
                    elif nv_loaded:
                        _maybe_stage_bench_ffmpeg()
                        _log("Running media/ECC test on bench %s (%s, nvidia already loaded)..." % (eff.get("bench_host"), live_bdf))
                        run_args = [probe_args[0], live_bdf] + probe_args[2:]
                        py_cmd = "python3 -c %s %s" % (
                            shlex.quote(MEDIA_PROBE_PY),
                            " ".join(shlex.quote(a) for a in run_args),
                        )
                        p = subprocess.run(
                            ["ssh"] + batch_b + ["cimp-bench", py_cmd],
                            env=env_b, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300,
                        )
                        data = _extract_sentinel_json(p.stdout, PROBE_SENTINEL)
                        if p.returncode != 0:
                            transport_err = "bench probe exited rc=%d: %s" % (p.returncode, (p.stderr or p.stdout).strip()[:200])
                        if data is None:
                            data = {"ok": False, "errors": [transport_err or "bench probe produced no report"]}
                        data["driver_state"] = ds
                    else:
                        ds_did = str(ds.get("pci_did") or "").strip().lower()
                        bl_mods = list(ds.get("cmdline_module_blacklist") or [])
                        use_drv_dir = clean_drv_dir or str(ds.get("staged_driver_dir") or "") or ("system" if ds.get("system_nvidia_available") else "")
                        if ds_did and ds_did not in TEMP_DRIVER_DIDS:
                            did_err = (
                                "REFUSED: --temp-driver is not supported on PCI device %s (supported: %s); "
                                "load the driver manually and run without --temp-driver"
                                % (ds_did, ", ".join(TEMP_DRIVER_DIDS))
                            )
                            if bl_mods:
                                did_err += ". " + format_module_blacklist_error(bl_mods, temp_driver=False)
                            data = {
                                "ok": False,
                                "driver_not_loaded": True,
                                "driver_state": ds,
                                "errors": [did_err],
                            }
                        elif bl_mods:
                            data = {
                                "ok": False,
                                "driver_not_loaded": True,
                                "driver_state": ds,
                                "errors": [
                                    ds.get("cmdline_blacklist_error")
                                    or format_module_blacklist_error(bl_mods, temp_driver=True)
                                ],
                            }
                        elif not use_drv_dir:
                            data = {
                                "ok": False,
                                "driver_not_loaded": True,
                                "driver_state": ds,
                                "errors": [
                                    "REFUSED: --temp-driver requested but no nvidia.ko/nvidia-uvm.ko found in %s and system modprobe nvidia is unavailable"
                                    % ", ".join(DEFAULT_STAGED_DRIVER_DIRS)
                                ],
                            }
                        elif ds.get("nvidia_loaded") or (ds.get("nvidia_modules") or []):
                            data = {
                                "ok": False,
                                "driver_not_loaded": True,
                                "driver_state": ds,
                                "errors": [
                                    "REFUSED: nvidia module(s) already loaded on bench (%s); refusing temp-driver swap to protect other GPUs"
                                    % ", ".join(ds.get("nvidia_modules") or ["nvidia"])
                                ],
                            }
                        else:
                            _maybe_stage_bench_ffmpeg()
                            probe_b64 = base64.b64encode(MEDIA_PROBE_PY.encode("utf-8")).decode("ascii")
                            with cp.bench_locked(cimp_mod, profile, cfg=eff, live_macs=gate_live_macs):
                                ok_gate, why_gate = _check_temp_driver_controller_gates(
                                    cimp_mod, profile, card_label or "card", eff=eff, live_macs=gate_live_macs,
                                )
                                if not ok_gate:
                                    data = {"ok": False, "driver_not_loaded": True, "driver_state": ds, "errors": [why_gate]}
                                else:
                                    die_stage_dir = ""
                                    ref_sha256 = ""
                                    ref_die_sha = ""
                                    tool_shas_arg = ""
                                    die_refuse = ""
                                    want_die_check = bool((snapshot_path or "").strip())
                                    if want_die_check:
                                        try:
                                            tar_b, ref_sha256, ref_die_sha, pinned_shas = _build_pinned_die_stage_bundle(snapshot_path)
                                            tool_shas_arg = ",".join("%s=%s" % (k, pinned_shas[k]) for k in ("vfi_snap.py", "vfi_common.py", "cardlock.py"))
                                            ok_st, die_stage_dir, why_st = _stage_die_bundle_atomic(batch_b, env_b, tar_b)
                                            if not ok_st:
                                                die_refuse = "REFUSED: %s" % why_st
                                        except (OSError, ValueError) as e:
                                            die_refuse = "REFUSED: live bench die-ID bundle preparation failed: %s" % e
                                    if die_refuse:
                                        data = {"ok": False, "driver_not_loaded": True, "driver_state": ds, "errors": [die_refuse]}
                                    else:
                                        used_temp_driver = True
                                        _log("Guarded cold-boot temp-driver test on %s (%s, mods=%s; auto-restores pci-stub)..."
                                             % (eff.get("bench_host"), live_bdf, use_drv_dir))
                                        bench_py = str(eff.get("bench_py") or "/opt/vfi/venv/bin/python")
                                        wrap_prefix = "CIMP_MEDIA_DIE_STAGE_CLEANUP=1 " if die_stage_dir else ""
                                        wrap_cmd = "%sbash -s -- %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s" % (
                                            wrap_prefix,
                                            shlex.quote(live_bdf),
                                            shlex.quote(use_drv_dir),
                                            shlex.quote(",".join(want_groups)),
                                            shlex.quote(str(streams_i)),
                                            shlex.quote("%.2f" % dur),
                                            shlex.quote("1" if skip_ofa else "0"),
                                            shlex.quote(str(ecc_gib_i)),
                                            shlex.quote(str(ecc_pats_i)),
                                            shlex.quote("1" if allow_ecc_disabled else "0"),
                                            shlex.quote(",".join(want_codecs)),
                                            shlex.quote(EMBEDDED_TEST_JPEG_B64),
                                            shlex.quote(probe_b64),
                                            shlex.quote(die_stage_dir),
                                            shlex.quote(ref_sha256),
                                            shlex.quote(ref_die_sha),
                                            shlex.quote(bench_py),
                                            shlex.quote(tool_shas_arg),
                                        )
                                        try:
                                            p = subprocess.run(
                                                ["ssh"] + batch_b + ["cimp-bench", wrap_cmd],
                                                env=env_b, input=TEMP_DRIVER_WRAPPER_SH, capture_output=True, text=True, timeout=360,
                                            )
                                        except (OSError, subprocess.SubprocessError) as e:
                                            if die_stage_dir:
                                                try:
                                                    subprocess.run(
                                                        ["ssh"] + batch_b + ["cimp-bench", "rm -rf %s" % shlex.quote(die_stage_dir)],
                                                        env=env_b, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                                                    )
                                                except (OSError, subprocess.SubprocessError):
                                                    pass
                                            transport_err = "guarded bench wrapper SSH failed: %s" % e
                                            data = {"ok": False, "errors": [transport_err], "driver_state": ds}
                                        else:
                                            data = _extract_sentinel_json(p.stdout, PROBE_SENTINEL)
                                            rest = _extract_sentinel_json(p.stdout, RESTORE_SENTINEL) or {}
                                            if p.returncode != 0:
                                                if not (isinstance(data, dict) and data.get("errors")):
                                                    transport_err = "guarded bench wrapper exited rc=%d: %s" % (p.returncode, (p.stderr or p.stdout).strip()[:200])
                                            if data is None:
                                                data = {"ok": False, "errors": [transport_err or "guarded bench test produced no report"]}
                                            data["driver_restored"] = rest.get("driver_restored")
                                            data["bound_driver"] = rest.get("bound_driver")
                                            data["driver_override"] = rest.get("driver_override")
                                            data["expected_driver_override"] = rest.get("expected_driver_override")
                                            data["nvidia_still_loaded"] = rest.get("nvidia_still_loaded")
                                            data["driver_restore_error"] = rest.get("error", "")
                                            data["outer_dmesg_ok"] = rest.get("outer_dmesg_ok")
                                            data["outer_new_xid_count"] = rest.get("outer_new_xid_count")
                                            data["outer_new_xids"] = rest.get("outer_new_xids") or []
                                            data["live_die_verified"] = rest.get("live_die_verified")
                                            data["live_die_id_sha256"] = rest.get("live_die_id_sha256", "")
                                            data["ref_snapshot_sha256"] = rest.get("ref_snapshot_sha256", "")
                                            data["driver_state"] = ds
                                            if want_die_check:
                                                if (
                                                    rest.get("live_die_verified") is True
                                                    and str(rest.get("live_die_id_sha256") or "").strip().lower() == ref_die_sha
                                                    and str(rest.get("ref_snapshot_sha256") or "").strip().lower() == ref_sha256
                                                ):
                                                    live_die_verified = True
                                                    live_die_sha = ref_die_sha
                                                else:
                                                    live_die_verified = False
                                                    live_die_sha = ""
                                                    die_msg = (
                                                        "REFUSED: live die-ID check inside guarded wrapper did not verify expected die %s"
                                                        % ref_die_sha
                                                    )
                                                    data.setdefault("errors", [])
                                                    if isinstance(data["errors"], list) and die_msg not in data["errors"]:
                                                        data["errors"].append(die_msg)
                                                    data["ok"] = False

    if transport_err:
        data.setdefault("errors", [])
        if isinstance(data["errors"], list) and transport_err not in data["errors"]:
            data["errors"].append(transport_err)
        data["ok"] = False

    ok, errs = evaluate_media_test_report(
        data,
        want_groups,
        require_ofa=(not bool(skip_ofa)),
        allow_ecc_disabled=bool(allow_ecc_disabled),
        expect_bdf=norm_bdf,
        expect_min_nvdec=min_nvdec_i,
        required_codecs=want_codecs,
        expect_ecc_gib=ecc_gib_i if not mock_json else 0,
        expect_ecc_patterns=ecc_pats_i if ("ecc" in want_groups and not mock_json) else 0,
        temp_driver_used=used_temp_driver,
    )

    receipt_path = ""
    receipt_sha = ""
    if explicit_receipt_path or save_receipt_dir:
        receipt_path, receipt_sha = save_media_test_receipt(
            save_receipt_dir or ".",
            card_label or "card",
            want_groups,
            ok,
            errs,
            data,
            die_id_sha256=live_die_sha,
            live_die_verified=live_die_verified,
            plan_sha256=plan_sha256,
            target=target_desc,
            temp_driver_used=used_temp_driver,
            explicit_path=explicit_receipt_path or None,
        )

    return {
        "pass": ok,
        "driver_not_loaded": bool(data.get("driver_not_loaded")),
        "temp_driver_used": used_temp_driver,
        "driver_restored": data.get("driver_restored"),
        "live_die_verified": live_die_verified,
        "die_id_sha256": live_die_sha,
        "plan_sha256": (plan_sha256 or "").strip().lower(),
        "groups": want_groups,
        "codecs": want_codecs,
        "errors": errs,
        "report": data,
        "receipt_path": receipt_path,
        "receipt_sha256": receipt_sha,
    }


def format_media_summary_lines(res: dict) -> list[str]:
    """Format a compact, operator-friendly multi-line summary of a media/ECC test result."""
    lines: list[str] = []
    ok = bool(res.get("pass"))
    rep = res.get("report") or {}
    gpu = rep.get("gpu") or {}
    if res.get("driver_not_loaded"):
        _is_refusal = any(str(e or "").lstrip().upper().startswith("REFUSED:") for e in (res.get("errors") or []))
        lines.append("MEDIA / ECC TEST: REFUSED" if _is_refusal else "MEDIA / ECC TEST: DRIVER NOT LOADED")
        ds = rep.get("driver_state") or {}
        if ds.get("bdf"):
            _cs = str(ds.get("cold_state") or "")
            if not _cs:
                if ds.get("dsov") == 1 and ds.get("en_sw") == 0:
                    _cs = "cold_boot"
                elif ds.get("dsov") == 0 and ds.get("dsov_permanent_rir"):
                    _cs = "permanent_rir_unlock"
                elif ds.get("dsov") == 0:
                    _cs = "live_hold_or_unverified"
            _cs_tag = (" state=%s" % _cs) if _cs else ""
            lines.append(
                "  Bench GPU: %s (%s) bound=%s DSOV=%s EN_SW=%s%s staged_mods=%s"
                % (
                    ds.get("bdf"), ds.get("pci_did") or "?", ds.get("bound_driver") or "none",
                    hex(ds["dsov"]) if isinstance(ds.get("dsov"), int) else "?",
                    hex(ds["en_sw"]) if isinstance(ds.get("en_sw"), int) else "?",
                    _cs_tag,
                    ds.get("staged_driver_dir") or ("system" if ds.get("system_nvidia_available") else "none"),
                )
            )
        if ds.get("cmdline_module_blacklist"):
            lines.append(
                "  Kernel cmdline block: module_blacklist= blocks %s (boot with modprobe.blacklist= or normal NVIDIA entry)"
                % ", ".join(ds.get("cmdline_module_blacklist") or [])
            )
    else:
        lines.append("MEDIA / ECC TEST: %s" % ("PASS" if ok else "FAIL"))
        if gpu:
            die_tag = " | die=LIVE-VERIFIED" if res.get("live_die_verified") else " | die=unverified (standalone)"
            lines.append(
                "  GPU:   %s (%s) | ID=%s | VBIOS=%s | %s MiB%s"
                % (gpu.get("name"), gpu.get("bdf"), gpu.get("pci_device_id"), gpu.get("vbios"), gpu.get("memory_mib"), die_tag)
            )
        nv = rep.get("nvdec")
        if isinstance(nv, dict):
            conc = nv.get("concurrent") or {}
            bar0 = nv.get("bar0") or {}
            codecs = ", ".join(
                "%s:%s(%d)" % (d.get("codec"), "OK" if d.get("bit_exact") else "FAIL", d.get("frames_decoded", 0))
                for d in (nv.get("decodes") or [])
            ) or "none"
            b0_s = (" | BAR0 active=%d/5" % bar0.get("active_engines", 0)) if bar0.get("sampled") else ""
            lines.append(
                "  NVDEC: %s | engines=%s | streams=%s/%s (%s frames) | %s%s"
                % (
                    "PASS" if nv.get("ok") else "FAIL",
                    nv.get("num_nvdecs", 0),
                    conc.get("passed", 0), conc.get("total", 0), conc.get("frames_decoded", 0),
                    codecs, b0_s,
                )
            )
        jp = rep.get("nvjpg")
        if isinstance(jp, dict):
            jcs = ", ".join(
                "%s(max=%s,mae=%s)" % (c.get("name"), c.get("max_diff"), c.get("mae"))
                for c in (jp.get("cases") or [])
            ) or "none"
            lines.append("  NVJPG: %s | hw_backend=%s | %s" % ("PASS" if jp.get("ok") else "FAIL", jp.get("hw_backend_ok"), jcs))
        of = rep.get("ofa")
        if isinstance(of, dict):
            if of.get("skipped"):
                lines.append("  OFA:   SKIPPED (--skip-ofa)")
            else:
                ocs = ", ".join(
                    "shift%s(err=%spx)" % (c.get("shift"), c.get("err_px"))
                    for c in (of.get("cases") or [])
                ) or "none"
                lines.append("  OFA:   %s | api=%s | %s" % ("PASS" if of.get("ok") else "FAIL", of.get("api_version") or "?", ocs))
        ec = rep.get("ecc")
        if isinstance(ec, dict):
            sw = ec.get("sweep") or {}
            post_d = ec.get("post") or {}
            b0_e = ec.get("bar0_hw_ecc") if isinstance(ec.get("bar0_hw_ecc"), dict) else {}
            if b0_e.get("sampled"):
                if isinstance(b0_e.get("fbpa_live_count"), int) and b0_e.get("fbpa_live_count", 0) > 0:
                    b0_tag = " | BAR0_HW_ECC=DRAM:%d/FBPA:%d/%d" % (
                        1 if b0_e.get("ecc_dram_enabled") else 0,
                        int(b0_e.get("fbpa_enabled_count") or 0),
                        int(b0_e.get("fbpa_live_count") or 0),
                    )
                else:
                    b0_tag = " | BAR0_HW_ECC=DRAM:%d/FBPA:%d" % (
                        1 if b0_e.get("ecc_dram_enabled") else 0,
                        1 if b0_e.get("fbpa_master_en") else 0,
                    )
            elif _is_cmp_did(str(gpu.get("pci_device_id") or "")) and str(ec.get("ecc_current") or "").strip().lower() == "enabled":
                b0_tag = " | BAR0_HW_ECC=UNSAMPLED"
            else:
                b0_tag = ""
            rm_val = post_d.get("remapped_fail", "?")
            if _is_cmp_did(str(gpu.get("pci_device_id") or "")) and _is_na_telemetry(rm_val):
                rm_disp = "N/A(CMP)"
            else:
                rm_disp = str(rm_val)
            lines.append(
                "  ECC:   %s | mode=%s->%s%s | sweep=%s GiB (%sx%s GiB) in %ss -> %s GiB/s | uncorr=%s/%s corr=%s/%s remap_fail=%s"
                % (
                    "PASS" if ec.get("ok") else "FAIL",
                    ec.get("ecc_current") or "?",
                    ec.get("ecc_post_current") or post_d.get("ecc_current") or "?",
                    b0_tag,
                    sw.get("total_gib", 0), sw.get("patterns", 0), sw.get("gib_per_pattern", 0),
                    sw.get("elapsed_s", "?"), sw.get("bandwidth_gibs", "?"),
                    post_d.get("uncorr_dram", "?"), post_d.get("uncorr_sram", "?"),
                    post_d.get("corr_dram", "?"), post_d.get("corr_sram", "?"),
                    rm_disp,
                )
            )
        outer_note = ""
        if res.get("temp_driver_used"):
            outer_note = " | outer_xids=%s (ok=%s) | pci-stub restored=%s" % (
                rep.get("outer_new_xid_count", "?"), rep.get("outer_dmesg_ok"), res.get("driver_restored"),
            )
        lines.append(
            "  Xids:  %s new (dmesg_ok=%s)%s"
            % (rep.get("new_xid_count", "?"), rep.get("dmesg_ok"), outer_note)
        )
    if res.get("receipt_path"):
        lines.append("  Receipt: %s (sha256=%s...)" % (res["receipt_path"], (res.get("receipt_sha256") or "")[:12]))
    for e in (res.get("errors") or []):
        lines.append("  ERROR: %s" % e)
    return lines


# ------------------------------------------------------------------ CLI entry point

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cimp media", description="In-app GA100 NVDEC / NVJPG / OFA / HBM2e ECC verifier")
    sub = ap.add_subparsers(dest="media_cmd", required=True)

    p = sub.add_parser("test", help="run real hardware NVDEC video decode, NVJPG image decode, OFA optical flow, and HBM2e ECC sweep tests")
    p.add_argument("--card", default="", help="card label (used in receipt filename and burnstate checks)")
    p.add_argument("--groups", default="nvdec,nvjpg_ofa", help="comma-separated groups: nvdec, nvjpg_ofa, ecc, media, or all")
    p.add_argument("--codecs", default="h264,hevc", help="comma-separated required NVDEC codecs: h264, hevc, vp9 (default h264,hevc)")
    p.add_argument("--bdf", default="", help="target PCI BDF (DDDD:BB:DD.F); required on multi-GA100 hosts")
    p.add_argument("--local", action="store_true", help="run on this local machine instead of the configured bench host")
    p.add_argument("--host", default="", help="run over SSH on another host with NVIDIA driver loaded (e.g. root@gpu-host)")
    p.add_argument("--temp-driver", action="store_true", help="on a cold-boot (DSOV=1, EN_SW=0) pci-stub bench, temporarily load nvidia/nvidia-uvm and restore pci-stub on exit")
    p.add_argument("--driver-dir", default="", help="directory holding nvidia.ko + nvidia-uvm.ko (or 'system' for modprobe) for --temp-driver")
    p.add_argument("--skip-ofa", action="store_true", help="skip OFA optical-flow check (test NVJPG only for nvjpg_ofa)")
    p.add_argument("--streams", type=int, default=0, help="concurrent NVDEC decode streams (0 = match required/detected NVDEC count)")
    p.add_argument("--duration", type=float, default=2.0, help="synthetic test clip duration in seconds (1..10, default 2.0)")
    p.add_argument("--ecc-gib", type=int, default=0, help="GiB per pattern for HBM2e ECC sweep (0 = auto up to 75 GiB)")
    p.add_argument("--ecc-patterns", type=int, default=4, help="number of HBM2e sweep patterns (1..6, default 4)")
    p.add_argument("--allow-ecc-disabled", action="store_true", help="allow HBM2e sweep to pass when HW ECC mode is Disabled (or N/A on CMP firmware)")
    p.add_argument("--expect-min-nvdec", type=int, default=0, help="minimum NVDEC engines required (0 = derive from --plan/--snapshot, else 1)")
    p.add_argument("--fetch-ffmpeg", action="store_true", help="download and stage static CUDA ffmpeg from GitHub BtbN/FFmpeg-Builds if missing (skips y/N prompt)")
    p.add_argument("--no-fetch-ffmpeg", action="store_true", help="never prompt to download or stage static ffmpeg when missing")
    p.add_argument("--ffmpeg-url", default="", help="optional HTTPS mirror URL for static Linux x86_64 ffmpeg .tar.xz archive")
    p.add_argument("--snapshot", default="", help="optional post-burn snapshot path for live bench die-ID authentication")
    p.add_argument("--plan", default="", help="optional locked plan path to derive required NVDEC engines and bind plan_sha256")
    p.add_argument("--save-receipt", default="", help="explicit path for mode-0600 JSON receipt")
    p.add_argument("--mock-json", default="", help="evaluate a saved probe JSON offline (for testing)")
    p.add_argument("--json", action="store_true", help="print full JSON result")

    pf = sub.add_parser("fetch-ffmpeg", help="download static CUDA-capable Linux x86_64 ffmpeg (integrity-checked against upstream checksums.sha256) and optionally stage")
    pf.add_argument("--cache-dir", default="", help="local cache directory (default ~/.config/cimp/tools/ffmpeg)")
    pf.add_argument("--url", default="", help="HTTPS URL of static ffmpeg .tar.xz archive (default newest BtbN FFmpeg-Builds static GPL release)")
    pf.add_argument("--checksums-url", default="", help="HTTPS URL of checksums.sha256 manifest")
    pf.add_argument("--sha256", default="", help="explicit 64-hex expected archive SHA-256 digest")
    pf.add_argument("--push-bench", action="store_true", help="also stage the verified binary to the configured bench over SSH")
    pf.add_argument("--push-host", default="", help="also stage the verified binary to user@host over SSH")
    pf.add_argument("--force", action="store_true", help="re-download even if already cached")
    pf.add_argument("--json", action="store_true", help="print JSON result")
    return ap


def main(cimp_mod=None, profile: str = "default", argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.media_cmd == "test":
        eff = None
        cards = None
        save_dir = ""
        card_label = a.card
        if cimp_mod is not None and not a.mock_json:
            eff, _src, cards = cimp_mod.resolve(profile)
            if not card_label:
                card_label = eff.get("card") or "card"
            save_dir = str(eff.get("log_dir") or "")
        plan_sha = ""
        if a.plan and os.path.isfile(a.plan):
            try:
                plan_sha = ca.sha256_file(a.plan)
            except OSError:
                plan_sha = ""
        min_nv = int(a.expect_min_nvdec) if int(a.expect_min_nvdec or 0) > 0 else expected_nvdec_engines(a.plan, a.snapshot)
        try:
            res = run_media_test(
                cimp_mod, profile,
                card_label=card_label,
                groups=a.groups,
                codecs=a.codecs,
                bdf=a.bdf,
                local=bool(a.local),
                host=a.host,
                temp_driver=bool(a.temp_driver),
                driver_dir=a.driver_dir,
                skip_ofa=bool(a.skip_ofa),
                streams=a.streams,
                duration=a.duration,
                ecc_gib=a.ecc_gib,
                ecc_patterns=a.ecc_patterns,
                allow_ecc_disabled=bool(a.allow_ecc_disabled),
                expect_min_nvdec=min_nv,
                auto_fetch_ffmpeg=bool(a.fetch_ffmpeg and not a.no_fetch_ffmpeg),
                confirm_fetch_ffmpeg=(
                    _prompt_cli_fetch_ffmpeg
                    if (
                        not a.fetch_ffmpeg
                        and not a.no_fetch_ffmpeg
                        and not a.json
                        and not _auto_fetch_disabled()
                        and sys.stdin.isatty()
                        and sys.stdout.isatty()
                    )
                    else None
                ),
                ffmpeg_url=a.ffmpeg_url,
                mock_json=a.mock_json,
                eff=eff,
                cards=cards,
                snapshot_path=a.snapshot,
                plan_sha256=plan_sha,
                save_receipt_dir="" if a.mock_json else save_dir,
                explicit_receipt_path=a.save_receipt,
            )
        except ValueError as e:
            if a.json:
                print(json.dumps({"pass": False, "errors": [str(e)]}, indent=2, sort_keys=True))
            else:
                print("MEDIA / ECC TEST: REFUSED")
                print("  ERROR: %s" % e)
            return 2
        if a.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            for ln in format_media_summary_lines(res):
                print(ln)
        return 0 if res.get("pass") else 1
    if a.media_cmd == "fetch-ffmpeg":
        try:
            meta = ensure_ffmpeg(
                cache_dir=a.cache_dir or None,
                url=a.url,
                checksums_url=a.checksums_url,
                expected_sha256=a.sha256,
                force=bool(a.force),
                log=(lambda _m: None) if a.json else (lambda m: print(m, file=sys.stderr)),
            )
            if a.push_bench:
                if cimp_mod is None:
                    raise ValueError("REFUSED: --push-bench requires cimp profile context")
                eff, _src, cards = cimp_mod.resolve(profile)
                _gen_b, env_b, batch_b = cimp_mod.bench_env(profile, eff, cards)
                ok_s, rpath, why_s = stage_ffmpeg_to_bench(
                    batch_b, env_b, meta["path"],
                    log=(lambda _m: None) if a.json else (lambda m: print(m, file=sys.stderr)),
                )
                if not ok_s:
                    raise ValueError("bench staging failed: %s" % why_s)
                meta["staged_bench_path"] = rpath
            if a.push_host:
                ok_s, rpath, why_s = stage_ffmpeg_to_host(
                    a.push_host, meta["path"],
                    log=(lambda _m: None) if a.json else (lambda m: print(m, file=sys.stderr)),
                )
                if not ok_s:
                    raise ValueError("host staging failed: %s" % why_s)
                meta["staged_host_path"] = rpath
        except (OSError, ValueError, urllib.error.URLError, tarfile.TarError, lzma.LZMAError) as e:
            if a.json:
                print(json.dumps({"ok": False, "error": str(e)}, indent=2, sort_keys=True))
            else:
                print("FETCH FFMPEG: FAILED")
                print("  ERROR: %s" % e)
            return 1
        meta["ok"] = True
        if a.json:
            print(json.dumps(meta, indent=2, sort_keys=True))
        else:
            print("FETCH FFMPEG: OK")
            print("  Path:   %s (%s MiB, sha256=%s...)" % (meta["path"], round(meta["size"] / (1024 * 1024), 1), meta["sha256"][:16]))
            if meta.get("version"):
                print("  Build:  %s" % meta["version"])
            if meta.get("staged_bench_path"):
                print("  Bench:  %s" % meta["staged_bench_path"])
            if meta.get("staged_host_path"):
                print("  Host:   %s" % meta["staged_host_path"])
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
