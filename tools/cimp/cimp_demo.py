#!/usr/bin/env python3
"""Offline isolated SIMULATED EXAMPLE for CiMP AIO TUI and Mission Control Observer.

Walks through a synthetic CMP 170HX 8 GB -> 80 GiB Green Core conversion example
using the real TUI stages and real Observer (intake -> hunt -> hold -> burn -> verify).

Hard isolation (enforced at env, PATH, socket, file-open, and subprocess layers):
- Temporary state directory only (cleaned up on exit).
- Unable to reach SSH, serial, IPMI, WoL, /dev/mem, telemetry, or real profiles/burnstate.
- Zero serials, UUIDs, ECIDs, or real LAN IPs anywhere in the example data.
"""
from __future__ import annotations

import argparse
import atexit
import builtins
import copy
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent

DEMO_PROFILE = "demo"
DEMO_CARD = "demo_a1"
DEMO_HOST = "192.0.2.42"
DEMO_MAC = "00:00:5e:00:53:42"
DEMO_BDF = "0000:01:00.0"
DEMO_RUN_NAME = "demo-sim-run"
DEMO_SYNTH_DIE_SHA = "0000000000000000"
DEMO_BANNER_TEXT = "SIMULATED EXAMPLE - OFFLINE DEMO (NO LIVE HARDWARE)"

DEMO_SCENES: tuple[dict[str, Any], ...] = (
    {
        "id": "intake",
        "index": 1,
        "stage": 2,
        "title": "Cold Intake & Fuse Plan (CMP 170HX 8 GB -> 80 GiB Green Core)",
        "summary": "Cold snapshot loaded (70 -> 126 SM, 8 -> 80 GiB HBM2e, PCIe Gen1 -> Gen4); 15-row Green Core plan locked.",
    },
    {
        "id": "hunt",
        "index": 2,
        "stage": 4,
        "title": "Adaptive Glitch Hunt (388 mV -> 381 mV stall -> 375 mV)",
        "summary": "Adaptive trough hunter sweeping slow-edge voltages (388 mV under, 381 mV stall wall, probing 375 mV at td=60).",
    },
    {
        "id": "hold",
        "index": 3,
        "stage": 5,
        "title": "Goldilocks Hold & Pre-Burn Gates (DSOV=0 CRC=0x55 PLM=0xffffffff)",
        "summary": "Verified DSOV-0 write window held at 375 mV / td=60; all 5 active pre-burn gates PASS and ready for Stage 6.",
    },
    {
        "id": "burn",
        "index": 4,
        "stage": 6,
        "title": "Guarded OTP Fuse Burn (15/15 Green Core rows ready & programmed)",
        "summary": "All 15 planned Green Core OTP rows (251..265) ready in launcher and programmed cleanly in example journal.",
    },
    {
        "id": "verify",
        "index": 5,
        "stage": 7,
        "title": "Cold Verify & 80 GiB HBM Stress Test (Green Core PASS / CLEAN)",
        "summary": "Cold reboot verified (0x20c2, 126/126 SM, 8/8 GPC, 80 GiB 10/12 FBP, Gen4); 80 GiB HBM CLEAN (500 iters).",
    },
)
SCENE_BY_ID = {s["id"]: idx for idx, s in enumerate(DEMO_SCENES)}

FORBIDDEN_TOOLS: frozenset[str] = frozenset((
    "ssh", "scp", "sftp", "sshpass", "rsync", "ssh-keyscan", "ssh-keygen",
    "ipmitool", "wakeonlan", "etherwake", "wol",
    "nvflash", "nvflashk", "nvidia-smi", "setpci", "lspci",
    "modprobe", "rmmod", "insmod", "kmod",
    "curl", "wget", "ping", "ping6", "ip", "arp", "arping", "nc", "ncat", "socat",
    "screen", "tmux", "picotool", "mpremote", "stty", "memtest_vulkan",
))

_FORBIDDEN_DEV_PREFIXES: tuple[str, ...] = (
    "/dev/mem",
    "/dev/kmem",
    "/dev/port",
    "/dev/ttyACM",
    "/dev/ttyUSB",
    "/dev/serial",
    "/dev/ipmi",
    "/dev/nvidia",
    "/sys/bus/pci",
    "/sys/devices/pci",
    "/var/lib/cimp",
    "/run/lock/vfi-burn",
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset(("127.0.0.1", "::1", "localhost"))
_LOOPBACK_URL_RE = re.compile(r"^http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}/?$")

# Embedded clean synthetic GA100 8GB pre-burn snapshot (zero serials, UUIDs, or ECIDs).
_SYNTH_PREBURN_JSON = '{"aliases":{},"aliases_zero":17,"bdf":"0000:01:00.0","identity":{"device":"0x20c2","driver":null,"vendor":"0x10de"},"label":"demo_a1","pci_command":"0x6","per_gpc":{"pes_status":["0x0","0x0","0x0","0x0","0x0","0x0","0x0","0x0"],"reconfig_override":["0x0","0x0","0x0","0x0","0x0","0x0","0x0","0x0"],"tpc_defective":["0x0","0x0","0x0","0x0","0x0","0x1","0x0","0x0"],"tpc_disable":["0xff","0xff","0x1","0x1","0xff","0x1","0x1","0x1"],"tpc_reconfig":["0x0","0x0","0x0","0x0","0x0","0x0","0x0","0x0"],"tpc_status":["0xff","0xff","0x1","0x1","0xff","0x1","0x1","0x1"]},"regs":{"CRC_STATUS":"0x00000055","DEBUGCTRL":"0x00000000","DEVIDA":"0x000020c2","DSOV":"0x00000001","EFP":"0x00000000","EN_SW_OVERRIDE":"0x00000000","FBIO_DEFECTIVE":"0x00c03000","FBIO_DISABLE":"0x00c0330c","FBPA_DEFECTIVE":"0x00c03000","FBP_DEFECTIVE":"0x00000840","FBP_DISABLE":"0x00000852","FBP_R_820368":"0x00c0330c","FBP_STATUS":"0x00000852","FB_CFG1_9a0204":"0x02449000","FB_LMR_100ce0":"0x0000020b","FPF_824314":"0x00000000","FUSEADDR":"0x00000000","FUSECTRL":"0xe0040000","GFW_BOOT_118234":"0x000000ff","GPC_DEFECTIVE":"0x00000000","GPC_DISABLE":"0x00000013","GPC_STATUS":"0x00000013","IFF_RECORD":"0x01fb01e8","OPT_DISABLE_GEN3_SPEED":"0x00000001","OPT_PCIE_BOOT_GEN23_DIS":"0x00000001","OPT_PCIE_BOOT_GEN3_DIS":"0x00000001","OPT_PCIE_MAGIC_BITS_D":"0x16680000","PES_DEFECTIVE":"0x00000000","PES_DISABLE":"0x0000703f","PLM_e0":"0x00000000","PLM_f4":"0x00000000","PLM_f8":"0x00000000","PLM_fc":"0x00000000","PMC_BOOT_0":"0x170000a1","ROP_L2_DEFECTIVE":"0x00c03000","ROP_L2_DISABLE":"0x00c0330c","R_82007c":"0x00000000","R_820088":"0x00000000","SBFE":"0x00000001","WDATA_WR_SECURE":"0x00000000"},"row_read_watch":["CRC_STATUS","DEBUGCTRL","DSOV","EFP","EN_SW_OVERRIDE","FBIO_DEFECTIVE","FBIO_DISABLE","FBPA_DEFECTIVE","FBP_DEFECTIVE","FBP_DISABLE","FBP_R_820368","FBP_STATUS","GPC_DEFECTIVE","GPC_DISABLE","GPC_STATUS","IFF_RECORD","OPT_DISABLE_GEN3_SPEED","OPT_PCIE_BOOT_GEN23_DIS","OPT_PCIE_BOOT_GEN3_DIS","OPT_PCIE_MAGIC_BITS_D","PES_DEFECTIVE","PES_DISABLE","PMC_BOOT_0","ROP_L2_DEFECTIVE","ROP_L2_DISABLE","SBFE","TPC_DEFECTIVE_0","TPC_DEFECTIVE_1","TPC_DEFECTIVE_2","TPC_DEFECTIVE_3","TPC_DEFECTIVE_4","TPC_DEFECTIVE_5","TPC_DEFECTIVE_6","TPC_DEFECTIVE_7","TPC_DISABLE_0","TPC_DISABLE_1","TPC_DISABLE_2","TPC_DISABLE_3","TPC_DISABLE_4","TPC_DISABLE_5","TPC_DISABLE_6","TPC_DISABLE_7","TPC_STATUS_0","TPC_STATUS_1","TPC_STATUS_2","TPC_STATUS_3","TPC_STATUS_4","TPC_STATUS_5","TPC_STATUS_6","TPC_STATUS_7"],"rows":["0x00000000","0xd86e9ff7","0x4be18e64","0x00000000","0x864fa582","0x78e34493","0x00000000","0xeb59a4c9","0x01d697ce","0x00000000","0xd88e45fc","0xaacec485","0x00000000","0x6b0cb30b","0xb877c5e8","0x00000000","0x96d9d2a6","0xab5174e7","0x00000000","0x20c5ff3d","0x2e407332","0x00000000","0x5b3b6a00","0xee985239","0x00000000","0x8bde19df","0xdaed262c","0x00000000","0xc7ef368a","0x3c3474fb","0x00000000","0x50950f71","0x5c923156","0x00000000","0x21ec0ec4","0x8d9a31ad","0x00000000","0x33768873","0xc2fd5330","0x00000000","0x362e152e","0x2ba738cf","0x00000000","0x249ce965","0x8f0a563a","0x00000000","0x3bac5848","0x7af7b6e1","0x00000000","0x83db72c7","0x4e52b0f4","0x00000000","0x94a17292","0x28927463","0x00000000","0x3e976119","0x386025de","0x00000000","0xfc8f2a8c","0x9c33f5d5","0x00000000","0x21d80cdb","0xc94a6378","0x00000000","0x052512b6","0x2b409bb7","0x00000000","0xa6d60a8d","0x3667a442","0x00000000","0x72f22990","0x6f25c289","0x00000000","0x0e114aaf","0x74784ebc","0x00000000","0x4389799a","0xcbb1e2cb","0x00000000","0xbcb639c1","0x8b759566","0x00000000","0x9981b954","0x8dabb0fd","0x00000000","0xf1d9e043","0xd2eb16c0","0x00000000","0xa777eb3e","0x87b03d9f","0x00000000","0xfcd502b5","0x9a837d4a","0x00000000","0xa9fcfdd8","0xa3201531","0x00000000","0x93c64197","0x65301f84","0x00000000","0x41166ba2","0xeca36033","0x00000000","0xb1033969","0x6a139fee","0x00000000","0xb4b9db1c","0x278d0325","0x00000000","0xe800a2ab","0x35178d08","0x00000000","0x146bbec6","0x5924be87","0x00000000","0x5df971dd","0x31d50152","0x00000000","0x60e8f520","0xf4a04ed9","0x00000000","0xf05cf77f","0x5638434c","0x00000000","0x378368aa","0xca538c9b","0x00000000","0x82cc0011","0x37076576","0x00000000","0x7999afe4","0x885f8c4d","0x00000000","0x602cf413","0x3f33e650","0x00000000","0x5751ad4e","0xe8e8be6f","0x00000000","0xfe1ef805","0xbb9f505a","0x00000000","0xab7e2f68","0x899c0f81","0x00000000","0xb7d40c67","0x9fbada14","0x00000000","0xe75790b2","0x4a0b0803","0x00000000","0x2d1a2db9","0x842a05fe","0x00000000","0x976f57ac","0xe226ec75","0x00000000","0x4c1b747b","0x17504298","0x00000000","0x0006d6d6","0x97e2dd57","0x00000000","0x981d352d","0x38718a62","0x00000000","0x1db0ccb0","0x82c4f729","0x00000000","0x6d46204f","0xf0ce03dc","0x00000000","0xafe603ba","0x15ee726b","0x00000000","0xc1336261","0xa2e0a186","0x00000000","0x85f4f274","0xa4e2c39d","0x00000000","0xa1e4c3e3","0xc6a8c1e0","0x00000000","0x43745b5e","0xb515bb3f","0x00000000","0x6847c955","0x92a6cf6a","0x00000000","0xe820ecf8","0x1e08a5d1","0x00000000","0xa969d337","0xb3f3e0a4","0x00000000","0xc7cde1c2","0xab7e6bd3","0x00000000","0x59193e09","0xe49c580e","0x00000000","0xf9d0a03c","0x190eb1c5","0x00000000","0xba7d824b","0x76258428","0x00000000","0xcc0f5ae6","0x441ff827","0x00000000","0x96ee547d","0xf6e63f72","0x00000000","0x249ab040","0x4910bb79","0x00000000","0x3111c51f","0xa39a906c","0x00000000","0x257a4aca","0x5a17943b","0x00000501","0x429104c1","0xf8ff0201","0x070209c2","0x01000080","0x98670141","0x66010181","0x019801c1","0xf89e0201","0xfc0502c1","0x0fff0301","0xf8080341","0x080f0381","0xf80803c1","0x03810401","0x0a080441","0x429004c1","0x19860501","0x04600541","0x12340581","0x0fef05c1","0x41840942","0x41840982","0x078209c2","0xa0000b82","0x00590bc2","0x00e40c42","0x1f3e1382","0x00ff0283","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0x00000000","0xe9e9e9e8","0xeaeaeae9","0xebebebea","0xecececeb","0xedededec","0xeeeeeeed","0xefefefee","0xf0f0f0ef","0xf1f1f1f0","0xf2f2f2f1","0xf3f3f3f2","0xf4f4f4f3","0xf5f5f5f4","0xf6f6f6f5","0xf7f7f7f6","0xf8f8f8f7","0xf9f9f9f8","0xfafafaf9","0xfbfbfbfa","0xfcfcfcfb","0x00000000","0x00000000","0x00000000","0x00000000"],"rows_match":true,"rows_nonzero":197,"sm_ceiling_nondefective":126,"sm_status_now":70,"state_unchanged_by_row_read":true,"utc":"2026-12-24T00:00:00Z","verdict":"under/stock (DSOV=1)","warnings":[]}'


def _iso_utc(epoch_s: float) -> str:
    return datetime.datetime.fromtimestamp(float(epoch_s), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hms_utc(epoch_s: float) -> str:
    return datetime.datetime.fromtimestamp(float(epoch_s), tz=datetime.timezone.utc).strftime("%H:%M:%S")


def _norm_abs(path: Any) -> str:
    try:
        s = os.fsdecode(path)
    except (TypeError, ValueError):
        return ""
    if not s:
        return ""
    return os.path.normpath(os.path.abspath(s))


class DemoIsolationGuard:
    """Context manager locking process env, PATH, sockets, file opens, and subprocesses for offline demo."""

    def __init__(self, *, allow_browser_open: bool = False) -> None:
        self.allow_browser_open = bool(allow_browser_open)
        self.tmp_root: Path | None = None
        self.stub_bin: Path | None = None
        self._real_home = os.path.normpath(os.path.expanduser("~"))
        self._real_cimp_cfg = os.path.join(self._real_home, ".config", "cimp")
        self._real_ssh_dir = os.path.join(self._real_home, ".ssh")
        _orig_cc = (os.environ.get("CIMP_CONFIG") or "").strip()
        self._real_cimp_cfg_file = _norm_abs(os.path.expanduser(_orig_cc)) if (_orig_cc and _orig_cc != "/dev/null") else ""
        self._orig_env: dict[str, str | None] = {}
        self._orig_socket_connect = socket.socket.connect
        self._orig_socket_connect_ex = socket.socket.connect_ex
        self._orig_socket_sendto = socket.socket.sendto
        self._orig_socket_sendmsg = getattr(socket.socket, "sendmsg", None)
        self._orig_builtin_open = builtins.open
        self._orig_io_open = io.open
        self._orig_os_open = os.open
        self._orig_popen = subprocess.Popen
        self._active = False

    def _cleanup_tmp(self) -> None:
        if self.tmp_root is not None:
            try:
                shutil.rmtree(self.tmp_root, ignore_errors=True)
            except Exception:
                pass
            self.tmp_root = None

    def _is_forbidden_path(self, raw_path: Any) -> str:
        if isinstance(raw_path, int):
            return ""
        p = _norm_abs(raw_path)
        if not p:
            return ""
        for pfx in _FORBIDDEN_DEV_PREFIXES:
            if p == pfx or p.startswith(pfx + "/") or p.startswith(pfx):
                if pfx.startswith("/dev/tty") or pfx.startswith("/dev/nvidia") or pfx.startswith("/dev/ipmi") or pfx.startswith("/run/lock/vfi-burn"):
                    return f"SIMULATED EXAMPLE isolation blocked hardware/lock path: {p}"
                if p == pfx or p.startswith(pfx + "/"):
                    return f"SIMULATED EXAMPLE isolation blocked hardware/state path: {p}"
        if self.tmp_root is not None:
            tmp_s = str(self.tmp_root)
            if p == tmp_s or p.startswith(tmp_s + "/"):
                return ""
        for priv in (self._real_cimp_cfg, self._real_ssh_dir, self._real_cimp_cfg_file):
            if priv and (p == priv or p.startswith(priv + "/")):
                return f"SIMULATED EXAMPLE isolation blocked real user config path: {p}"
        return ""

    def _check_addr(self, address: Any) -> None:
        if isinstance(address, (str, bytes)):
            return
        if isinstance(address, tuple) and address:
            host = str(address[0] or "").strip()
            if host in _LOOPBACK_HOSTS:
                return
            raise PermissionError(f"SIMULATED EXAMPLE isolation blocked non-loopback network target: {host!r}")

    def _check_subprocess_args(self, args: Any) -> None:
        if isinstance(args, (str, bytes)):
            txt = args.decode("utf-8", errors="replace") if isinstance(args, bytes) else args
            toks = txt.strip().split()
            prog = os.path.basename(toks[0]) if toks else ""
        elif isinstance(args, (list, tuple)) and args:
            toks = [os.fsdecode(x) for x in args]
            prog = os.path.basename(toks[0])
        else:
            toks = []
            prog = ""
        if prog in FORBIDDEN_TOOLS:
            raise PermissionError(f"SIMULATED EXAMPLE isolation blocked external tool: {prog}")
        if self.allow_browser_open and prog in ("wslview", "cmd.exe", "explorer.exe", "xdg-open", "open"):
            url = next((t for t in reversed(toks) if t.startswith("http://")), "")
            if not _LOOPBACK_URL_RE.match(url):
                raise PermissionError(f"SIMULATED EXAMPLE isolation blocked non-loopback browser URL: {url!r}")
            return
        if prog in ("wslview", "cmd.exe", "explorer.exe", "xdg-open", "open"):
            raise PermissionError(f"SIMULATED EXAMPLE isolation blocked browser launcher: {prog}")

    def __enter__(self) -> "DemoIsolationGuard":
        self.tmp_root = Path(tempfile.mkdtemp(prefix="cimp-demo-"))
        os.chmod(self.tmp_root, 0o700)
        atexit.register(self._cleanup_tmp)

        self.stub_bin = self.tmp_root / "blocked-bin"
        self.stub_bin.mkdir(parents=True, exist_ok=True, mode=0o700)
        for tool in sorted(FORBIDDEN_TOOLS):
            st_p = self.stub_bin / tool
            st_p.write_text(
                f"#!/bin/sh\necho 'SIMULATED EXAMPLE isolation: {tool} is disabled in offline demo' >&2\nexit 126\n",
                encoding="utf-8",
            )
            os.chmod(st_p, 0o700)

        demo_home = self.tmp_root / "home"
        demo_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        demo_cfg = self.tmp_root / "config" / "config.json"
        demo_state = self.tmp_root / "bench-state"
        demo_state.mkdir(parents=True, exist_ok=True, mode=0o700)
        demo_run = self.tmp_root / "run"
        demo_run.mkdir(parents=True, exist_ok=True, mode=0o700)

        env_updates = {
            "HOME": str(demo_home),
            "CIMP_CONFIG": str(demo_cfg),
            "CIMP_BENCH_STATE_DIR": str(demo_state),
            "CIMP_NO_TELEMETRY": "1",
            "CIMP_TELEMETRY": "0",
            "DO_NOT_TRACK": "1",
            "CIMP_TELEMETRY_URL": "",
            "CIMP_SSH_PASSWORD": "",
            "XDG_RUNTIME_DIR": str(demo_run),
            "PATH": str(self.stub_bin) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
        }
        for k, v in env_updates.items():
            self._orig_env[k] = os.environ.get(k)
            if v == "":
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

        guard = self

        def _guarded_connect(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._check_addr(address)
            return guard._orig_socket_connect(sock, address)

        def _guarded_connect_ex(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._check_addr(address)
            return guard._orig_socket_connect_ex(sock, address)

        def _guarded_sendto(sock, data, *args):
            if sock.family in (socket.AF_INET, socket.AF_INET6) and args:
                guard._check_addr(args[-1])
            return guard._orig_socket_sendto(sock, data, *args)

        def _guarded_sendmsg(sock, buffers, ancdata=(), flags=0, address=None):
            if address is not None and sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._check_addr(address)
            assert guard._orig_socket_sendmsg is not None
            return guard._orig_socket_sendmsg(sock, buffers, ancdata, flags, address)

        def _guarded_open(file, *args, **kwargs):
            why = guard._is_forbidden_path(file)
            if why:
                raise PermissionError(why)
            return guard._orig_builtin_open(file, *args, **kwargs)

        def _guarded_io_open(file, *args, **kwargs):
            why = guard._is_forbidden_path(file)
            if why:
                raise PermissionError(why)
            return guard._orig_io_open(file, *args, **kwargs)

        def _guarded_os_open(path, flags, *args, **kwargs):
            why = guard._is_forbidden_path(path)
            if why:
                raise PermissionError(why)
            return guard._orig_os_open(path, flags, *args, **kwargs)

        class _GuardedPopen(self._orig_popen):
            def __init__(popen_self, args, *pargs, **pkwargs):
                guard._check_subprocess_args(args)
                super().__init__(args, *pargs, **pkwargs)

        socket.socket.connect = _guarded_connect
        socket.socket.connect_ex = _guarded_connect_ex
        socket.socket.sendto = _guarded_sendto
        if self._orig_socket_sendmsg is not None:
            socket.socket.sendmsg = _guarded_sendmsg
        builtins.open = _guarded_open
        io.open = _guarded_io_open
        os.open = _guarded_os_open
        subprocess.Popen = _GuardedPopen
        self._active = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._active:
            socket.socket.connect = self._orig_socket_connect
            socket.socket.connect_ex = self._orig_socket_connect_ex
            socket.socket.sendto = self._orig_socket_sendto
            if self._orig_socket_sendmsg is not None:
                socket.socket.sendmsg = self._orig_socket_sendmsg
            builtins.open = self._orig_builtin_open
            io.open = self._orig_io_open
            os.open = self._orig_os_open
            subprocess.Popen = self._orig_popen
            self._active = False
        for k, orig in self._orig_env.items():
            if orig is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = orig
        self._orig_env.clear()
        self._cleanup_tmp()


def _demo_repo_head() -> str:
    try:
        head_p = REPO / ".git" / "HEAD"
        if head_p.is_file():
            ref = head_p.read_text(encoding="utf-8", errors="ignore").strip()
            if ref.startswith("ref: "):
                ref_p = REPO / ".git" / ref[5:].strip()
                if ref_p.is_file():
                    sha = ref_p.read_text(encoding="utf-8", errors="ignore").strip()
                    if re.fullmatch(r"[0-9a-fA-F]{7,40}", sha):
                        return sha[:12].lower()
            elif re.fullmatch(r"[0-9a-fA-F]{7,40}", ref):
                return ref[:12].lower()
    except OSError:
        pass
    return "sim0example0"


def _make_demo_snapshots_and_plan() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], bytes]:
    """Return (preburn_snap, postburn_snap, plan_dict, plan_bytes) with zero real IDs.

    The post-burn snapshot matches the exact 15-row Green Core plan outcome (0x20c2,
    126/126 SMs, 8/8 GPCs, 80 GiB / 10/12 FBPs, PCIe Gen4 x16, zero replay mismatches).
    """
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp_plan as cp  # noqa: E402

    pre = json.loads(_SYNTH_PREBURN_JSON)
    pre["die_id_sha256"] = DEMO_SYNTH_DIE_SHA
    with tempfile.TemporaryDirectory(prefix="cimp-demo-plan-") as td:
        sp = Path(td) / "pre.json"
        sp.write_text(json.dumps(pre, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        info = cp.inspect_snapshot(str(sp))
        groups = {g: (g in cp.PROVEN_GROUPS) for g in cp.ALL_BURNABLE_GROUPS}
        prev = cp.preview_plan_for_groups(info, groups)
        if prev.get("state") != "ok" or not prev.get("plan_bytes"):
            raise RuntimeError(f"demo plan preview failed: {prev.get('detail')}")
        plan_bytes = prev["plan_bytes"]
        plan_dict = prev["plan"]

    post = copy.deepcopy(pre)
    post["identity"]["device"] = "0x20c2"
    rows = list(post["rows"])
    for rec in plan_dict["records"]:
        ridx = int(rec["row"])
        rows[ridx] = "0x%08x" % int(rec["word"])
    post["rows"] = rows
    post["rows_nonzero"] = sum(1 for x in rows if int(x, 16) != 0)
    post["sm_status_now"] = 126
    post["per_gpc"]["tpc_disable"] = ["0x0", "0x0", "0x0", "0x0", "0x0", "0x1", "0x0", "0x0"]
    post["per_gpc"]["tpc_status"] = ["0x0", "0x0", "0x0", "0x0", "0x0", "0x1", "0x0", "0x0"]
    regs = dict(post.get("regs") or {})
    regs["DEVIDA"] = "0x000020c2"
    regs["GPC_DISABLE"] = "0x00000000"
    regs["GPC_STATUS"] = "0x00000000"
    regs["FBP_DISABLE"] = "0x00000840"
    regs["FBP_STATUS"] = "0x00000840"
    regs["FBIO_DISABLE"] = "0x00c03000"
    regs["FBP_R_820368"] = "0x00c03000"
    regs["ROP_L2_DISABLE"] = "0x00c03000"
    regs["PES_DISABLE"] = "0x00000000"
    regs["OPT_DISABLE_GEN3_SPEED"] = "0x00000000"
    regs["OPT_PCIE_BOOT_GEN23_DIS"] = "0x00000000"
    regs["OPT_PCIE_BOOT_GEN3_DIS"] = "0x00000000"
    regs["OPT_PCIE_MAGIC_BITS_D"] = "0x14680000"
    post["regs"] = regs
    return pre, post, plan_dict, plan_bytes


def _touch_ts(path: Path, epoch_s: float) -> None:
    try:
        os.utime(path, (float(epoch_s), float(epoch_s)))
    except OSError:
        pass


def _write_json(path: Path, obj: Any, *, epoch_s: float | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if epoch_s is not None:
        _touch_ts(path, epoch_s)


class DemoReplayController:
    """Materializes offline SIMULATED EXAMPLE scenes into an isolated temporary workspace."""

    def __init__(
        self,
        tmp_root: Path,
        cimp_mod,
        *,
        start_scene: str = "intake",
        auto_play: bool = False,
        auto_interval_s: float = 4.0,
        progressive_hunt: bool = False,
    ) -> None:
        self.tmp_root = Path(tmp_root)
        self.cimp = cimp_mod
        self.config_dir = self.tmp_root / "config"
        self.profile_dir = self.config_dir / "profiles" / DEMO_PROFILE
        self.plans_dir = self.profile_dir / "plans"
        self.logs_root = self.tmp_root / "hunt-logs"
        self.run_dir = self.logs_root / DEMO_RUN_NAME
        self.reports_dir = self.tmp_root / "observer-reports"
        self.bench_state_dir = self.tmp_root / "bench-state"
        self._base_epoch: float = time.time()
        self.pre_snap, self.post_snap, self.plan_dict, self.plan_bytes = _make_demo_snapshots_and_plan()
        self.plan_sha = hashlib.sha256(self.plan_bytes).hexdigest()
        self.pre_snap_path = self.plans_dir / f"{DEMO_CARD}-cold-20261224T000000.json"
        self.post_snap_path = self.plans_dir / f"{DEMO_CARD}-postburn-20261224T001200.json"
        self.plan_path = self.plans_dir / f"{DEMO_CARD}-plan.json"
        self.burn_receipt_path = self.plans_dir / "20261224T000900Z-burn-15.jsonl"
        self.mem_receipt_path = self.plans_dir / f"{DEMO_CARD}-memtest-20261224T001500Z.receipt.json"
        self.burnstate_path = self.profile_dir / "bench-burnstate.json"

        self.scene_idx: int = SCENE_BY_ID.get(start_scene, 0)
        self.auto_play: bool = bool(auto_play)
        self.auto_interval_s: float = max(1.0, float(auto_interval_s))
        self.progressive_hunt: bool = bool(progressive_hunt)
        self._hunt_visible_shots: int = 4
        self._last_hunt_step_t: float = time.monotonic()
        self._last_auto_t: float = time.monotonic()
        self.observer_url: str = ""
        self.ui_state = None
        self._repo_head: str = _demo_repo_head()
        self._lock = threading.Lock()

        self._init_base_config()
        self.apply_scene(self.scene_idx)

    def _init_base_config(self) -> None:
        self.plans_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.logs_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.bench_state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.reports_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        pre = copy.deepcopy(self.pre_snap)
        pre["utc"] = _iso_utc(self._base_epoch - 120)
        _write_json(self.pre_snap_path, pre, epoch_s=self._base_epoch - 120)
        self.pre_snap_sha = hashlib.sha256(self.pre_snap_path.read_bytes()).hexdigest()
        self.plan_path.write_bytes(self.plan_bytes)
        _touch_ts(self.plan_path, self._base_epoch - 110)

        cfg = {
            "version": 1,
            "default_profile": DEMO_PROFILE,
            "telemetry": {"consent": "disabled"},
            "profiles": {
                DEMO_PROFILE: {
                    "bench_host": DEMO_HOST,
                    "bench_user": "root",
                    "bench_port": 22,
                    "ssh_auth": "key",
                    "ssh_host_keys": "strict",
                    "bench_mac": DEMO_MAC,
                    "wol_mac": DEMO_MAC,
                    "power": "wol",
                    "pico_port": "/dev/serial/by-id/usb-DEMO_PICO_SIM-if00",
                    "log_dir": str(self.logs_root),
                    "card": DEMO_CARD,
                    "cards": {
                        DEMO_CARD: {
                            "bdf": DEMO_BDF,
                            "plan_sha256": self.plan_sha,
                            "snapshot_sha256": self.pre_snap_sha,
                        },
                    },
                },
            },
        }
        _write_json(self.config_dir / "config.json", cfg)

    def current_scene(self) -> dict[str, Any]:
        return dict(DEMO_SCENES[self.scene_idx])

    def observer_meta(self) -> dict[str, Any]:
        with self._lock:
            sc = self.current_scene()
            return {
                "id": sc["id"],
                "index": sc["index"],
                "total": len(DEMO_SCENES),
                "title": sc["title"],
                "summary": sc["summary"],
            }

    def banner_line(self, width: int = 100) -> str:
        sc = self.current_scene()
        obs_part = f" | Observer: {self.observer_url}" if self.observer_url else ""
        auto_part = " | AUTO" if self.auto_play else ""
        txt = f" SIMULATED EXAMPLE (OFFLINE - NO HARDWARE) | Scene {sc['index']}/{len(DEMO_SCENES)}: {sc['title']}{auto_part}{obs_part} "
        if len(txt) > width:
            short = f" SIMULATED EXAMPLE | {sc['index']}/{len(DEMO_SCENES)} {sc['id'].upper()}{auto_part}{obs_part} "
            return short[:max(1, width)]
        return txt

    def next_hint(self) -> str:
        sc = self.current_scene()
        if self.scene_idx + 1 < len(DEMO_SCENES):
            nxt = DEMO_SCENES[self.scene_idx + 1]
            return f"SIMULATED EXAMPLE ({sc['index']}/{len(DEMO_SCENES)}): press [N] for Scene {nxt['index']} ({nxt['id']}), [1-7] to inspect stages, [Q] to quit."
        return "SIMULATED EXAMPLE (5/5 COMPLETE): press [P] to step back, [N] to restart Scene 1, [1-7] to inspect, [Q] to quit."

    def _clear_progress_files(self) -> None:
        if self.run_dir.exists():
            shutil.rmtree(self.run_dir, ignore_errors=True)
        for p in (
            self.post_snap_path,
            self.burn_receipt_path,
            self.mem_receipt_path,
            self.burnstate_path,
        ):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        for pat in ("bench-burnstate*.json*", "retired-*.json*", "media-owed-*.json*", "*-preburn-brief.*"):
            for fp in self.profile_dir.glob(pat):
                try:
                    fp.unlink()
                except OSError:
                    pass
            for fp in self.plans_dir.glob(pat):
                try:
                    fp.unlink()
                except OSError:
                    pass
        if self.bench_state_dir.exists():
            for fp in self.bench_state_dir.glob("*"):
                if fp.is_file():
                    try:
                        fp.unlink()
                    except OSError:
                        pass

    def _write_hunt_logs(self, *, held: bool, visible_shots: int = 4) -> None:
        now = self._base_epoch
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        n_vis = 4 if held else max(1, min(4, int(visible_shots)))

        run_lines = [
            f"######## RUN {DEMO_RUN_NAME}: adaptive trough (SIMULATED EXAMPLE), card {DEMO_CARD}",
            f"######## adaptive boot 1/12: slow_edge sweep {_hms_utc(now - 45)}",
        ]
        all_boot1_steps = [
            (
                ["  temp_raw=401",
                 "  glitch vd=388 vr=650 pw=198 gap=150 delay=117 td=60 dither=0",
                 "step 1 shot 1 v=388 td=60 pw=198 f=0: under  DSOV=0x1 CRC=0x55 PLM=0xffffffff"],
                {"boot": 1, "step": 1, "v": 388, "td": 60, "pw": 198, "vr": 650, "fast": 0, "pulses": 1,
                  "kind": "under", "crc": 85, "dsov": 1, "temp_c": 40.1, "ts": _iso_utc(now - 40)},
            ),
            (
                ["  temp_raw=402",
                 "  glitch vd=381 vr=650 pw=198 gap=150 delay=117 td=60 dither=0",
                 "step 2 shot 2 v=381 td=60 pw=198 f=0: light  DSOV=0x1 CRC=0x55 PLM=0xffffffff (stall_01)"],
                {"boot": 1, "step": 2, "v": 381, "td": 60, "pw": 198, "vr": 650, "fast": 0, "pulses": 1,
                  "kind": "stall", "crc": 85, "dsov": 1, "temp_c": 40.2, "ts": _iso_utc(now - 28)},
            ),
            (
                ["  temp_raw=403",
                 "  glitch vd=375 vr=650 pw=198 gap=150 delay=117 td=58 dither=0",
                 "step 3 shot 3 v=375 td=58 pw=198 f=0: under  DSOV=0x1 CRC=0x55 PLM=0xffffffff"],
                {"boot": 1, "step": 3, "v": 375, "td": 58, "pw": 198, "vr": 650, "fast": 0, "pulses": 1,
                  "kind": "under", "crc": 85, "dsov": 1, "temp_c": 40.3, "ts": _iso_utc(now - 16)},
            ),
            (
                ["  temp_raw=403",
                 "  glitch vd=375 vr=650 pw=198 gap=150 delay=117 td=56 dither=0",
                 "step 4 shot 4 v=375 td=56 pw=198 f=0: CRC fault  DSOV=0x1 CRC=0x77 PLM=0xffffffff"],
                {"boot": 1, "step": 4, "v": 375, "td": 56, "pw": 198, "vr": 650, "fast": 0, "pulses": 1,
                  "kind": "crc_fault", "crc": 119, "dsov": 1, "temp_c": 40.3, "ts": _iso_utc(now - 4)},
            ),
        ]
        boot1_lines = ["=== boot 1 (SIMULATED EXAMPLE) ==="]
        shots: list[dict[str, Any]] = []
        for lines_chunk, shot_rec in all_boot1_steps[:n_vis]:
            boot1_lines.extend(lines_chunk)
            shots.append(shot_rec)
        b1_p = self.run_dir / "boot-001.log"
        b1_p.write_text("\n".join(boot1_lines) + "\n", encoding="utf-8")
        _touch_ts(b1_p, now - 4)

        if held:
            cycle_lines = [
                f"{_iso_utc(now - 24)} power_off_request reason=next_boot",
                f"{_iso_utc(now - 18)} power_on_request",
                f"{_iso_utc(now - 10)} ssh_ready boot_id=demo-boot-002",
            ]
            cyc_p = self.run_dir / "cycle.log"
            cyc_p.write_text("\n".join(cycle_lines) + "\n", encoding="utf-8")
            _touch_ts(cyc_p, now - 10)
            run_lines.extend([
                f"######## adaptive boot 2/12: slow_edge 375 mV td=60 {_hms_utc(now - 8)}",
                ">>> GOLDILOCKS HELD on boot 2 (DSOV=0x0 CRC=0x55 PLM=0xffffffff) at v=375 td=60 pw=198",
                f"######## RUN done after 2 boots {_hms_utc(now - 3)}",
            ])
            boot2_lines = [
                "=== boot 2 (SIMULATED EXAMPLE) ===",
                "  temp_raw=404",
                "  glitch vd=375 vr=650 pw=198 gap=150 delay=117 td=60 dither=0",
                "step 1 shot 1 v=375 td=60 pw=198 f=0: GOLDILOCKS  DSOV=0x0 CRC=0x55 PLM=0xffffffff",
                ">>> GOLDILOCKS HELD (active sense confirmed: DSOV=0x0 CRC=0x55 PLM=0xffffffff)",
            ]
            b2_p = self.run_dir / "boot-002.log"
            b2_p.write_text("\n".join(boot2_lines) + "\n", encoding="utf-8")
            _touch_ts(b2_p, now - 3)
            shots.append({
                "boot": 2, "step": 1, "v": 375, "td": 60, "pw": 198, "vr": 650, "fast": 0, "pulses": 1,
                "kind": "goldilocks", "crc": 85, "dsov": 0, "temp_c": 40.4, "ts": _iso_utc(now - 3),
            })
            _write_json(self.run_dir / "adaptive-win.json", {
                "shot": {
                    "v_dip_mv": 375,
                    "pw_us": 198,
                    "delay_us": 117,
                    "regime": "slow_edge",
                    "phase": "slow_edge",
                },
                "trough_mv": 330,
                "base_mv": 750,
                "boot_temp_raw": 404,
                "tag": f"card {DEMO_CARD}",
                "die_id_sha256": DEMO_SYNTH_DIE_SHA,
                "timestamp": _iso_utc(now - 3),
                "shots_this_boot": 1,
                "total_shots": len(shots),
                "die_verified": True,
                "regs": {
                    "DSOV": "0x0",
                    "CRC": "0x55",
                    "PLM": "0xffffffff",
                    "GFW": "0x3ff",
                },
            }, epoch_s=now - 3)
        else:
            run_lines.append(f"######## adaptive boot 1/12: slow_edge probing 375 mV td=60 {_hms_utc(now - 2)}")

        run_p = self.run_dir / "run.log"
        run_p.write_text("\n".join(run_lines) + "\n", encoding="utf-8")
        _touch_ts(run_p, now - 2)

        shots_p = self.run_dir / "adaptive-shots.jsonl"
        shots_p.write_text("\n".join(json.dumps(s) for s in shots) + "\n", encoding="utf-8")
        _touch_ts(shots_p, now - 2)

        _write_json(self.run_dir / "adaptive-state.json", {
            "schema": "adaptive-state-v1",
            "mode": "adaptive",
            "submode": "trough",
            "phase": "HOLD" if held else "slow_edge",
            "boot": 2 if held else 1,
            "total_shots": len(shots),
            "holds": 1 if held else 0,
            "d_card_mv": 0,
            "best_trough_mv": 330,
            "latest_temp_c": 40.4 if held else 40.3,
            "card": DEMO_CARD,
            "die_id_sha256": DEMO_SYNTH_DIE_SHA,
        }, epoch_s=now - 2)

    def _write_burn_journal(self) -> None:
        """Write a real-format vfi_burn.py JSONL execution journal (start, programmed rows, end)."""
        now = self._base_epoch
        recs = list(self.plan_dict.get("records") or ())
        t0 = now - 35
        events: list[dict[str, Any]] = [{
            "event": "start",
            "utc": _iso_utc(t0),
            "mode": "step",
            "card": DEMO_CARD,
            "die_id_sha256": DEMO_SYNTH_DIE_SHA,
            "groups": list(self.plan_dict.get("groups") or ()),
            "records": len(recs),
            "plan_sha256": self.plan_sha,
        }]
        for idx, rec in enumerate(recs):
            events.append({
                "event": "programmed",
                "utc": _iso_utc(t0 + 1 + idx),
                "row": int(rec["row"]),
                "word": "0x%08x" % int(rec["word"]),
                "result": "verified",
            })
        events.append({
            "event": "end",
            "utc": _iso_utc(t0 + len(recs) + 2),
            "rc": 0,
            "writes": len(recs),
        })
        self.burn_receipt_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        _touch_ts(self.burn_receipt_path, now - 12)

    def _write_verify_artifacts(self) -> None:
        """Materialize post-burn Green Core snapshot, real-writer cleared burnstate, and HBM receipt."""
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import cimp_plan as cp  # noqa: E402

        now = self._base_epoch
        post = copy.deepcopy(self.post_snap)
        post["utc"] = _iso_utc(now - 8)
        _write_json(self.post_snap_path, post, epoch_s=now - 8)

        # Write and cleanly verify/clear burnstate ONLY through the real cimp_plan writers (zero fake schemas).
        eff, _src, _cards = self.cimp.resolve(DEMO_PROFILE)
        cp.record_burn_outcome(
            self.cimp,
            DEMO_PROFILE,
            DEMO_CARD,
            "demo-boot-002",
            0,
            plan_sha256=self.plan_sha,
            snapshot_sha256=self.pre_snap_sha,
            plan_path=str(self.plan_path),
            snapshot_path=str(self.pre_snap_path),
            cfg=eff,
            live_macs=[DEMO_MAC],
        )
        cp.record_cold_cycle(
            self.cimp,
            DEMO_PROFILE,
            "demo-boot-003",
            card_label=DEMO_CARD,
            cfg=eff,
            cycled_live_macs=[DEMO_MAC],
        )
        cp.clear_verify_required(
            self.cimp,
            DEMO_PROFILE,
            DEMO_CARD,
            0,
            plan_sha256=self.plan_sha,
            snapshot_sha256=self.pre_snap_sha,
            after_boot_id="demo-boot-003",
            cfg=eff,
            live_macs=[DEMO_MAC],
            die_id_sha256=DEMO_SYNTH_DIE_SHA,
            snapshot_path=str(self.pre_snap_path),
            after_snapshot_path=str(self.post_snap_path),
        )

        # Green Core 80 GiB HBM stress test receipt (illustrative round example figures; ECC off in Green Core).
        _write_json(self.mem_receipt_path, {
            "schema": "cimp.mem.receipt.v1",
            "ts": _iso_utc(now - 3),
            "verdict": "CLEAN",
            "pass_evidence": True,
            "operation_ok": True,
            "vram_gib_inferred": 80.0,
            "iterations_seen": 500,
            "max_iteration": 500,
            "event_count": 0,
            "unique_addresses": 0,
            "card_identity": {"card_label": DEMO_CARD, "die_id_sha256": DEMO_SYNTH_DIE_SHA, "bdf": DEMO_BDF},
            "runtime_context": {
                "ecc_mode": "Disabled",
                "driver_retired_pages_64k": 0,
                "hw_remapped_rows": {"correctable": 0, "uncorrectable": 0, "pending": False, "failure_occurred": False},
            },
            "device_health": {"status": "HEALTHY", "cleared_for_production": True},
            "ifttt": {
                "code": "VERIFIED_CLEAN_80GB",
                "severity": "green",
                "headline": "80 GiB HBM2e verified clean (500 iters, 0 Vulkan errors; simulated example)",
                "steps": [
                    "Green Core 80 GiB unlock verified clean.",
                    "Optional next pass: Yellow+Red (Media, HW ECC, Native A100 80GB 0x20b5).",
                ],
            },
        }, epoch_s=now - 3)

    def _apply_preburn_gates_to_ui(self, st) -> None:
        """Populate coherent, real-hash-verified Stage 5 pre-burn gates (hold OPEN, ArmCheck unused)."""
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import cimp_plan as cp  # noqa: E402
        import cimp_ui as ui  # noqa: E402
        burn_dir = str(REPO / "tools" / "burn")
        if burn_dir not in sys.path:
            sys.path.insert(0, burn_dir)
        import ffcheck as fc  # noqa: E402

        pre_info = cp.inspect_snapshot(str(self.pre_snap_path))
        groups = {g: (g in cp.PROVEN_GROUPS) for g in cp.ALL_BURNABLE_GROUPS}
        check_res = fc.check_plan(pre_info["snap"], self.plan_dict)
        brief = cp.build_brief_dict(
            "ok",
            pre_info,
            str(self.pre_snap_path),
            str(self.plan_path),
            self.plan_dict,
            check_res,
            self.plan_sha,
            groups,
            True,
            card=DEMO_CARD,
            eff=st.eff,
        )
        j_path, t_path = cp.write_verification_brief(
            brief,
            str(self.plans_dir),
            stage="preburn",
            card=DEMO_CARD,
            eff=st.eff,
        )
        st.goldilocks_seen = True
        st.window_consumed = False
        st.window_consumed_by = ""
        st.require_cold_cycle = False
        st.tree_clean = True
        st.repo_head = self._repo_head
        import cimp_burn as cb  # noqa: E402
        st.tool_shas = dict(cb.FROZEN_CORE_SHA256)
        st.preburn_local_ok = True
        st.arm_check_ok = None
        st.ctrl_status = {
            "ok": True,
            "window_open": True,
            "dsov": "0x0",
            "crc": "0x55",
            "plm": "0xffffffff",
        }
        st.preburn_brief = brief
        st.preburn_paths = (j_path, t_path)
        st.ai_confirmed = True
        st.ai_confirmed_sha = ui._brief_hash(brief, card=st.card_label, eff=st.eff)

    def apply_scene(self, idx: int) -> dict[str, Any]:
        with self._lock:
            self._base_epoch = time.time()
            self.scene_idx = int(idx) % len(DEMO_SCENES)
            sc = self.current_scene()
            sid = sc["id"]
            self._clear_progress_files()
            if sid == "hunt":
                self._hunt_visible_shots = 2 if self.progressive_hunt else 4
                self._last_hunt_step_t = time.monotonic()
                self._write_hunt_logs(held=False, visible_shots=self._hunt_visible_shots)
            elif sid == "hold":
                self._write_hunt_logs(held=True)
            elif sid == "burn":
                self._write_hunt_logs(held=True)
                self._write_burn_journal()
            elif sid == "verify":
                self._write_hunt_logs(held=True)
                self._write_burn_journal()
                self._write_verify_artifacts()
            if self.ui_state is not None:
                self._sync_ui_state(self.ui_state, sc)
            return sc

    def step_hunt_shot(self) -> bool:
        """Advance progressive shot reveal during Scene 2 (hunt)."""
        with self._lock:
            if DEMO_SCENES[self.scene_idx]["id"] != "hunt":
                return False
            if self._hunt_visible_shots >= 4:
                return False
            self._hunt_visible_shots += 1
            self._last_hunt_step_t = time.monotonic()
            self._base_epoch = time.time()
            self._write_hunt_logs(held=False, visible_shots=self._hunt_visible_shots)
            if self.ui_state is not None:
                self._refresh_demo_watch(self.ui_state, active_shooting=True)
            return True

    def patch_watch_snap(self, raw_ws: dict[str, Any] | None) -> dict[str, Any]:
        """Keep simulated Stage 4 watch state coherent and timezone-independent across every UI refresh."""
        ws = dict(raw_ws or {})
        sid = DEMO_SCENES[self.scene_idx]["id"]
        if sid == "intake":
            ws["phase"] = ("IDLE", "pre-hunt intake complete (step to Scene 2)")
            ws["temp"] = 398
            ws["temp_source"] = "log"
            ws["temp_stale"] = False
            ws["temp_age"] = 2.0
            ws["shots"] = []
            ws["boots"] = []
            ws["trips"] = []
            ws["tally"] = {}
        elif sid == "hunt":
            ws["phase"] = ("SHOOTING", f"adaptive slow_edge sweep (shot {self._hunt_visible_shots}/4, simulated)")
            ws["temp"] = 403
            ws["temp_source"] = "log"
            ws["temp_stale"] = False
            ws["temp_age"] = 2.0
        else:
            ws["phase"] = ("HOLD", "DSOV=0 CRC=0x55 PLM=0xffffffff at 375 mV / td=60 (simulated)")
            ws["temp"] = 404
            ws["temp_source"] = "log"
            ws["temp_stale"] = False
            ws["temp_age"] = 2.0
        return ws

    def _refresh_demo_watch(self, st, *, active_shooting: bool) -> None:
        st.hunt_log_dir = str(self.run_dir)
        st.refresh_watch(poll_live=False)
        st.watch_snap = self.patch_watch_snap(st.watch_snap)

    def _sync_ui_state(self, st, sc: dict[str, Any]) -> None:
        sid = sc["id"]
        st.stage = int(sc["stage"])
        st.brief_scroll = 0
        st.bench_ok = True
        st.bench_checks = [
            ("PASS", f"SIMULATED EXAMPLE bench {DEMO_HOST} (offline)"),
            ("PASS", "Core pin verified (simulated)"),
            ("PASS", "Pico firmware verified (simulated)"),
        ]
        st.snap_path = str(self.post_snap_path if sid == "verify" else self.pre_snap_path)
        st.load_snapshot(st.snap_path)
        st.plan_path = str(self.plan_path)
        st.plan_sha = self.plan_sha
        st.plan_synced = True
        st.recompute_preview()

        # Reset transient fields cleanly between scenes
        st.window_consumed = False
        st.window_consumed_by = ""
        st.require_cold_cycle = False
        st.verify_clear_refused = False
        st.verify_clear_refused_reason = ""
        st.verify_persist_failed = False

        if sid == "intake":
            st.done_stages = {1}
            st.goldilocks_seen = False
            st.tree_clean = True
            st.repo_head = self._repo_head
            st.tool_shas = {}
            st.preburn_local_ok = False
            st.preburn_brief = None
            st.preburn_paths = None
            st.ai_confirmed = False
            st.ai_confirmed_sha = ""
            st.ctrl_status = None
            st.arm_check_ok = None
            st.burn_rc = None
            st.burn_note = ""
            st.cold_cycled = False
            st.cycle_boot_id = ""
            st.verify_rc = None
            st.verify_output = []
            st.watch_snap = {
                "phase": ("IDLE", "pre-hunt intake complete (step to Scene 2)"),
                "shots": [],
                "boots": [],
                "trips": [],
                "tally": {},
                "temp": 398,
                "temp_stale": False,
            }
        elif sid == "hunt":
            st.done_stages = {1, 2, 3}
            st.goldilocks_seen = False
            st.tree_clean = True
            st.repo_head = self._repo_head
            st.tool_shas = {}
            st.preburn_local_ok = False
            st.preburn_brief = None
            st.preburn_paths = None
            st.ai_confirmed = False
            st.ai_confirmed_sha = ""
            st.ctrl_status = None
            st.arm_check_ok = None
            st.burn_rc = None
            st.burn_note = ""
            st.cold_cycled = False
            st.cycle_boot_id = ""
            st.verify_rc = None
            st.verify_output = []
            self._refresh_demo_watch(st, active_shooting=True)
        elif sid == "hold":
            st.done_stages = {1, 2, 3, 4}
            self._apply_preburn_gates_to_ui(st)
            st.burn_rc = None
            st.burn_note = ""
            st.cold_cycled = False
            st.cycle_boot_id = ""
            st.verify_rc = None
            st.verify_output = []
            self._refresh_demo_watch(st, active_shooting=False)
        elif sid == "burn":
            st.done_stages = {1, 2, 3, 4, 5}
            self._apply_preburn_gates_to_ui(st)
            st.burn_rc = 0
            st.burn_note = "SIMULATED EXAMPLE: 15/15 Green Core OTP rows programmed & verified (rows 251..265)"
            st.cold_cycled = False
            st.cycle_boot_id = ""
            st.verify_rc = None
            st.verify_output = []
            self._refresh_demo_watch(st, active_shooting=False)
        elif sid == "verify":
            st.done_stages = {1, 2, 3, 4, 5, 6, 7}
            self._apply_preburn_gates_to_ui(st)
            st.burn_rc = 0
            st.burn_note = "SIMULATED EXAMPLE: 15/15 Green Core OTP rows cold-verified"
            st.cold_cycled = True
            st.cycle_boot_id = "demo-boot-003"
            st.verify_rc = 0
            st.verify_output = [
                "SIMULATED EXAMPLE - COLD VERIFY PASS",
                "Plan:  Green Core 15/15 OTP rows verified",
                "PCI:   0x20c2 (CMP 170HX unlocked, stock VBIOS)",
                "SMs:   126 / 126 active  |  GPCs: 8 / 8",
                "HBM2e: 80 GiB active (10/12 FBPs)  |  Gen4 x16",
                "Mem:   VERIFIED_CLEAN_80GB (500 iters, 0 errs)",
                "Next:  Optional Pass 2 (Media/ECC/A100 0x20b5)",
            ]
            self._refresh_demo_watch(st, active_shooting=False)

        st.status_msg = f"SIMULATED EXAMPLE Scene {sc['index']}/{len(DEMO_SCENES)}: {sc['summary']}"

    def next_scene(self) -> dict[str, Any]:
        self._last_auto_t = time.monotonic()
        return self.apply_scene((self.scene_idx + 1) % len(DEMO_SCENES))

    def prev_scene(self) -> dict[str, Any]:
        self._last_auto_t = time.monotonic()
        return self.apply_scene((self.scene_idx - 1) % len(DEMO_SCENES))

    def toggle_auto_play(self) -> bool:
        self.auto_play = not self.auto_play
        self._last_auto_t = time.monotonic()
        if self.ui_state is not None:
            self.ui_state.status_msg = (
                f"SIMULATED EXAMPLE auto-play ON (advancing every {self.auto_interval_s:.0f}s)"
                if self.auto_play else
                "SIMULATED EXAMPLE auto-play OFF (use [N]/[P] to step scenes)"
            )
        return self.auto_play

    def tick(self) -> None:
        now_m = time.monotonic()
        if self.progressive_hunt and DEMO_SCENES[self.scene_idx]["id"] == "hunt" and self._hunt_visible_shots < 4:
            if (now_m - self._last_hunt_step_t) >= 1.2:
                self.step_hunt_shot()
        if self.auto_play and (now_m - self._last_auto_t) >= self.auto_interval_s:
            self.next_scene()


def start_demo_observer(ctrl: DemoReplayController, *, port: int = 0) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    """Start an isolated loopback-only Observer HTTP server for SIMULATED EXAMPLE."""
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp_observer as obs  # noqa: E402

    server = ThreadingHTTPServer(("127.0.0.1", int(port)), obs.Handler)
    server.bind_host = "127.0.0.1"
    server.observer = obs.Observer(
        ctrl.logs_root,
        ctrl.reports_dir,
        "",
        "",
        "",
        profile_dir=ctrl.profile_dir,
        profile_name=DEMO_PROFILE,
        demo_mode=True,
        demo_meta_fn=ctrl.observer_meta,
    )
    url = f"http://127.0.0.1:{server.server_port}/"
    ctrl.observer_url = url
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    th.start()
    return server, th, url


def _is_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False


def open_loopback_browser(url: str) -> bool:
    """Open an exact loopback URL in the Windows/WSL or local desktop browser."""
    if not _LOOPBACK_URL_RE.match(url or ""):
        raise ValueError(f"refusing to open non-loopback URL: {url!r}")
    if _is_wsl():
        for cmd in (
            ["wslview", url],
            ["cmd.exe", "/c", "start", "", url],
            ["explorer.exe", url],
        ):
            if shutil.which(cmd[0]):
                try:
                    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return True
                except OSError:
                    continue
        return False
    for cmd in (["xdg-open", url], ["open", url]):
        if shutil.which(cmd[0]):
            try:
                subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except OSError:
                continue
    return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp demo",
        description="Run an offline isolated SIMULATED EXAMPLE of CiMP AIO TUI and Mission Control Observer.",
    )
    p.add_argument(
        "--scene",
        choices=[s["id"] for s in DEMO_SCENES],
        default="intake",
        help="Starting scene (default: intake).",
    )
    p.add_argument("--summary", action="store_true", help="Print a headless non-curses summary and exit.")
    p.add_argument("--all-scenes", action="store_true", help="Step through all 5 scenes in headless/JSON mode.")
    p.add_argument("--json", action="store_true", help="Emit Observer JSON snapshot(s) and exit.")
    p.add_argument("--observer-only", action="store_true", help="Serve the offline SIMULATED EXAMPLE Observer on loopback only.")
    p.add_argument("--no-observer", action="store_true", help="Disable the background loopback Observer server.")
    p.add_argument("--port", type=int, default=8766, help="Loopback port for demo Observer (0 = ephemeral; default 8766).")
    p.add_argument("--open-browser", action="store_true", help="Open the loopback demo Observer URL in the local/Windows browser.")
    p.add_argument("--auto-play", action="store_true", help="Automatically advance example scenes in interactive TUI mode.")
    p.add_argument("--interval", type=float, default=4.0, help="Seconds per scene when --auto-play is active.")
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))

    with DemoIsolationGuard(allow_browser_open=bool(a.open_browser)) as guard:
        import cimp as cimp_mod  # noqa: E402
        import cimp_observer as obs  # noqa: E402
        import cimp_ui as ui  # noqa: E402

        assert guard.tmp_root is not None
        is_tty = sys.stdin.isatty() and sys.stdout.isatty()
        interactive_tui = is_tty and not (a.json or a.observer_only or a.summary or a.all_scenes)
        ctrl = DemoReplayController(
            guard.tmp_root,
            cimp_mod,
            start_scene=a.scene,
            auto_play=a.auto_play,
            auto_interval_s=a.interval,
            progressive_hunt=interactive_tui,
        )

        if a.json:
            if a.all_scenes:
                out = []
                for idx in range(len(DEMO_SCENES)):
                    ctrl.apply_scene(idx)
                    snap = obs.scan(ctrl.logs_root, "", profile_dir=ctrl.profile_dir, profile_name=DEMO_PROFILE)
                    snap["demo_mode"] = True
                    snap["demo_banner"] = DEMO_BANNER_TEXT
                    snap["demo_scene"] = ctrl.observer_meta()
                    out.append(snap)
                print(json.dumps({"demo_mode": True, "scenes": out}, indent=2))
            else:
                snap = obs.scan(ctrl.logs_root, "", profile_dir=ctrl.profile_dir, profile_name=DEMO_PROFILE)
                snap["demo_mode"] = True
                snap["demo_banner"] = DEMO_BANNER_TEXT
                snap["demo_scene"] = ctrl.observer_meta()
                print(json.dumps(snap, indent=2))
            return 0

        if a.observer_only:
            try:
                srv, _th, url = start_demo_observer(ctrl, port=a.port)
            except OSError:
                srv, _th, url = start_demo_observer(ctrl, port=0)
            print(f"SIMULATED EXAMPLE Observer running on {url} (offline, temporary state only; Ctrl-C to stop)", flush=True)
            if a.open_browser:
                open_loopback_browser(url)
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                return 0
            finally:
                srv.shutdown()
                srv.server_close()

        st = ui.UIState(
            cimp_mod,
            DEMO_PROFILE,
            card_label=DEMO_CARD,
            snap_path=str(ctrl.pre_snap_path),
            plan_path=str(ctrl.plan_path),
            start_stage=ctrl.current_scene()["stage"],
            demo_mode=True,
            demo_controller=ctrl,
        )
        ctrl.ui_state = st
        ctrl.apply_scene(ctrl.scene_idx)

        if a.summary or a.all_scenes or not is_tty:
            indices = list(range(len(DEMO_SCENES))) if a.all_scenes else [ctrl.scene_idx]
            for idx in indices:
                sc = ctrl.apply_scene(idx)
                ui.print_headless_summary(st)
                snap = obs.scan(ctrl.logs_root, "", profile_dir=ctrl.profile_dir, profile_name=DEMO_PROFILE)
                print(
                    f"[SIMULATED EXAMPLE] Scene {sc['index']}/{len(DEMO_SCENES)} ({sc['id']}) | "
                    f"Observer stage={snap.get('pipeline', {}).get('current_stage')} | "
                    f"holds={snap.get('hunt', {}).get('kpis', {}).get('holds', 0)} | "
                    f"burn_events={snap.get('burn', {}).get('burn_run', {}).get('events_count', 0) if isinstance(snap.get('burn', {}).get('burn_run'), dict) else 0} | "
                    f"hbm={snap.get('verification', {}).get('hbm', {}).get('ifttt', {}).get('code', '-')}"
                )
            return 0

        srv = None
        if not a.no_observer:
            try:
                srv, _th, url = start_demo_observer(ctrl, port=a.port)
            except OSError:
                srv, _th, url = start_demo_observer(ctrl, port=0)
            if a.open_browser:
                open_loopback_browser(url)
        try:
            return ui.run_demo_curses(st)
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
